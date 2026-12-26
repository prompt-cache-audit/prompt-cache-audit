// Equivalence tests proving optimized redaction, XML/Markdown escaping, and
// compare aggregation produce exact parity with naive reference behavior.
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import {
  compareProbes,
  formatCompareMarkdown,
  renderCompareCard,
} from '../src/compare.mjs';
import { parseEd25519PublicKey, signReceipt } from '../src/receipt.mjs';
import {
  compileSecretSanitizer,
  extendSecretSanitizer,
  sanitizeText,
} from '../src/redact.mjs';
import { cleanSingleLine, escapeXml } from '../src/share-card.mjs';

function naiveEscapeXml(value) {
  const str = String(value ?? '')
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\uFFFE\uFFFF]/g, '')
    .replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '');
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

test('perf equivalence: compileSecretSanitizer and extendSecretSanitizer match raw sanitizeText on normal and overlapping secrets', () => {
  // 1) Non-overlapping multi-secret case (exercises single-pass regex path)
  const secrets = [
    'ca-equiv-alpha+1/2=3&4',
    'ca-equiv-beta-99887766',
    'ca-equiv-gamma<tag>/v1',
  ];
  const plan = compileSecretSanitizer(secrets);
  assert.ok(plan.singlePassRe instanceof RegExp, 'non-overlapping secrets should compile singlePassRe');

  const extended = extendSecretSanitizer(plan, ['extra-per-item-tok-5566']);
  const payload = [
    `raw=${secrets[0]}`,
    `uri=${encodeURIComponent(secrets[0])}`,
    `b64=${Buffer.from(secrets[1], 'utf8').toString('base64')}`,
    `html=${secrets[2].replace(/</g, '\\u003c').replace(/>/g, '\\u003e')}`,
    'extra=extra-per-item-tok-5566',
    'header=Authorization: Bearer synth_bearer_token_1234567890',
  ].join(' | ');

  assert.equal(sanitizeText(payload, plan), sanitizeText(payload, secrets));
  assert.equal(
    sanitizeText(payload, extended),
    sanitizeText(payload, [...secrets, 'extra-per-item-tok-5566'])
  );

  // 2) Overlapping & bracketed secrets (must fall back safely to sequential order)
  const overlapping = ['bcdef123', 'abcdbcdef', 'xy[REDACTED]zw', 'ZZZZZZZZ'];
  const overlapPlan = compileSecretSanitizer(overlapping);
  assert.equal(overlapPlan.singlePassRe, null, 'overlapping secrets must use sequential fallback');

  const edgeText = 'prefix abcdbcdef123 mid xy[REDACTED]zw tail ZZZZZZZZZZZZ end';
  assert.equal(sanitizeText(edgeText, overlapPlan), sanitizeText(edgeText, overlapping));
  assert.equal(sanitizeText(edgeText, overlapPlan).includes('bcdef123'), false);
  assert.equal(sanitizeText(edgeText, overlapPlan).includes('ZZZZZZZZ'), false);
});

test('perf equivalence: single-pass escapeXml and cleanSingleLine match reference across ASCII, NBSP, controls, and surrogate pairs', () => {
  const rocket = String.fromCodePoint(0x1f680);
  const cases = [
    'plain ascii label 123',
    '<script>&"quoted"\'single\'</script>',
    `ok\u0000\u0008\u000B\u001F\u007F\uFFFE\uFFFF\uD800lone\uDC00${rocket}`,
    `  multi   space\u00A0nbsp\t\nline\u202Ebidi  ${rocket}${rocket}${rocket}`,
  ];

  for (const input of cases) {
    assert.equal(escapeXml(input), naiveEscapeXml(input));
  }

  // Non-ASCII whitespace (NBSP) must still normalize to ASCII space
  assert.equal(cleanSingleLine('alpha\u00A0beta', 32), 'alpha beta');
  // Emoji surrogate pair counting respects maxChars in code points, not UTF-16 units
  assert.equal(cleanSingleLine(`${rocket}${rocket}${rocket}`, 3), `${rocket}${rocket}${rocket}`);
  assert.equal(Array.from(cleanSingleLine(`${rocket}${rocket}${rocket}${rocket}`, 3)).length, 3);
});

test('perf equivalence: aggregated compare receipt signature cache preserves strict per-run cross-binding', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pubHex = parseEd25519PublicKey(publicKey).publicKeyHex;

  const validReceipt = signReceipt(
    {
      version: 1,
      type: 'audit',
      id: 'rcpt-cache-check',
      mode: 'probe',
      probeRunId: 'run-good-1',
      verdict: 'pass',
      keyFingerprint: 'sha256:aaaabbbbcccc',
      issuedAt: '2026-12-25T16:00:00.000Z',
    },
    privateKey
  );

  // Run 1 matches receipt; Run 2 reuses the exact same valid receipt but with a mismatched probeRunId
  const cmp = compareProbes(
    [
      {
        mode: 'probe',
        label: 'SharedRcptGW',
        probeRunId: 'run-good-1',
        keyFingerprint: 'sha256:aaaabbbbcccc',
        endpoint: 'https://gw.example.test/v1/messages',
        resolvedModel: 'claude-sonnet-5-5',
        verdict: 'pass',
        metrics: { cachePassThroughRatio: 0.98, effectiveInputMultiplier: 0.08, ttftTurn2Ms: 180 },
        receipt: validReceipt,
      },
      {
        mode: 'probe',
        label: 'SharedRcptGW',
        probeRunId: 'run-spoofed-2',
        keyFingerprint: 'sha256:aaaabbbbcccc',
        endpoint: 'https://gw.example.test/v1/messages',
        resolvedModel: 'claude-sonnet-5-5',
        verdict: 'pass',
        metrics: { cachePassThroughRatio: 0.98, effectiveInputMultiplier: 0.08, ttftTurn2Ms: 190 },
        receipt: validReceipt,
      },
    ],
    { aggregate: true, publicKey: pubHex }
  );

  assert.equal(cmp.entries.length, 1);
  assert.equal(cmp.entries[0].receiptVerification.status, 'invalid');
  assert.equal(cmp.entries[0].receiptVerification.reason, 'receipt_report_mismatch');
  assert.equal(cmp.summary.invalidReceiptCount, 1);

  const md = formatCompareMarkdown(cmp);
  assert.match(md, /INVALID \(receipt_report_mismatch\)/);
  const svg = renderCompareCard(cmp);
  assert.match(svg, /SIG INVALID/);
});
