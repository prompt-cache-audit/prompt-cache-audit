// Third-model adversarial regression tests covering SVG/Markdown injection,
// Ed25519 receipt cross-binding, multi-run coverage, secret redaction bypasses,
// fake HTTP 200 / SSE error handling, DoS limits, and CI workflow hardening.
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { runCli } from '../src/cli.mjs';
import {
  compareProbes,
  formatCompareMarkdown,
  renderCompareCard,
} from '../src/compare.mjs';
import { runProbe } from '../src/probe.mjs';
import {
  canonicalJson,
  parseEd25519PublicKey,
  signReceipt,
  verifyReceipt,
} from '../src/receipt.mjs';
import { sanitizeText, sanitizeUrl } from '../src/redact.mjs';
import { escapeXml } from '../src/share-card.mjs';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

function makeBufferStream() {
  let buf = '';
  return {
    write(chunk) {
      buf += String(chunk);
    },
    toString() {
      return buf;
    },
  };
}

test('neon adversarial: prevents SVG XSS via forged saved compare rank and enforces --strict from entries', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-neon-svg-'));
  try {
    const forgedCompare = {
      mode: 'compare',
      timestamp: '2026-12-25T16:00:00.000Z',
      summary: {
        totalGateways: 1,
        passCount: 1,
        warnCount: 0,
        skimmingCount: 0,
        verifiedCount: 1,
        invalidReceiptCount: 0,
      },
      entries: [
        {
          rank: '1</text><script>alert(1)</script><text>',
          label: 'ForgedGW',
          model: 'claude-sonnet-5-5',
          host: 'forged.example.test',
          verdict: 'skimming',
          metrics: {
            cachePassThroughRatio: 0,
            effectiveInputMultiplier: 1.0,
            ttftTurn2Ms: 120,
            latencyDriftMs: 0,
            ttftDeltaMs: 0,
          },
          receiptVerification: { status: 'verified', verified: true, keyId: 'deadbeef' },
        },
      ],
    };

    const directSvg = renderCompareCard(forgedCompare, { theme: 'dark' });
    assert.equal(/<script\b/i.test(directSvg), false);
    assert.match(directSvg, />#1<\/text>/);

    // Malformed entries missing metrics must not crash renderCompareCard or formatCompareMarkdown
    const sparseSvg = renderCompareCard({
      mode: 'compare',
      summary: { passCount: 'bad', warnCount: -5 },
      entries: [null, { label: 'SparseGW', verdict: 'warn' }],
    });
    assert.equal(/<script\b/i.test(sparseSvg), false);
    assert.equal(/\bNaN\b|\bundefined\b/.test(sparseSvg), false);

    // Saved compare JSON whose summary lies about skimming entries must still exit 2 under --strict
    const savedPath = join(dir, 'forged-compare.json');
    writeFileSync(savedPath, JSON.stringify(forgedCompare), 'utf8');
    const svgOut = makeBufferStream();
    const code = await runCli(['--share-card', '--input', savedPath, '--strict'], {
      stdout: svgOut,
      stderr: makeBufferStream(),
    });
    assert.equal(code, 2, 'forged summary must not bypass --strict when entries contain skimming');
    assert.equal(/<script\b/i.test(svgOut.toString()), false);
    assert.equal(svgOut.toString().includes('VERIFIED'), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('neon adversarial: receipt cross-binding fails closed on omitted/spoofed fields, future timestamps, and deep nesting', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pubHex = parseEd25519PublicKey(publicKey).publicKeyHex;
  const nowMs = Date.parse('2026-12-25T16:00:00.000Z');

  const boundReceipt = signReceipt(
    {
      version: 1,
      type: 'audit',
      id: 'rcpt-bound-1',
      mode: 'probe',
      probeRunId: 'run-exact-123',
      verdict: 'pass',
      keyFingerprint: 'sha256:112233445566',
      issuedAt: '2026-12-25T16:00:00.000Z',
    },
    privateKey
  );

  // Omitting probeRunId or keyFingerprint in untrusted report must NOT bypass cross-binding
  assert.equal(
    verifyReceipt(boundReceipt, pubHex, {
      report: { mode: 'probe', verdict: 'pass', keyFingerprint: 'sha256:112233445566' },
    }).reason,
    'receipt_report_mismatch'
  );
  assert.equal(
    verifyReceipt(boundReceipt, pubHex, {
      report: { mode: 'probe', probeRunId: 'run-exact-123', verdict: 'pass' },
    }).reason,
    'key_fingerprint_mismatch'
  );
  assert.equal(
    verifyReceipt(boundReceipt, pubHex, {
      report: { mode: 'probe', probeRunId: 'run-exact-123', verdict: 'pass', keyFingerprint: 'not-a-sha256' },
    }).reason,
    'key_fingerprint_mismatch'
  );
  assert.equal(
    verifyReceipt(boundReceipt, pubHex, {
      report: { mode: 'probe', probeRunId: 'run-exact-123', keyFingerprint: 'sha256:112233445566' },
    }).reason,
    'receipt_report_mismatch'
  );

  // Far-future issuedAt must not bypass maxAgeMs freshness window
  const futureReceipt = signReceipt(
    { id: 'rcpt-future', issuedAt: '2099-01-01T00:00:00.000Z' },
    privateKey
  );
  const futureRes = verifyReceipt(futureReceipt, pubHex, { maxAgeMs: 60_000, nowMs });
  assert.equal(futureRes.verified, false);
  assert.equal(futureRes.reason, 'receipt_future_timestamp');

  // Deeply nested receipt payload fails cleanly without stack overflow
  let deep = { leaf: 1 };
  for (let i = 0; i < 80; i++) deep = { nested: deep };
  assert.throws(() => canonicalJson(deep), /nesting depth exceeds limit/);
  const deepVerify = verifyReceipt(
    { alg: 'Ed25519', payload: deep, signature: '00'.repeat(64) },
    pubHex
  );
  assert.equal(deepVerify.verified, false);
  assert.equal(deepVerify.reason, 'unserializable_payload');

  // Multi-run wrapper receipt must verify against ALL runs and refuse partial coverage
  const multiSpoof = compareProbes(
    [
      {
        label: 'MultiSpoof',
        receipt: boundReceipt,
        runs: [
          {
            mode: 'probe',
            probeRunId: 'run-exact-123',
            keyFingerprint: 'sha256:112233445566',
            verdict: 'pass',
            metrics: { cachePassThroughRatio: 0.99, effectiveInputMultiplier: 0.06, ttftTurn2Ms: 180 },
          },
          {
            mode: 'probe',
            probeRunId: 'run-fabricated-999',
            keyFingerprint: 'sha256:ffffffffffff',
            verdict: 'skimming',
            metrics: { cachePassThroughRatio: 0, effectiveInputMultiplier: 1.0, ttftTurn2Ms: 120 },
          },
        ],
      },
    ],
    { publicKey: pubHex }
  );
  assert.equal(multiSpoof.entries[0].receiptVerification.status, 'invalid');
  assert.equal(multiSpoof.summary.verifiedCount, 0);
  assert.equal(multiSpoof.summary.invalidReceiptCount, 1);

  const genericReceipt = signReceipt(
    { version: 1, id: 'rcpt-generic', mode: 'probe', verdict: 'pass', issuedAt: '2026-12-25T16:00:00.000Z' },
    privateKey
  );
  const multiPartial = compareProbes(
    [
      {
        label: 'MultiWrapperOnly',
        receipt: genericReceipt,
        runs: [
          {
            mode: 'probe',
            verdict: 'pass',
            metrics: { cachePassThroughRatio: 0.99, effectiveInputMultiplier: 0.06, ttftTurn2Ms: 180 },
          },
          {
            mode: 'probe',
            verdict: 'pass',
            metrics: { cachePassThroughRatio: 0.99, effectiveInputMultiplier: 0.06, ttftTurn2Ms: 190 },
          },
        ],
      },
    ],
    { publicKey: pubHex }
  );
  assert.equal(multiPartial.entries[0].receiptVerification.status, 'unverified');
  assert.equal(multiPartial.entries[0].receiptVerification.reason, 'partial_receipt_coverage');
});

test('neon adversarial: redacts JSON-escaped, Base64, URL-variant, JSON-quoted header, lowercase bearer, and URL hash secrets', () => {
  const secret = 'my/sec"ret&key<12345>';
  const jsonSlashHtml = JSON.stringify({ echoed: secret })
    .replace(/\//g, '\\/')
    .replace(/&/g, '\\u0026')
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e');
  const cleanJson = sanitizeText(jsonSlashHtml, [secret]);
  assert.equal(cleanJson.includes('my\\/sec'), false);
  assert.equal(cleanJson.includes('12345'), false);
  assert.match(cleanJson, /\[REDACTED\]/);

  const b64 = Buffer.from(secret, 'utf8').toString('base64');
  const b64Url = Buffer.from(secret, 'utf8').toString('base64url');
  const cleanB64 = sanitizeText(`trace b64=${b64} url=${b64Url}`, [secret]);
  assert.equal(cleanB64.includes(b64), false);
  assert.equal(cleanB64.includes(b64Url), false);

  const lowerUri = encodeURIComponent(secret).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
  const cleanUri = sanitizeText(`q=${lowerUri}`, [secret]);
  assert.equal(cleanUri.includes(lowerUri), false);

  const jsonHeaders = JSON.stringify({
    'x-api-key': 'custom_header_secret_9988',
    api_key: 'custom_field_secret_7766',
    authorization: 'bearer lowercase_bearer_token_554433',
    basicAuth: 'Basic dXNlcjpzdXBlcnNlY3JldHBhc3M=',
  });
  const cleanHeaders = sanitizeText(jsonHeaders, []);
  assert.equal(cleanHeaders.includes('custom_header_secret_9988'), false);
  assert.equal(cleanHeaders.includes('custom_field_secret_7766'), false);
  assert.equal(cleanHeaders.includes('lowercase_bearer_token_554433'), false);
  assert.equal(cleanHeaders.includes('dXNlcjpzdXBlcnNlY3JldHBhc3M='), false);

  const cleanHashUrl = sanitizeUrl('https://gw.example.test/v1/messages#access_token=fragsecret999&tab=1');
  assert.equal(cleanHashUrl.includes('fragsecret999'), false);
  assert.match(cleanHashUrl, /tab=1/);
});

test('neon adversarial: runProbe rejects fake HTTP 200 JSON/SSE errors, ignores JSON data: strings as SSE, and preserves OpenAI monotonic usage', async () => {
  const secret = 'ca-fake200-secret-key-887766';

  // 1. Fake HTTP 200 JSON error body must throw with redacted message (never silently return warn)
  await assert.rejects(
    () =>
      runProbe({
        provider: 'anthropic',
        apiKey: secret,
        stream: false,
        settleDelayMs: 0,
        transport: async () => ({
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: { error: { type: 'auth_error', message: `Rejected key ${secret}` } },
        }),
      }),
    (err) => {
      assert.match(err.message, /upstream error payload/i);
      assert.equal(err.message.includes(secret), false);
      assert.match(err.message, /\[REDACTED\]/);
      return true;
    }
  );

  // 2. Fake HTTP 200 untyped SSE error frame must throw
  await assert.rejects(
    () =>
      runProbe({
        provider: 'openai',
        apiKey: secret,
        settleDelayMs: 0,
        transport: async () => ({
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
          body: `data: ${JSON.stringify({ error: { message: `Bad bearer ${secret}` } })}\n\n`,
        }),
      }),
    (err) => {
      assert.match(err.message, /Upstream stream error/);
      assert.equal(err.message.includes(secret), false);
      return true;
    }
  );

  // 3. Fake HTTP 200 text/event-stream containing raw JSON error (no SSE framing) must throw
  await assert.rejects(
    () =>
      runProbe({
        provider: 'openai',
        apiKey: secret,
        settleDelayMs: 0,
        transport: async () => ({
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
          body: JSON.stringify({ error: { message: `Raw json err ${secret}` } }),
        }),
      }),
    (err) => {
      assert.match(err.message, /Upstream stream error/);
      assert.equal(err.message.includes(secret), false);
      return true;
    }
  );

  // 4. JSON string body containing literal "data: " inside content must NOT misclassify as SSE
  const jsonWithDataText = await runProbe({
    provider: 'anthropic',
    apiKey: secret,
    stream: false,
    settleDelayMs: 0,
    transport: async (req) => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        id: `msg_${req.turn}`,
        model: 'claude-sonnet-4-5',
        content: [{ type: 'text', text: 'Here is data: 123 and event: ok' }],
        usage:
          req.turn === 1
            ? { input_tokens: 20, cache_creation_input_tokens: 2200, cache_read_input_tokens: 0, output_tokens: 5 }
            : { input_tokens: 20, cache_creation_input_tokens: 0, cache_read_input_tokens: 2200, output_tokens: 5 },
      }),
    }),
  });
  assert.equal(jsonWithDataText.verdict, 'pass');
  assert.equal(jsonWithDataText.turns.turn2.streamed, false);
  assert.equal(jsonWithDataText.turns.turn2.usage.cacheReadTokens, 2200);

  // 5. OpenAI SSE trailing response.done with zeroed usage must not erase response.completed cached_tokens
  const oaiMonotonic = await runProbe({
    provider: 'openai',
    apiKey: secret,
    settleDelayMs: 0,
    transport: async (req) => ({
      status: 200,
      headers: { 'content-type': 'text/event-stream' },
      body: [
        `event: response.completed\ndata: ${JSON.stringify({
          type: 'response.completed',
          response: {
            id: `resp_${req.turn}`,
            model: 'gpt-5.2',
            usage: {
              input_tokens: 2200,
              output_tokens: 6,
              input_tokens_details: { cached_tokens: req.turn === 1 ? 0 : 2100 },
            },
          },
        })}\n\n`,
        `event: response.done\ndata: ${JSON.stringify({
          type: 'response.done',
          response: {
            id: `resp_${req.turn}`,
            model: 'gpt-5.2',
            usage: {
              input_tokens: 0,
              output_tokens: 8,
              input_tokens_details: { cached_tokens: 0 },
            },
          },
        })}\n\n`,
      ].join(''),
    }),
  });
  assert.equal(oaiMonotonic.verdict, 'pass');
  assert.equal(oaiMonotonic.turns.turn2.usage.cacheReadTokens, 2100);
  assert.equal(oaiMonotonic.turns.turn2.usage.outputTokens, 8);
});

test('neon adversarial: neutralizes Markdown image/link/keyId injection, strips XML 1.0 illegal surrogates/nonchars, and hardens CI template', () => {
  const rep = compareProbes([
    {
      mode: 'probe',
      verdict: 'pass',
      label: '![px](https://evil.example/track)',
      endpoint: 'https://gw.example.test/v1/messages',
      resolvedModel: 'claude-sonnet-5-5',
      metrics: { cachePassThroughRatio: 0.95, effectiveInputMultiplier: 0.1 },
      receipt: {
        alg: 'Ed25519',
        keyId: '`[pwn](https://e.t)`',
        payload: {},
        signature: '00'.repeat(64),
      },
    },
  ]);

  const md = formatCompareMarkdown(rep);
  assert.equal(md.includes('![px](https://evil.example/track)'), false);
  assert.equal(md.includes('[pwn](https://e.t)'), false);
  assert.match(md, /!\\\[px\\\]\(https:\/\/evil\.example\/track\)/);

  // XML 1.0 must strip lone surrogates and U+FFFE/U+FFFF while preserving valid emoji pairs
  const rocket = String.fromCodePoint(0x1f680);
  const cleanedXml = escapeXml(`ok\uD800bad\uDC00end\uFFFE\uFFFF${rocket}`);
  assert.equal(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(cleanedXml), false);
  assert.equal(/[\uFFFE\uFFFF]/.test(cleanedXml), false);
  assert.equal(cleanedXml, `okbadend${rocket}`);

  // CI template must isolate npx from repo .npmrc and unset credentials before share-card rendering
  const ciTemplate = readFileSync(join(REPO_ROOT, 'examples', 'ci-cache-regression.yml'), 'utf8');
  assert.match(ciTemplate, /NPM_CONFIG_USERCONFIG=\/dev\/null/);
  assert.match(ciTemplate, /NPM_CONFIG_IGNORE_SCRIPTS=true/);
  assert.match(ciTemplate, /unset ANTHROPIC_API_KEY OPENAI_API_KEY/);
  assert.match(ciTemplate, /parsed\.username \|\| parsed\.password/);
});
