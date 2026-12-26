// High-kill-rate behavioral regression tests for Wave 3 mutation testing across
// receipt, probe, redact, compare, and CLI --strict trust boundaries.
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { runCli } from '../src/cli.mjs';
import { compareProbes, formatCompareMarkdown } from '../src/compare.mjs';
import { runProbe } from '../src/probe.mjs';
import { parseEd25519PublicKey, signReceipt, verifyReceipt } from '../src/receipt.mjs';
import { sanitizeText } from '../src/redact.mjs';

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

// Kills C1: maxAgeMs freshness enforcement must reject missing or invalid issuedAt timestamps.
test('mutation killer C1: verifyReceipt with maxAgeMs fails closed on missing or invalid issuedAt', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pub = parseEd25519PublicKey(publicKey).publicKeyHex;
  const nowMs = Date.parse('2026-12-25T16:00:00.000Z');

  for (const badTs of [undefined, null, '', 'not-a-timestamp']) {
    const payload = { id: 'rcpt-no-ts', mode: 'probe', verdict: 'pass' };
    if (badTs !== undefined) payload.issuedAt = badTs;
    const rcpt = signReceipt(payload, privateKey);
    const res = verifyReceipt(rcpt, pub, { maxAgeMs: 60_000, nowMs });
    assert.equal(res.verified, false, `issuedAt=${String(badTs)} must fail maxAgeMs check`);
    assert.equal(res.reason, 'receipt_expired');
  }

  // Exact boundary check: age === maxAgeMs passes; age === maxAgeMs + 1 expires.
  const exactRcpt = signReceipt({ id: 'rcpt-exact', issuedAt: nowMs - 60_000 }, privateKey);
  assert.equal(verifyReceipt(exactRcpt, pub, { maxAgeMs: 60_000, nowMs }).verified, true);
  assert.equal(verifyReceipt(exactRcpt, pub, { maxAgeMs: 60_000, nowMs: nowMs + 1 }).reason, 'receipt_expired');
});

// Kills C2: negligible (0 < ratio < 0.15) cache pass-through must be flagged as skimming, not warn.
test('mutation killer C2: runProbe classifies negligible (<15%) cache pass-through as skimming', async () => {
  const makeReportForCached = (cachedTokens) =>
    runProbe({
      provider: 'openai',
      apiKey: 'ca-mut-c2-test-key',
      stream: false,
      settleDelayMs: 0,
      transport: async (req) => ({
        status: 200,
        headers: { 'content-type': 'application/json' },
        ttftMs: 250,
        totalLatencyMs: 300,
        body: {
          model: 'gpt-5.2',
          usage: {
            input_tokens: 2000,
            output_tokens: 5,
            input_tokens_details: { cached_tokens: req.turn === 1 ? 0 : cachedTokens },
          },
        },
      }),
    });

  const negligible = await makeReportForCached(180); // 9.0% < 15%
  assert.equal(negligible.verdict, 'skimming');
  assert.ok(negligible.reasons.includes('negligible_cache_pass_through'));

  const boundaryWarn = await makeReportForCached(300); // 15.0% === threshold
  assert.equal(boundaryWarn.verdict, 'warn');
  assert.ok(boundaryWarn.reasons.includes('partial_cache_pass_through'));
});

// Kills C3: sanitizeSnippet must strip tailGuard BEFORE slicing to maxLen on >windowLen bodies.
test('mutation killer C3: runProbe strips tailGuard before maxLen clamp on >64KB error bodies', async () => {
  // Case B: cleaned.length <= 400 with truncatedInput === true; tailGuard=0 leaks 43 raw 'B' chars.
  const secretB = 'B'.repeat(2000);
  const bodyB = `${secretB.repeat(32)}sk-${'a'.repeat(1490)}${secretB}`;
  await assert.rejects(
    () =>
      runProbe({
        provider: 'anthropic',
        apiKey: secretB,
        settleDelayMs: 0,
        transport: async () => ({
          status: 502,
          headers: { 'content-type': 'text/plain' },
          body: bodyB,
        }),
      }),
    (err) => {
      assert.match(err.message, /HTTP 502/);
      assert.equal(err.message.includes('BBBBBBBB'), false, 'tailGuard=0 leaked truncated secret suffix');
      return true;
    }
  );

  // Case A: cleaned.length > 400 with huge repeated secret; stripping tailGuard first prevents raw prefix leak.
  const secretA = 'Q'.repeat(20_000);
  const bodyA = secretA.repeat(5);
  await assert.rejects(
    () =>
      runProbe({
        provider: 'anthropic',
        apiKey: secretA,
        settleDelayMs: 0,
        transport: async () => ({
          status: 500,
          headers: { 'content-type': 'text/plain' },
          body: bodyA,
        }),
      }),
    (err) => {
      assert.match(err.message, /HTTP 500/);
      assert.equal(err.message.includes('QQQQQQQQ'), false, 'tailGuard must run before maxLen slice');
      return true;
    }
  );
});

// Kills C4: sanitizeText must redact percent-encoded secrets echoed in logs or errors.
test('mutation killer C4: sanitizeText scrubs percent-encoded secrets alongside raw secrets', () => {
  const secret = 'tok+alpha/beta=gamma&delta';
  const encoded = encodeURIComponent(secret);
  assert.notEqual(encoded, secret);

  const dirty = `upstream rejected param=${encoded} and raw=${secret}`;
  const clean = sanitizeText(dirty, [secret]);
  assert.equal(clean.includes(encoded), false, 'percent-encoded secret must be scrubbed');
  assert.equal(clean.includes(secret), false, 'raw secret must be scrubbed');
  assert.equal(clean, 'upstream rejected param=[REDACTED] and raw=[REDACTED]');
});

// Kills C5: formatCompareMarkdown must escape HTML angle brackets in table cells, inline code, and flagged items.
test('mutation killer C5: formatCompareMarkdown escapes angle brackets in label, model, and summary', () => {
  const report = compareProbes([
    {
      mode: 'probe',
      schemaVersion: '1.0',
      timestamp: '2026-12-25T15:00:00.000Z',
      provider: 'anthropic',
      endpoint: 'https://md-escape.example.test/v1/messages',
      resolvedModel: 'claude<script>alert(1)</script>`x`',
      label: '<svg onload=1> | Relay',
      verdict: 'warn',
      verdictSummary: 'Warn <b>raw</b>',
      reasons: ['partial_cache_pass_through'],
      metrics: {
        cachePassThroughRatio: 0.5,
        effectiveDiscountRatio: 0.45,
        effectiveInputMultiplier: 0.55,
        ttftTurn1Ms: 700,
        ttftTurn2Ms: 400,
      },
      pricing: { inputPerMTok: 2.0 },
    },
  ]);
  const md = formatCompareMarkdown(report);
  const [mdBody] = md.split('## Reproduce Locally');
  assert.equal(mdBody.includes('<svg'), false);
  assert.equal(mdBody.includes('<script>'), false);
  assert.equal(mdBody.includes('<b>raw</b>'), false);
  assert.match(mdBody, /&lt;svg onload=1&gt; \\\| Relay/);
  assert.match(mdBody, /&lt;script&gt;alert\(1\)&lt;\/script&gt;'x'/);
  assert.match(mdBody, /&lt;b&gt;raw&lt;\/b&gt;/);
});

// Kills C6: --compare --strict must exit 2 when all verdicts are pass but an Ed25519 receipt is invalid.
test('mutation killer C6: CLI --compare --strict exits 2 on invalidReceiptCount > 0 even with all-pass verdicts', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-mut-c6-'));
  try {
    const trusted = generateKeyPairSync('ed25519');
    const attacker = generateKeyPairSync('ed25519');
    const pubPath = join(dir, 'trusted.pub.pem');
    writeFileSync(pubPath, `${parseEd25519PublicKey(trusted.publicKey).publicKeySpkiPem}\n`, 'utf8');

    const forged = signReceipt(
      { version: 1, type: 'audit', id: 'forged-pass', mode: 'probe', verdict: 'pass', issuedAt: '2026-12-25T15:00:00.000Z' },
      attacker.privateKey
    );
    const passPath = join(dir, 'all-pass-forged.json');
    writeFileSync(
      passPath,
      JSON.stringify({
        mode: 'probe',
        schemaVersion: '1.0',
        timestamp: '2026-12-25T15:00:00.000Z',
        provider: 'anthropic',
        endpoint: 'https://forged.example.test/v1/messages',
        resolvedModel: 'claude-sonnet-5-5',
        verdict: 'pass',
        reasons: ['cache_pass_through_verified'],
        metrics: {
          cachePassThroughRatio: 0.99,
          effectiveDiscountRatio: 0.94,
          effectiveInputMultiplier: 0.06,
          ttftTurn1Ms: 700,
          ttftTurn2Ms: 180,
        },
        pricing: { inputPerMTok: 2.0 },
        receipt: forged,
      }),
      'utf8'
    );

    const out = makeBufferStream();
    const code = await runCli(['--compare', passPath, '--pubkey', pubPath, '--strict', '--json'], {
      stdout: out,
      stderr: makeBufferStream(),
    });
    const parsed = JSON.parse(out.toString());
    assert.equal(parsed.summary.skimmingCount, 0);
    assert.equal(parsed.summary.warnCount, 0);
    assert.equal(parsed.summary.invalidReceiptCount, 1);
    assert.equal(code, 2, 'invalid Ed25519 receipt must fail closed with exit code 2 under --strict');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
