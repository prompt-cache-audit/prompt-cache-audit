// 10,000-case deterministic adversarial fuzzer for cacheaudit (strictly 7-bit ASCII, zero deps).
// Pounds:
//   1. src/redact.mjs (2,500 cases)
//   2. src/share-card.mjs & src/compare.mjs (2,500 cases)
//   3. src/receipt.mjs (2,000 cases)
//   4. src/pricing.mjs, src/probe.mjs & src/analyze.mjs (2,000 cases)
//   5. src/cli.mjs (1,000 cases)
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { analyzeLogs } from '../src/analyze.mjs';
import { runCli } from '../src/cli.mjs';
import {
  compareProbes,
  formatCompareMarkdown,
  loadCompareInputs,
  renderCompareCard,
} from '../src/compare.mjs';
import { calculateTurnEconomics, lookupModelPricing } from '../src/pricing.mjs';
import { evaluateProbeVerdict, resolveEndpointUrl, runProbe } from '../src/probe.mjs';
import {
  canonicalJson,
  loadPublicKeyFromFileOrString,
  loadReceiptFromFileOrJson,
  parseEd25519PublicKey,
  signReceipt,
  verifyReceipt,
} from '../src/receipt.mjs';
import {
  compileSecretSanitizer,
  extendSecretSanitizer,
  fingerprintSecret,
  redactSecret,
  sanitizeText,
  sanitizeUrl,
  validateEndpointUrl,
} from '../src/redact.mjs';
import {
  cleanSingleLine,
  escapeXml,
  extractShareCardModel,
  renderShareCard,
} from '../src/share-card.mjs';

function makeRng(seed) {
  let state = BigInt(seed) & ((1n << 64n) - 1n);
  return {
    next() {
      state ^= (state << 13n) & ((1n << 64n) - 1n);
      state ^= state >> 7n;
      state ^= (state << 17n) & ((1n << 64n) - 1n);
      return Number(state & 0x7fffffffn);
    },
    int(max) {
      return this.next() % max;
    },
    bool() {
      return (this.next() & 1) === 1;
    },
    pick(arr) {
      return arr[this.int(arr.length)];
    },
    token(len) {
      const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-';
      let out = '';
      for (let i = 0; i < len; i++) out += chars[this.int(chars.length)];
      return out;
    },
  };
}

// eslint-disable-next-line no-control-regex
const ILLEGAL_XML_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\uFFFE\uFFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

test('fuzz [1/5]: redact.mjs 2,500 deterministic adversarial cases', () => {
  const rng = makeRng(2026122501);
  const pemHead = '-----BEGIN ' + 'PRIVATE KEY-----';
  const pemTail = '-----END ' + 'PRIVATE KEY-----';

  for (let i = 0; i < 2500; i++) {
    const bucket = i % 5;
    if (bucket === 0) {
      // Overlapping, encoded, base64, and JSON-escaped secret parity
      const s1 = `tok_${rng.token(8)}+/=${rng.token(4)}`;
      const s2 = i % 10 === 0 ? s1.slice(3, 13) : `sec_${rng.token(10)}<>&`;
      const secrets = [s1, s2];
      const plan = compileSecretSanitizer(secrets);
      const ext = extendSecretSanitizer(plan, [`ext_${rng.token(8)}`]);
      const payload = [
        `raw=${s1}`,
        `uri=${encodeURIComponent(s1)}`,
        `b64=${Buffer.from(s1, 'utf8').toString('base64')}`,
        `b64u=${Buffer.from(s2, 'utf8').toString('base64url')}`,
        `json=${JSON.stringify(s2).slice(1, -1)}`,
        `html=${s2.replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026')}`,
        i % 25 === 0 ? 'X'.repeat(20000) + s1 : 'tail',
      ].join('|');

      const outPlan = sanitizeText(payload, plan);
      const outRaw = sanitizeText(payload, secrets);
      assert.equal(outPlan, outRaw);
      assert.equal(outPlan.includes(s1), false, 'raw s1 leaked');
      assert.equal(outPlan.includes(s2), false, 'raw s2 leaked');
      assert.equal(outPlan.includes(encodeURIComponent(s1)), false, 'uri s1 leaked');
      assert.equal(outPlan.includes(Buffer.from(s1, 'utf8').toString('base64')), false, 'b64 s1 leaked');
      assert.equal(typeof sanitizeText(payload, ext), 'string');
    } else if (bucket === 1) {
      // Generic patterns: underscore-prefixed sk-, ghp_, AKIA, 3-part JWT, PEM blocks
      const skTok = 'sk-' + rng.token(16);
      const ghTok = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2';
      const awsTok = 'AKIA' + '1234567890ABCDEF';
      const jwtTok = 'eyJ' + 'hbGciOiJub25lIn0.eyJzdWIiOiJ0ZXN0MTIzIn0.c2lnbmF0dXJlMTIz';
      const pemBody = `${pemHead}\nMIIB_SYNTH_${rng.token(12)}\n${pemTail}`;
      const sample = `u=_${skTok} g=${ghTok} a=${awsTok} j=${jwtTok} p=${pemBody} auth="Bearer ${rng.token(18)}"`;
      const out = sanitizeText(sample);
      assert.equal(out.includes(skTok), false, 'underscore-prefixed sk leaked');
      assert.equal(out.includes(ghTok), false, 'ghp token leaked');
      assert.equal(out.includes(awsTok), false, 'aws key leaked');
      assert.equal(out.includes(jwtTok), false, 'jwt leaked');
      assert.equal(out.includes('MIIB_SYNTH_'), false, 'pem leaked');
    } else if (bucket === 2) {
      // Forged __secretPlan object & non-string inputs must never crash
      const forged = rng.pick([{ __secretPlan: true }, { __secretPlan: true, variants: null }, null, 123, undefined]);
      assert.equal(sanitizeText('clean text', forged), 'clean text');
      assert.equal(sanitizeText(null, ['secret1234']), '');
      assert.equal(sanitizeText(12345, ['secret1234']), '');
      assert.equal(fingerprintSecret(''), null);
      assert.equal(redactSecret(''), '[EMPTY]');
      const r = redactSecret(`secret_${rng.token(12)}`);
      assert.ok(r.startsWith('[REDACTED len='));
    } else if (bucket === 3) {
      // sanitizeUrl on valid & malformed URLs with credentials/query/hash
      const pw = `pw_${rng.token(10)}`;
      const u1 = `https://alice:${pw}@gw.example.test/v1?api_key=${pw}&ok=1#access_token=${pw}`;
      const s1 = sanitizeUrl(u1, [pw]);
      assert.equal(s1.includes(pw), false);
      const badUrl = `https://bob:${pw}@bad host/v1?token=${pw}`;
      const s2 = sanitizeUrl(badUrl);
      assert.equal(s2.includes(pw), false, 'malformed URL credential leaked');
      assert.equal(typeof sanitizeUrl(Object.create(null)), 'string');
    } else {
      // validateEndpointUrl rejects controls, CRLF, backslashes, port 0, credentials, bad schemes
      const badEndpoints = [
        '',
        '   ',
        'ftp://gw.example.test/v1',
        'file:///etc/passwd',
        'javascript:alert(1)',
        'https://user:pass@gw.example.test/v1',
        'https://gw.example.test/v1\r\nX-Inject: 1',
        'https://gw.example.test/v1\n',
        'https://gw.example.test/v1\x00',
        'https://gw.example.test\\@evil.test/v1',
        'http://gw.example.test:0/v1',
        null,
        123,
      ];
      const cand = rng.pick(badEndpoints);
      assert.throws(() => validateEndpointUrl(cand));
      if (i % 20 === 4) {
        const good = validateEndpointUrl('https://gw.example.test:8443/v1');
        assert.equal(good.hostname, 'gw.example.test');
      }
    }
  }
});

test('fuzz [2/5]: share-card.mjs & compare.mjs 2,500 deterministic adversarial cases', () => {
  const rng = makeRng(2026122502);
  const xssPayloads = [
    '<script>alert(1)</script>',
    '" onload="alert(1)" data-x="',
    "'/><svg/onload=alert(1)>",
    ']]><foreignObject><script>x</script></foreignObject>',
    'gw\u0000\u0008\u001F\u007F\u202E\uD800\uFFFE|pipe|[md](javascript:1)',
    'a `code` ```bash\nrm -rf /```',
  ];
  const protoKeys = ['constructor', 'toString', '__proto__', 'valueOf', 'hasOwnProperty'];
  const weirdNums = [NaN, Infinity, -Infinity, true, false, -999, 0, 1e308, 'NaN', 'Infinity', '', null, undefined];
  const synthSecret = 'ca_fuzz_secret_99887766';

  for (let i = 0; i < 2500; i++) {
    const bucket = i % 5;
    if (bucket === 0) {
      // escapeXml + cleanSingleLine on XSS, controls, lone surrogates, null-proto, Symbol
      const raw = rng.pick([...xssPayloads, Object.create(null), Symbol('s'), null, 42]);
      const esc = escapeXml(raw);
      assert.equal(typeof esc, 'string');
      assert.equal(ILLEGAL_XML_RE.test(esc), false, 'illegal XML char survived escapeXml');
      assert.equal(esc.includes('<script'), false);
      const clean = cleanSingleLine(`${typeof raw === 'string' ? raw : 'ok'} ${synthSecret}`, 40, [synthSecret]);
      assert.equal(clean.includes(synthSecret), false);
      assert.equal(clean.includes('\n'), false);
      assert.equal(clean.includes('\r'), false);
    } else if (bucket === 1) {
      // Analyze-mode share card with prototype healthStatus, 1e308 overflow, bool coercion, XSS
      const hs = rng.pick([...protoKeys, 'healthy', 'degraded', 'bleeding', 'no_data', xssPayloads[0]]);
      const report = {
        mode: 'analyze',
        timestamp: rng.pick(['2026-12-26T00:00:00.000Z', 'bad-ts', NaN, 1766700000000]),
        summary: {
          healthStatus: hs,
          cacheHitRate: rng.pick([true, false, NaN, Infinity, -0.5, 0.85, 2.5]),
          warmCacheHitRate: rng.pick(weirdNums),
          estimatedSavingsUsd: rng.pick([1e308, -1e308, NaN, Infinity, 42.5, true]),
          effectiveInputMultiplier: rng.pick(weirdNums),
          effectiveDiscountRatio: rng.pick(weirdNums),
          cacheMissBleedUsd: rng.pick(weirdNums),
          bleedEvents: rng.pick(weirdNums),
          sessionsAnalyzed: rng.pick(weirdNums),
          turnsAnalyzed: rng.pick([0, 5, NaN, true]),
          tokens: {
            totalInput: rng.pick([1e308, 100000, 0, NaN, true]),
            cacheRead: rng.pick([1e308, 80000, 0, NaN]),
            cacheWrite5m: rng.pick([1e308, 10000, 0, Infinity]),
            cacheWrite1h: rng.pick([1e308, 5000, 0, NaN]),
            uncachedInput: rng.pick([1e308, 5000, 0, NaN]),
          },
        },
        byModel: [{ model: `${rng.pick(xssPayloads)} ${synthSecret}`, turns: rng.pick(weirdNums) }],
      };
      const model = extractShareCardModel(report, { secrets: [synthSecret] });
      assert.equal(Number.isFinite(model.estimatedSavingsUsd), true);
      if (report.summary.cacheHitRate === true) {
        assert.equal(model.cacheHitRate, 0, 'bool true must not coerce to 100% cache hit');
      }
      const svg = renderShareCard(report, {
        theme: rng.bool() ? 'dark' : 'light',
        title: `${rng.pick(xssPayloads)} ${synthSecret}`,
        label: rng.pick(xssPayloads),
        secrets: [synthSecret],
      });
      assert.ok(svg.startsWith('<?xml'));
      assert.equal(svg.includes('<script'), false);
      assert.equal(svg.includes('<foreignObject'), false);
      const outsideQuotedAttrs = svg.replace(/"[^"]*"/g, '""');
      assert.equal(/<[a-z][^>]*\bonload\s*=/i.test(outsideQuotedAttrs), false);
      assert.equal(svg.includes('width="NaN"'), false, 'NaN width leaked into SVG');
      assert.equal(svg.includes('cx="NaN"'), false);
      assert.equal(svg.includes(synthSecret), false);
      assert.equal(ILLEGAL_XML_RE.test(svg), false);
    } else if (bucket === 2) {
      // Probe-mode share card with prototype verdict, overflow savings, XSS
      const report = {
        mode: 'probe',
        provider: rng.pick(xssPayloads),
        endpoint: `https://u:${synthSecret}@gw.example.test/v1/messages`,
        resolvedModel: rng.pick(xssPayloads),
        verdict: rng.pick([...protoKeys, 'pass', 'warn', 'skimming', xssPayloads[1]]),
        pricing: { inputPerMTok: rng.pick([1e20, 3.0, NaN, Infinity, true]) },
        metrics: {
          cachePassThroughRatio: rng.pick([true, NaN, Infinity, 0.92, -1]),
          effectiveDiscountRatio: rng.pick([0, NaN, Infinity, 0.85]),
          effectiveInputMultiplier: rng.pick(weirdNums),
          ttftTurn1Ms: rng.pick([500, NaN, Infinity]),
          ttftTurn2Ms: rng.pick([120, NaN, Infinity]),
        },
        turns: {
          turn1: { usage: { cacheWrite5mTokens: rng.pick([1e308, 1000, NaN]) } },
          turn2: {
            usage: {
              totalInputTokens: rng.pick([1e308, 2000, 0, NaN]),
              cacheReadTokens: rng.pick([1e308, 1800, 0, NaN]),
              cacheWrite5mTokens: rng.pick([1e308, 0, NaN]),
              cacheWrite1hTokens: rng.pick([1e308, 0, NaN]),
              uncachedInputTokens: rng.pick([1e308, 200, 0, NaN]),
            },
          },
        },
      };
      const model = extractShareCardModel(report, { secrets: [synthSecret] });
      assert.equal(Number.isFinite(model.estimatedSavingsUsd), true);
      const svg = renderShareCard(report, { theme: rng.bool() ? 'dark' : 'light', secrets: [synthSecret] });
      assert.equal(svg.includes('<script'), false);
      assert.equal(svg.includes('width="NaN"'), false);
      assert.equal(svg.includes(synthSecret), false);
      assert.equal(ILLEGAL_XML_RE.test(svg), false);
    } else if (bucket === 3) {
      // compareProbes + formatCompareMarkdown + renderCompareCard with adversarial labels/metrics
      const entries = [
        {
          mode: 'probe',
          label: `${rng.pick(xssPayloads)} ${synthSecret}`,
          provider: rng.pick(['anthropic', 'openai', "bad';rm -rf /"]),
          endpoint: `https://user:${synthSecret}@gw-${i % 7}.example.test/v1/messages`,
          resolvedModel: rng.pick(xssPayloads),
          verdict: rng.pick(['pass', 'warn', 'skimming']),
          verdictSummary: rng.pick(xssPayloads),
          reasons: [rng.pick(xssPayloads)],
          metrics: {
            cachePassThroughRatio: rng.pick([0.95, 0, NaN, Infinity, -2, true]),
            effectiveDiscountRatio: rng.pick([0.85, 0, NaN, Infinity]),
            effectiveInputMultiplier: rng.pick([0.15, 1.0, NaN, Infinity, 1e12]),
            ttftTurn1Ms: rng.pick([700, NaN, Infinity, -5]),
            ttftTurn2Ms: rng.pick([180, NaN, Infinity, -5]),
          },
        },
      ];
      const cmp = compareProbes(entries, { aggregate: rng.bool(), secrets: [synthSecret] });
      const md = formatCompareMarkdown(cmp, { secrets: [synthSecret] });
      const svg = renderCompareCard(cmp, { theme: rng.bool() ? 'dark' : 'light', secrets: [synthSecret] });
      const [mdBody, mdRepro = ''] = md.split('## Reproduce Locally');
      assert.equal(md.includes(synthSecret), false);
      assert.equal(mdBody.includes('<script>'), false);
      assert.equal((mdRepro.match(/```/g) || []).length, 2, 'markdown code fence breakout');
      assert.equal(svg.includes(synthSecret), false);
      assert.equal(svg.includes('<script'), false);
      assert.equal(svg.includes('width="NaN"'), false);
      assert.equal(ILLEGAL_XML_RE.test(svg), false);
    } else {
      // Direct renderCompareCard / formatCompareMarkdown on hand-forged corrupted compare reports
      const forgedReport = {
        mode: 'compare',
        timestamp: 'bad',
        summary: {
          totalGateways: NaN,
          passCount: -5,
          warnCount: Infinity,
          skimmingCount: 'bad',
          verifiedCount: null,
          bestCacheHitRatio: NaN,
          bestEffectiveMultiplier: Infinity,
          minTtftTurn2Ms: NaN,
        },
        entries: [
          {
            rank: rng.pick([NaN, -1, Infinity, '"><script>alert(1)</script>', Object.create(null)]),
            label: rng.pick([Object.create(null), Symbol('lbl'), xssPayloads[0]]),
            host: 'gw.example.test',
            model: rng.pick([Object.create(null), xssPayloads[2]]),
            verdict: rng.pick([...protoKeys, 'skimming', 'pass']),
            runCount: rng.pick([NaN, -3, Infinity]),
            metrics: {
              cachePassThroughRatio: NaN,
              effectiveInputMultiplier: Infinity,
              effectiveCostPerMTokUsd: NaN,
              ttftTurn2Ms: NaN,
              latencyDriftMs: Infinity,
            },
            receiptVerification: rng.pick(['not-an-object', null, { status: 'invalid', reason: xssPayloads[0] }]),
          },
        ],
      };
      const md = formatCompareMarkdown(forgedReport);
      const svg = renderCompareCard(forgedReport);
      const [forgedBody, forgedRepro = ''] = md.split('## Reproduce Locally');
      assert.equal(forgedBody.includes('<script>'), false);
      assert.equal((forgedRepro.match(/```/g) || []).length, 2, 'forged markdown fence breakout');
      assert.equal(svg.includes('<script'), false);
      assert.equal(svg.includes('width="NaN"'), false);
      assert.equal(ILLEGAL_XML_RE.test(svg), false);
    }
  }
});

test('fuzz [3/5]: receipt.mjs 2,000 deterministic adversarial cases', () => {
  const rng = makeRng(2026122503);
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const { publicKey: otherPub } = generateKeyPairSync('ed25519');
  const pubInfo = parseEd25519PublicKey(publicKey);
  const pubHex = pubInfo.publicKeyHex;
  const pubPem = pubInfo.publicKeySpkiPem;
  const pubB64Url = Buffer.from(pubHex, 'hex').toString('base64url');
  const pubJwk = { kty: 'OKP', crv: 'Ed25519', x: pubB64Url };

  const basePayload = {
    version: 1,
    type: 'audit',
    id: 'rcpt-fuzz-001',
    mode: 'probe',
    probeRunId: 'run-fuzz-1',
    verdict: 'pass',
    keyFingerprint: 'sha256:112233445566',
    issuedAt: '2026-12-25T12:00:00.000Z',
  };
  const validReceipt = signReceipt(basePayload, privateKey);
  const matchingReport = {
    mode: 'probe',
    probeRunId: 'run-fuzz-1',
    verdict: 'pass',
    keyFingerprint: 'sha256:112233445566',
  };

  // Directory path rejection on file loaders
  const tmpDir = mkdtempSync(join(tmpdir(), 'ca-fuzz-rcpt-'));
  try {
    assert.throws(() => loadReceiptFromFileOrJson(tmpDir), /regular file/);
    assert.throws(() => loadPublicKeyFromFileOrString(tmpDir), /regular file/);
    assert.throws(() => loadCompareInputs([tmpDir]), /regular file/);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }

  for (let i = 0; i < 2000; i++) {
    const bucket = i % 5;
    if (bucket === 0) {
      // Valid verification across key formats + nowMs NaN/Infinity expiry bypass check
      const keyFmt = rng.pick([publicKey, pubHex, pubPem, pubB64Url, pubJwk, { keys: [pubJwk] }]);
      const ok = verifyReceipt(validReceipt, keyFmt, { report: matchingReport });
      assert.equal(ok.verified, true);
      // Old receipt with nowMs: NaN MUST NOT bypass maxAgeMs!
      const expired = verifyReceipt(validReceipt, pubHex, {
        maxAgeMs: 60_000,
        nowMs: rng.pick([NaN, Infinity, -Infinity]),
      });
      assert.equal(expired.verified, false, 'NaN/Inf nowMs bypassed maxAgeMs expiry check');
    } else if (bucket === 1) {
      // Tampered payload, signature, algorithm, keyId, or wrong key MUST fail closed
      const tampered = structuredClone(validReceipt);
      switch (i % 5) {
        case 0:
          tampered.payload.verdict = 'skimming';
          break;
        case 1:
          tampered.signature = 'A' + tampered.signature.slice(1);
          if (tampered.signature === validReceipt.signature) {
            tampered.signature = 'B' + tampered.signature.slice(1);
          }
          break;
        case 2:
          tampered.alg = rng.pick(['none', 'HS256', 'RS256', '', null]);
          break;
        case 3:
          tampered.keyId = '0000000000000000';
          break;
        default:
          break;
      }
      const keyUsed = i % 5 === 4 ? otherPub : pubHex;
      const res = verifyReceipt(tampered, keyUsed, { report: matchingReport });
      assert.equal(res.verified, false);
    } else if (bucket === 2) {
      // Cross-binding report tampering MUST fail closed
      const badReport = { ...matchingReport };
      switch (rng.int(4)) {
        case 0:
          badReport.mode = 'analyze';
          break;
        case 1:
          badReport.probeRunId = 'different-run';
          break;
        case 2:
          badReport.verdict = 'warn';
          break;
        default:
          badReport.keyFingerprint = 'sha256:ffffffffffff';
          break;
      }
      const res = verifyReceipt(validReceipt, pubHex, { report: badReport });
      assert.equal(res.verified, false);
    } else if (bucket === 3) {
      // canonicalJson rejects NaN, Infinity, BigInt, circular, deep nesting; handles -0 and Date
      assert.throws(() => canonicalJson({ x: NaN }));
      assert.throws(() => canonicalJson({ x: Infinity }));
      assert.throws(() => canonicalJson({ x: -Infinity }));
      assert.throws(() => canonicalJson({ x: 1n }));
      assert.equal(canonicalJson({ z: -0, a: 1 }), '{"a":1,"z":0}');
      assert.equal(
        canonicalJson({ d: new Date('2026-12-25T00:00:00.000Z') }),
        '{"d":"2026-12-25T00:00:00.000Z"}'
      );
      if (i % 40 === 3) {
        const circ = {};
        circ.self = circ;
        assert.throws(() => canonicalJson(circ));
      }
    } else {
      // Circular / deeply nested public key descriptor must fail cleanly without stack overflow
      const circKey = {};
      circKey.publicKey = circKey;
      const res1 = verifyReceipt(validReceipt, circKey);
      assert.equal(res1.verified, false);
      assert.equal(res1.reason, 'invalid_public_key');
      const malformed = rng.pick([null, [], 'not-a-receipt', { alg: 'Ed25519', payload: null, signature: 'x' }]);
      assert.equal(verifyReceipt(malformed, pubHex).verified, false);
    }
  }
});

test('fuzz [4/5]: pricing.mjs, probe.mjs (SSE/JSON) & analyze.mjs 2,000 deterministic cases', async () => {
  const rng = makeRng(2026122504);

  // 1,600 synchronous pricing + verdict + URL resolution cases
  const protoModels = ['toString', 'constructor', '__proto__', 'claude-sonnet-5-5', 'gpt-6-astra', 'custom/x', ''];
  for (let i = 0; i < 1600; i++) {
    const model = rng.pick(protoModels);
    const customPricing = rng.bool()
      ? {
          [model === '__proto__' ? 'other' : model]: {
            inputPerMTok: rng.pick([NaN, Infinity, -5, 3.0, 'bad', null]),
            outputPerMTok: rng.pick([NaN, -1, 15.0]),
            cacheReadMultiplier: rng.pick([NaN, Infinity, -0.5, 0.1]),
            cacheWrite5mMultiplier: rng.pick([NaN, -2, 1.25]),
            cacheWrite1hMultiplier: rng.pick([NaN, Infinity, 2.0]),
          },
        }
      : undefined;
    const p = lookupModelPricing(model, { customPricing });
    assert.equal(Number.isFinite(p.inputPerMTok) && p.inputPerMTok >= 0, true);
    assert.equal(Number.isFinite(p.outputPerMTok) && p.outputPerMTok >= 0, true);
    assert.equal(Number.isFinite(p.cacheReadMultiplier) && p.cacheReadMultiplier >= 0, true);

    const econ = calculateTurnEconomics({
      model,
      uncachedInputTokens: rng.pick([0, 1000, NaN, Infinity, -50, true, 1e308]),
      cacheReadTokens: rng.pick([0, 5000, NaN, Infinity, false]),
      cacheWrite5mTokens: rng.pick([0, 2000, NaN, -10]),
      cacheWrite1hTokens: rng.pick([0, 100, Infinity]),
      outputTokens: rng.pick([0, 200, NaN, true]),
      customPricing,
    });
    assert.equal(Number.isFinite(econ.effectiveInputMultiplier), true);
    assert.equal(Number.isFinite(econ.tokenImpliedDiscountRatio), true);
    assert.equal(Number.isFinite(econ.totalActualCostUsd), true);

    const v = evaluateProbeVerdict({
      provider: rng.bool() ? 'anthropic' : 'openai',
      turn1: {
        usage: { totalInputTokens: 2200, cacheReadTokens: 0, cacheWrite5mTokens: 2000, cacheWrite1hTokens: 0 },
        ttftMs: rng.pick([500, NaN, Infinity, 0]),
        totalLatencyMs: rng.pick([800, NaN]),
        billedCostUsd: rng.pick([null, 0.01, 0]),
      },
      turn2: {
        usage: { totalInputTokens: 2200, cacheReadTokens: rng.pick([0, 500, 2100]), cacheWrite5mTokens: 0, cacheWrite1hTokens: 0 },
        ttftMs: rng.pick([150, NaN, Infinity, 0]),
        totalLatencyMs: rng.pick([300, Infinity]),
        billedCostUsd: rng.pick([null, 0.002, 0.01]),
      },
      turn1Econ: econ,
      turn2Econ: econ,
    });
    assert.ok(['pass', 'warn', 'skimming'].includes(v.verdict));
    assert.equal(Number.isFinite(v.metrics.ttftTurn1Ms), true);
    assert.equal(Number.isFinite(v.metrics.ttftTurn2Ms), true);

    if (i % 8 === 0) {
      assert.throws(() => resolveEndpointUrl('anthropic', 'https://gw.example.test/v1\r\nBad: 1'));
    }
  }

  // 300 async offline runProbe SSE/JSON cases (prototype pollution, deep nesting, fake-200 errors)
  const secretKey = 'sk-fuzz-probe-secret-11223344';
  for (let i = 0; i < 300; i++) {
    const mode = i % 3;
    if (mode === 0) {
      // Prototype pollution + deep usage nesting in SSE stream
      let deep = { cached_tokens: 2000 };
      for (let d = 0; d < 25; d++) deep = { nested: deep };
      const ssePayload =
        'event: message_start\r\n' +
        'data: {"type":"message_start","message":{"id":"m1","model":"claude-sonnet-5-5","usage":{"input_tokens":100,"cache_read_input_tokens":2100,"__proto__":{"polluted":1},"constructor":{"prototype":{"polluted":2}},"deep":' +
        JSON.stringify(deep) +
        '}}}\r\n\r\n' +
        'event: content_block_delta\r\n' +
        'data: {"type":"content_block_delta","delta":{"text":"OK"}}\r\n\r\n';
      const report = await runProbe({
        provider: 'anthropic',
        baseUrl: 'https://gw.example.test',
        apiKey: secretKey,
        settleDelayMs: 0,
        transport: async () => ({
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
          body: ssePayload,
        }),
      });
      assert.equal(({}).polluted, undefined, 'Object.prototype polluted via SSE usage');
      assert.equal(JSON.stringify(report).includes(secretKey), false);
      assert.ok(['pass', 'warn', 'skimming'].includes(report.verdict));
    } else if (mode === 1) {
      // Fake HTTP 200 JSON error containing secret must reject and redact secret
      await assert.rejects(
        () =>
          runProbe({
            provider: 'openai',
            baseUrl: 'https://gw.example.test',
            apiKey: secretKey,
            settleDelayMs: 0,
            transport: async () => ({
              status: 200,
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ error: { message: `bad auth ${secretKey}` } }),
            }),
          }),
        (err) => {
          assert.equal(err.message.includes(secretKey), false, 'secret leaked in fake-200 error');
          return true;
        }
      );
    } else {
      // Malformed non-object usage / boolean tokens in JSON response must not crash
      const report = await runProbe({
        provider: 'openai',
        baseUrl: 'https://gw.example.test',
        apiKey: secretKey,
        settleDelayMs: 0,
        transport: async () => ({
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            id: 'resp-1',
            model: 'gpt-5.2',
            usage: rng.pick([
              'not-an-object',
              { input_tokens: true, cached_input_tokens: false, output_tokens: -5 },
              { input_tokens: 2200, input_tokens_details: { cached_tokens: 2100 }, output_tokens: 10 },
            ]),
          }),
        }),
      });
      assert.equal(Number.isFinite(report.metrics.cachePassThroughRatio), true);
    }
  }

  // 100 analyzeLogs JSONL fuzz cases on temp fixtures
  const tmpDir = mkdtempSync(join(tmpdir(), 'ca-fuzz-an-'));
  try {
    const claudeDir = join(tmpDir, 'claude');
    const codexDir = join(tmpDir, 'codex');
    mkdirSync(claudeDir, { recursive: true });
    mkdirSync(codexDir, { recursive: true });
    const claudeLines = [];
    const codexLines = [];
    for (let i = 0; i < 100; i++) {
      if (i % 4 === 0) {
        claudeLines.push('{broken-json');
        codexLines.push('not-json');
      } else {
        claudeLines.push(
          JSON.stringify({
            timestamp: '2026-12-25T10:00:00.000Z',
            sessionId: `s-${i % 5}`,
            message: {
              id: `msg-${i % 20}`,
              model: 'claude-sonnet-5-5',
              usage: {
                input_tokens: i % 3 === 0 ? true : 100,
                cache_read_input_tokens: i % 5 === 0 ? -50 : 2000,
                cache_creation_input_tokens: 500,
                output_tokens: 50,
              },
            },
          })
        );
        codexLines.push(
          JSON.stringify({
            timestamp: '2026-12-25T10:00:00.000Z',
            type: 'event_msg',
            payload: {
              type: 'token_count',
              info: {
                total_token_usage: {
                  input_tokens: (i + 1) * 1000,
                  cached_input_tokens: (i + 1) * 800,
                  output_tokens: (i + 1) * 20,
                  total_tokens: (i + 1) * 1020,
                },
              },
            },
          })
        );
      }
    }
    writeFileSync(join(claudeDir, 'fuzz.jsonl'), claudeLines.join('\n') + '\n', 'utf8');
    writeFileSync(join(codexDir, 'fuzz.jsonl'), codexLines.join('\n') + '\n', 'utf8');
    const res = await analyzeLogs({ claudeDir, codexDir, source: 'all' });
    assert.equal(res.mode, 'analyze');
    assert.equal(Number.isFinite(res.summary.cacheHitRate), true);
    assert.equal(Number.isFinite(res.summary.estimatedSavingsUsd), true);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('fuzz [5/5]: cli.mjs 1,000 deterministic flag & secret-redaction cases', async () => {
  const rng = makeRng(2026122505);
  const cliSecret = 'sk-cli-fuzz-secret-77889900';
  const badArgvs = [
    ['--probe', '--analyze'],
    ['--compare', '--probe'],
    ['--verify-receipt', '--probe'],
    ['--pubkey', 'a', '--public-key', 'b'],
    ['--out', 'x.svg'],
    ['--input', 'x.json'],
    ['--probe', '--api-key', cliSecret, '--timeout', 'NaN'],
    ['--probe', '--api-key', cliSecret, '--timeout', '-5'],
    ['--probe', '--api-key', cliSecret, '--prefix-tokens', ''],
    ['--probe', '--api-key', cliSecret, '--settle-ms', '-1'],
    ['--probe', '--api-key', cliSecret, '--base-url', 'https://gw.example.test/v1\r\nBad: 1'],
    ['--analyze', '--days', '0'],
    ['--analyze', '--days', 'Infinity'],
    ['--share-card', '--theme', 'neon-evil'],
    ['--share-card', '--json'],
    ['--verify-receipt', '--receipt', ''],
    ['--verify-receipt', '--pubkey', ''],
    ['--unknown-flag', `--api-key=${cliSecret}`],
    ['bogus-cmd', '--api-key', cliSecret],
    ['--version'],
    ['--help'],
  ];

  for (let i = 0; i < 1000; i++) {
    const argv = rng.pick(badArgvs);
    let out = '';
    let err = '';
    const rc = await runCli(argv, {
      stdout: { write(s) { out += s; } },
      stderr: { write(s) { err += s; } },
      env: { ANTHROPIC_API_KEY: cliSecret },
    });
    if (argv[0] === '--version' || argv[0] === '--help') {
      assert.equal(rc, 0);
    } else {
      assert.ok(rc === 1 || rc === 2, `unexpected exit code ${rc} for ${JSON.stringify(argv)}`);
    }
    assert.equal(out.includes(cliSecret), false, 'secret leaked to stdout');
    assert.equal(err.includes(cliSecret), false, 'secret leaked to stderr');
  }
});
