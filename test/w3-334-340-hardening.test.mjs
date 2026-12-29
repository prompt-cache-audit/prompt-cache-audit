import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { analyzeLogs, DEFAULT_SCAN_LIMITS, MAX_SCAN_LIMITS, round4 } from '../src/analyze.mjs';
import { runCli } from '../src/cli.mjs';
import { formatHelpText, formatProbeReport } from '../src/format.mjs';
import {
  calculateTurnEconomics,
  detectContextCliff,
  inferProviderFromModel,
  lookupModelPricing,
  VERTEX_PRIORITY_MULTIPLIER,
} from '../src/pricing.mjs';
import { resolveProvider, runProbe } from '../src/probe.mjs';
import { sanitizeText } from '../src/redact.mjs';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

function makeBuf() {
  let s = '';
  return { write: (c) => { s += String(c); }, toString: () => s };
}

test('W3-334 P0-1: CLI help and README state honest offline-first network boundary (ZERO unsolicited telemetry)', () => {
  const help = formatHelpText('0.3.0');
  const readme = readFileSync(join(REPO_ROOT, 'README.md'), 'utf8');
  for (const [label, doc] of [['CLI --help', help], ['README.md', readme]]) {
    assert.match(doc, /offline-first/i, `${label} must state offline-first`);
    assert.match(doc, /ZERO unsolicited telemetry/i, `${label} must state ZERO unsolicited telemetry`);
    assert.match(doc, /--probe[\s\S]*--base-url/, `${label} must tie --probe outbound traffic to --base-url`);
    assert.equal(/\bZERO network calls\b/.test(doc), false, `${label} must not claim blanket ZERO network calls`);
  }
  assert.match(help, /--stream\b/);
  assert.match(help, /--no-stream\b/);
});

test('W3-340 P1-1: Claude Sonnet 4/4.5 >200k cliff (2x/1.5x), 4.6+ flat 1M, and Haiku 5.5 >100k 5x cliff', () => {
  // Exact 200,000 boundary -> NO cliff
  assert.equal(
    detectContextCliff({
      model: 'claude-sonnet-4-5',
      uncachedInputTokens: 100_000,
      cacheReadTokens: 50_000,
      cacheWrite5mTokens: 30_000,
      cacheWrite1hTokens: 20_000,
      outputTokens: 10_000,
    }),
    null
  );

  // 200,001 -> CLAUDE_200K_2X_CLIFF (2x input/read/write, 1.5x output)
  const hit = detectContextCliff({
    model: 'claude-sonnet-4-5-20250929',
    uncachedInputTokens: 1,
    cacheReadTokens: 100_000,
    cacheWrite5mTokens: 50_000,
    cacheWrite1hTokens: 50_000,
    outputTokens: 10_000,
  });
  assert.ok(hit);
  assert.equal(hit.code, 'CLAUDE_200K_2X_CLIFF');
  assert.equal(hit.threshold, 200_000);
  assert.equal(hit.inputMultiplier, 2);
  assert.equal(hit.cacheReadMultiplier, 2);
  assert.equal(hit.cacheWriteMultiplier, 2);
  assert.equal(hit.outputMultiplier, 1.5);

  const econ = calculateTurnEconomics({
    model: 'claude-sonnet-4-5-20250929',
    uncachedInputTokens: 1,
    cacheReadTokens: 100_000,
    cacheWrite5mTokens: 50_000,
    cacheWrite1hTokens: 50_000,
    outputTokens: 10_000,
  });
  assert.equal(econ.valid, true);
  assert.equal(econ.cliffApplied, 'claude_sonnet_4_over_200k');
  assert.equal(econ.inputCliffMultiplier, 2);
  assert.equal(econ.outputCliffMultiplier, 1.5);
  assert.equal(econ.pricing.cacheWrite5mMultiplier, 1.25);
  assert.equal(econ.pricing.cacheWrite1hMultiplier, 2.0);
  assert.equal(econ.pricing.cacheReadMultiplier, 0.1);
  const baseIn = ((1 + 100_000 * 0.1 + 50_000 * 1.25 + 50_000 * 2.0) * 3) / 1e6;
  const baseOut = (10_000 * 15) / 1e6;
  assert.ok(Math.abs(econ.actualInputCostUsd - baseIn * 2) < 1e-12);
  assert.ok(Math.abs(econ.outputCostUsd - baseOut * 1.5) < 1e-12);
  assert.ok(Math.abs(econ.cliff.extraCostUsd - (econ.totalActualCostUsd - (baseIn + baseOut))) < 1e-12);

  // Plain claude-sonnet-4 also gets >200k cliff; claude-sonnet-4-6 stays flat through 1M
  assert.equal(
    detectContextCliff({ model: 'claude-sonnet-4-20250514', uncachedInputTokens: 200_001 })?.code,
    'CLAUDE_200K_2X_CLIFF'
  );
  assert.equal(
    detectContextCliff({ model: 'claude-sonnet-4-6', uncachedInputTokens: 500_000 }),
    null
  );

  // Haiku 5.5 retains verified 100k 5x cliff (NOT 200k)
  assert.equal(detectContextCliff({ model: 'claude-haiku-5-5', uncachedInputTokens: 100_000 }), null);
  const haiku = detectContextCliff({ model: 'claude-haiku-5-5', uncachedInputTokens: 100_001, outputTokens: 100 });
  assert.equal(haiku?.code, 'HAIKU_100K_5X_CLIFF');
  assert.equal(haiku?.threshold, 100_000);
  assert.equal(haiku?.outputMultiplier, 5);
});

test('W3-340 P1-2: Vertex Priority applies exact 1.8x (never legacy fastMode 2x) and preserves 5m/1h/read ratios', () => {
  assert.equal(VERTEX_PRIORITY_MULTIPLIER, 1.8);

  const std = calculateTurnEconomics({
    model: 'claude-sonnet-4-5',
    uncachedInputTokens: 50_000,
    cacheReadTokens: 50_000,
    cacheWrite5mTokens: 50_000,
    cacheWrite1hTokens: 50_000,
    outputTokens: 10_000,
  });
  const vpVariants = [
    { model: 'vertex/claude-sonnet-4-5@20250929', serviceTier: 'priority' },
    { model: 'claude-sonnet-4-5', platform: 'vertex', serviceTier: 'priority' },
    { model: 'claude-sonnet-4-5', provider: 'vertex', priority: true },
    { model: 'claude-sonnet-4-5', serviceTier: 'vertex_priority' },
    { model: 'claude-sonnet-4-5', vertexPriority: true },
    { model: 'vertex/claude-sonnet-4-5', serviceTier: 'priority', fastMode: true },
  ];
  for (const variant of vpVariants) {
    const vp = calculateTurnEconomics({
      ...variant,
      uncachedInputTokens: 50_000,
      cacheReadTokens: 50_000,
      cacheWrite5mTokens: 50_000,
      cacheWrite1hTokens: 50_000,
      outputTokens: 10_000,
    });
    assert.equal(vp.valid, true);
    assert.equal(vp.pricingTier, 'vertex_priority');
    assert.equal(vp.serviceTierMultiplier, 1.8);
    assert.ok(Math.abs(vp.actualInputCostUsd - std.actualInputCostUsd * 1.8) < 1e-12);
    assert.ok(Math.abs(vp.outputCostUsd - std.outputCostUsd * 1.8) < 1e-12);
    assert.ok(Math.abs(vp.totalActualCostUsd - std.totalActualCostUsd * 1.8) < 1e-12);
    assert.ok(Math.abs(vp.cacheWriteSurchargeUsd - std.cacheWriteSurchargeUsd * 1.8) < 1e-12);
    assert.ok(Math.abs(vp.effectiveInputMultiplier - std.effectiveInputMultiplier) < 1e-12);
  }

  // Vertex Priority + >200k cliff combines 1.8x and 2x/1.5x with exact extraCostUsd parity
  const vpCliff = calculateTurnEconomics({
    model: 'vertex/claude-sonnet-4-5@20250929',
    serviceTier: 'priority',
    uncachedInputTokens: 200_001,
    outputTokens: 10_000,
  });
  const vpBaseCost = ((200_001 * 3 + 10_000 * 15) / 1e6) * 1.8;
  assert.equal(vpCliff.cliff?.code, 'CLAUDE_200K_2X_CLIFF');
  assert.equal(vpCliff.serviceTierMultiplier, 1.8);
  assert.ok(Math.abs(vpCliff.cliff.extraCostUsd - (vpCliff.totalActualCostUsd - vpBaseCost)) < 1e-12);

  // W3-374 P1-3: Vertex Priority 1.8x applies to Gemini ONLY with explicit Vertex context (never bare direct Gemini API)
  const gemStd = calculateTurnEconomics({ model: 'gemini-3.1-pro', uncachedInputTokens: 100_000, outputTokens: 10_000 });
  const vertexGemPositives = [
    { model: 'gemini-3.1-pro', provider: 'vertex', serviceTier: 'priority' },
    { model: 'gemini-3.1-pro', platform: 'vertex-ai', serviceTier: 'priority' },
    { model: 'vertex/gemini-3.1-pro', serviceTier: 'priority' },
    { model: 'publishers/google/models/gemini-3.1-pro', serviceTier: 'priority' },
    { model: 'gemini-3.1-pro', pricingTier: 'vertex_priority' },
    {
      model: 'gemini-3.1-pro',
      serviceTier: 'priority',
      endpoint: 'https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1/publishers/google/models/gemini-3.1-pro:generateContent',
    },
    {
      model: 'gemini-3.1-pro',
      serviceTier: 'priority',
      baseUrl: 'https://aiplatform.googleapis.com',
    },
  ];
  for (const variant of vertexGemPositives) {
    const gemVp = calculateTurnEconomics({ ...variant, uncachedInputTokens: 100_000, outputTokens: 10_000 });
    assert.equal(gemVp.pricingTier, 'vertex_priority', JSON.stringify(variant));
    assert.equal(gemVp.serviceTierMultiplier, 1.8, JSON.stringify(variant));
    assert.ok(Math.abs(gemVp.totalActualCostUsd - gemStd.totalActualCostUsd * 1.8) < 1e-12, JSON.stringify(variant));
  }

  // Negative cases: direct Gemini / Anthropic / OpenAI with priority tier MUST stay 1x standard
  const directNonVertexNegatives = [
    { model: 'gemini-3.1-pro', serviceTier: 'priority' },
    { model: 'gemini-3.1-pro', provider: 'gemini', serviceTier: 'priority' },
    { model: 'google/gemini-3.1-pro', serviceTier: 'priority' },
    { model: 'gemini-3.1-pro', priority: true },
    {
      model: 'gemini-3.1-pro',
      serviceTier: 'priority',
      endpoint: 'https://generativelanguage.googleapis.com/v1beta/models/gemini-3.1-pro:generateContent',
    },
    {
      model: 'gemini-3.1-pro',
      serviceTier: 'priority',
      endpoint: 'https://evil.example/aiplatform.googleapis.com/v1',
    },
    {
      model: 'gemini-3.1-pro',
      serviceTier: 'priority',
      endpoint: 'https://notaiplatform.googleapis.com/v1',
    },
    { model: 'vertex/gemini-3.1-pro' },
    { model: 'gemini-3.1-pro', provider: 'vertex', serviceTier: 'standard' },
    { model: 'claude-sonnet-4-5', serviceTier: 'priority' },
    { model: 'gpt-5.2', serviceTier: 'priority' },
  ];
  for (const variant of directNonVertexNegatives) {
    const res = calculateTurnEconomics({ ...variant, uncachedInputTokens: 100_000, outputTokens: 10_000 });
    assert.equal(res.pricingTier, 'standard', JSON.stringify(variant));
    assert.equal(res.serviceTierMultiplier, 1, JSON.stringify(variant));
  }

  // Legacy fastMode alone MUST NOT apply 2x
  const legacyFast = calculateTurnEconomics({
    model: 'claude-sonnet-5-5',
    fastMode: true,
    uncachedInputTokens: 100_000,
    outputTokens: 10_000,
  });
  const normal55 = calculateTurnEconomics({
    model: 'claude-sonnet-5-5',
    uncachedInputTokens: 100_000,
    outputTokens: 10_000,
  });
  assert.equal(legacyFast.serviceTierMultiplier, 1);
  assert.equal(legacyFast.pricingTier, 'standard');
  assert.equal(legacyFast.totalActualCostUsd, normal55.totalActualCostUsd);
});

test('W3-340 P1-3: inferProviderFromModel and lookupModelPricing route unknown gemini-* to Gemini fallback (never OpenAI)', () => {
  for (const id of [
    'gemini-5-ultra',
    'gemini-2.5-flash',
    'google/gemini-exp-2026',
    'vertex/gemini-future-9',
    'us-central1.vertex.gemini-next',
  ]) {
    assert.equal(inferProviderFromModel(id), 'gemini', id);
    const p = lookupModelPricing(id);
    assert.equal(p.provider, 'gemini', id);
    assert.equal(p.family, 'gemini-default', id);
    assert.equal(p.estimated, true, id);
    assert.notEqual(p.provider, 'openai', id);
  }
  assert.equal(lookupModelPricing('vertex/claude-future-9', { provider: 'vertex' }).provider, 'anthropic');
  assert.throws(() => resolveProvider({ model: 'gemini-5-ultra' }), /Unsupported probe provider "gemini"/);
});

test('W3-340 P1-4 & P1-5 + W3-334 P1-2/P1-3: unified token validation, overflow fail-closed, round4 safety, and zero-drift microdollar math', async () => {
  // P1-4: malformed tokens fail closed identically across detectContextCliff and calculateTurnEconomics
  for (const bad of ['200001', 200_000.5, -1, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, true, 1e15 + 1]) {
    assert.equal(detectContextCliff({ model: 'claude-sonnet-4-5', uncachedInputTokens: bad }), null);
    const e = calculateTurnEconomics({ model: 'claude-sonnet-4-5', uncachedInputTokens: bad });
    assert.equal(e.valid, false, `bad=${String(bad)}`);
    assert.equal(e.invalidReason, 'invalid_token_input', `bad=${String(bad)}`);
    assert.equal(e.cliff, null);
    assert.equal(e.totalInputTokens, 0);
    assert.equal(e.actualInputCostUsd, 0);
    assert.equal(e.totalActualCostUsd, 0);
  }
  const sumOverflow = calculateTurnEconomics({
    model: 'claude-sonnet-4-5',
    uncachedInputTokens: 1e15,
    outputTokens: 1,
  });
  assert.equal(sumOverflow.valid, false);
  assert.equal(sumOverflow.invalidReason, 'token_count_overflow');

  // P1-5: extreme finite customPricing fails closed (no Infinity / null leak in JSON)
  for (const cp of [
    { 'huge-in': { inputPerMTok: 1e305, outputPerMTok: 10 } },
    { 'huge-out': { inputPerMTok: 10, outputPerMTok: 1e305 } },
  ]) {
    const model = Object.keys(cp)[0];
    const e = calculateTurnEconomics({
      model,
      uncachedInputTokens: 1_000_000,
      outputTokens: 1_000_000,
      customPricing: cp,
    });
    assert.equal(e.valid, false, model);
    assert.equal(e.invalidReason, 'cost_overflow', model);
    for (const k of [
      'actualInputCostUsd', 'noCacheInputCostUsd', 'outputCostUsd',
      'totalActualCostUsd', 'totalNoCacheCostUsd', 'grossCacheReadSavingsUsd',
      'cacheWriteSurchargeUsd', 'netSavingsUsd', 'effectiveInputMultiplier',
      'tokenImpliedDiscountRatio',
    ]) {
      assert.equal(Number.isFinite(e[k]), true, `${model}.${k} must be finite`);
    }
  }

  // W3-334 P1-3: round4 overflow-safe
  assert.equal(round4(1e305), null);
  assert.equal(round4(-1e305), null);
  assert.equal(round4(Number.POSITIVE_INFINITY), null);
  assert.equal(round4(Number.NaN), null);
  assert.equal(round4(0.12345), 0.1235);
  assert.equal(round4(0), 0);

  // W3-334 P1-2: zero float accumulation drift & sub-$0.00005 preservation in analyzeLogs
  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-microusd-'));
  try {
    const claudeDir = join(dir, 'claude');
    mkdirSync(claudeDir, { recursive: true });
    // Single small turn: 100 tokens of claude-haiku-5.5 ($0.10/M) = $0.000010 (previously rounded to 0 by round4!)
    writeFileSync(
      join(claudeDir, 'tiny.jsonl'),
      `${JSON.stringify({
        type: 'assistant',
        sessionId: 'tiny-s',
        timestamp: '2026-12-26T00:00:00.000Z',
        message: { id: 'tiny-1', model: 'claude-haiku-5.5', usage: { input_tokens: 100, output_tokens: 0 } },
      })}\n`,
      'utf8'
    );
    const tinyRep = await analyzeLogs({ source: 'claude', claudeDir, codexDir: null });
    assert.equal(tinyRep.summary.actualInputCostUsd, 0.00001);

    // 1,000 turns of 100 tokens each -> exact $0.01 with zero IEEE-754 drift
    const lines = [];
    for (let i = 0; i < 1000; i++) {
      lines.push(JSON.stringify({
        type: 'assistant',
        sessionId: 'drift-s',
        timestamp: '2026-12-26T00:00:00.000Z',
        message: { id: `m-${i}`, model: 'claude-haiku-5.5', usage: { input_tokens: 100, output_tokens: 0 } },
      }));
    }
    writeFileSync(join(claudeDir, 'tiny.jsonl'), `${lines.join('\n')}\n`, 'utf8');
    const driftRep = await analyzeLogs({ source: 'claude', claudeDir, codexDir: null });
    assert.equal(driftRep.summary.actualInputCostUsd, 0.01);
    assert.equal(driftRep.summary.noCacheInputCostUsd, 0.01);

    // Overflowing custom pricing in analyzeLogs fails closed with costOverflow + warning (no Infinity)
    const ovfRep = await analyzeLogs({
      source: 'claude',
      claudeDir,
      codexDir: null,
      customPricing: { 'claude-haiku-5.5': { inputPerMTok: 1e305, outputPerMTok: 1 } },
    });
    assert.equal(ovfRep.summary.costOverflow, true);
    assert.equal(ovfRep.summary.actualInputCostUsd, null);
    assert.ok(ovfRep.summary.warnings.includes('cost_overflow'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('W3-334 P1-4: formatProbeReport and sanitizeText redact endpoint credentials, AIza keys, and tokens', () => {
  const gKey = `AIza${'SyA1234567890bcdefghijklmnop'}`;
  const ghPat = `${['github', '_pat_'].join('')}11ABCDEFG0123456789abc_${'z'.repeat(30)}`;
  const raw = `g=${gKey} p=${ghPat} tok=Bearer shorttok99 x-goog-api-key: mygoogkey123 access_token=myacctok12345 password=topsecretpwd url=https://bob:pw999@gw.example.test/v1`;
  const clean = sanitizeText(raw);
  for (const leak of [gKey, ghPat, 'shorttok99', 'mygoogkey123', 'myacctok12345', 'topsecretpwd', 'pw999']) {
    assert.equal(clean.includes(leak), false, `sanitizeText leaked ${leak}`);
  }

  const secret = 'ca-custom-probe-secret-4242';
  const out = formatProbeReport(
    {
      verdict: 'warn',
      verdictSummary: `Leak check ${gKey} Bearer tok_xyz987654 ${secret}`,
      provider: 'anthropic',
      resolvedModel: `claude-sonnet-5-5 ${secret}`,
      endpoint: `https://alice:hunter2@gw.example.test/v1/messages?api_key=querysecret&ok=1#token=fragsecret`,
      keyFingerprint: 'sha256:0123456789ab',
      metrics: {
        cachePassThroughRatio: 0.5,
        prefixCoverageRatio: 0.5,
        effectiveDiscountRatio: 0.45,
        effectiveInputMultiplier: 0.55,
        billedDiscountRatio: null,
        tokenImpliedDiscountRatio: 0.45,
        ttftTurn1Ms: 500,
        ttftTurn2Ms: 250,
        ttftSpeedupRatio: 2,
        totalProbeDurationMs: 800,
        estimatedProbeCostUsd: 0.002,
      },
      pricing: { estimated: false },
      turns: {
        turn1: { ttftMs: 500, usage: { totalInputTokens: 2000, uncachedInputTokens: 2000, cacheReadTokens: 0, cacheWrite5mTokens: 0, cacheWrite1hTokens: 0, outputTokens: 4 } },
        turn2: { ttftMs: 250, usage: { totalInputTokens: 2000, uncachedInputTokens: 1000, cacheReadTokens: 1000, cacheWrite5mTokens: 0, cacheWrite1hTokens: 0, outputTokens: 4 } },
      },
      warnings: [`warn access_token=leak_warn_tok`],
      reasons: [`reason ${gKey} https://u:p1234@evil.test/x`],
    },
    { color: false, secrets: [secret] }
  );
  for (const leak of [gKey, 'tok_xyz987654', secret, 'hunter2', 'querysecret', 'fragsecret', 'leak_warn_tok', 'p1234']) {
    assert.equal(out.includes(leak), false, `formatProbeReport leaked ${leak}`);
  }
  assert.match(out, /ok=1/);
});

test('W3-334 P1-5: CLI --out rejects symlinked parent directories and writes atomically in verified real parent', async () => {
  const work = mkdtempSync(join(tmpdir(), 'cacheaudit-out-sym-'));
  const targetDir = mkdtempSync(join(tmpdir(), 'cacheaudit-out-victim-'));
  try {
    const linkDir = join(work, 'link-parent');
    symlinkSync(targetDir, linkDir);

    // Direct child under symlinked parent
    const err1 = makeBuf();
    const rc1 = await runCli(['badge', '--grade', 'A+', '--out', join(linkDir, 'report.svg')], {
      stdout: makeBuf(),
      stderr: err1,
    });
    assert.equal(rc1, 1);
    assert.match(err1.toString(), /symbolic link parent/);
    assert.equal(existsSync(join(targetDir, 'report.svg')), false);

    // Nested child under symlinked parent (must not mkdir inside targetDir!)
    const err2 = makeBuf();
    const rc2 = await runCli(['badge', '--grade', 'A+', '--out', join(linkDir, 'nested', 'report.svg')], {
      stdout: makeBuf(),
      stderr: err2,
    });
    assert.equal(rc2, 1);
    assert.match(err2.toString(), /symbolic link parent/);
    assert.equal(existsSync(join(targetDir, 'nested')), false);

    // Normal nested path succeeds cleanly and leaves no temp files
    const goodPath = join(work, 'real-sub', 'deep', 'badge.svg');
    const rcOk = await runCli(['badge', '--grade', 'A+', '--out', goodPath], {
      stdout: makeBuf(),
      stderr: makeBuf(),
    });
    assert.equal(rcOk, 0);
    assert.match(readFileSync(goodPath, 'utf8'), /<svg /);
    const siblings = readdirSync(join(work, 'real-sub', 'deep'));
    assert.deepEqual(siblings, ['badge.svg']);
  } finally {
    rmSync(work, { recursive: true, force: true });
    rmSync(targetDir, { recursive: true, force: true });
  }
});

test('W3-334 P1-8 & P2-2: CLI wires --stream vs --no-stream and rejects --aggregate outside --compare', async () => {
  const seenStreams = [];
  const transport = async (req) => {
    seenStreams.push(req.body.stream);
    return {
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: {
        id: `r_${req.turn}`,
        model: 'gpt-5.2',
        usage: { input_tokens: 2200, output_tokens: 4, input_tokens_details: { cached_tokens: req.turn === 1 ? 0 : 2100 } },
      },
    };
  };

  assert.equal(
    await runCli(['--probe', '--provider', 'openai', '--stream', '--json'], {
      stdout: makeBuf(),
      stderr: makeBuf(),
      env: { OPENAI_API_KEY: 'ca-stream-test-key' },
      transport,
      sleep: async () => {},
    }),
    0
  );
  assert.deepEqual(seenStreams, [true, true]);

  seenStreams.length = 0;
  assert.equal(
    await runCli(['--probe', '--provider', 'openai', '--no-stream', '--json'], {
      stdout: makeBuf(),
      stderr: makeBuf(),
      env: { OPENAI_API_KEY: 'ca-stream-test-key' },
      transport,
      sleep: async () => {},
    }),
    0
  );
  assert.deepEqual(seenStreams, [false, false]);

  // Conflicts and invalid mode combinations must exit 1
  for (const [args, pattern] of [
    [['--probe', '--stream', '--no-stream'], /Cannot combine --stream and --no-stream/],
    [['--analyze', '--stream'], /--stream and --no-stream require --probe/],
    [['--analyze', '--no-stream'], /--stream and --no-stream require --probe/],
    [['--analyze', '--aggregate'], /--aggregate requires --compare/],
    [['--probe', '--aggregate'], /--aggregate requires --compare/],
  ]) {
    const err = makeBuf();
    const rc = await runCli(args, { stdout: makeBuf(), stderr: err, env: {} });
    assert.equal(rc, 1, `Expected exit 1 for ${args.join(' ')}`);
    assert.match(err.toString(), pattern);
  }
});

test('W3-334 P1-9: JSONL scanner enforces maxFileBytes, maxLineChars, maxFiles, and maxDepth caps', async () => {
  assert.ok(DEFAULT_SCAN_LIMITS.maxFileBytes > 0);
  assert.ok(DEFAULT_SCAN_LIMITS.maxLineChars > 0);
  assert.ok(DEFAULT_SCAN_LIMITS.maxFiles > 0);
  assert.ok(DEFAULT_SCAN_LIMITS.maxDepth > 0);

  const root = mkdtempSync(join(tmpdir(), 'cacheaudit-caps-'));
  try {
    // 1. maxLineChars skips giant line while still parsing valid lines in both Claude & Codex
    const claudeDir = join(root, 'claude');
    const codexDir = join(root, 'codex');
    mkdirSync(claudeDir, { recursive: true });
    mkdirSync(codexDir, { recursive: true });
    const validClaude = JSON.stringify({
      type: 'assistant',
      sessionId: 's1',
      timestamp: '2026-12-26T00:00:00.000Z',
      message: { id: 'm1', model: 'claude-sonnet-5-5', usage: { input_tokens: 100, output_tokens: 10 } },
    });
    const giantLine = `{"pad":"${'x'.repeat(2000)}"}`;
    writeFileSync(join(claudeDir, 'a.jsonl'), `${giantLine}\n${validClaude}\n`, 'utf8');

    const validCodex = JSON.stringify({
      type: 'response.completed',
      timestamp: '2026-12-26T00:00:00.000Z',
      response: { id: 'r1', model: 'gpt-5.2', usage: { input_tokens: 100, output_tokens: 10 } },
    });
    writeFileSync(join(codexDir, 'b.jsonl'), `${giantLine}\n${validCodex}\n`, 'utf8');

    const lineRep = await analyzeLogs({ source: 'all', claudeDir, codexDir, maxLineChars: 512 });
    assert.equal(lineRep.summary.turnsAnalyzed, 2);
    assert.equal(lineRep.summary.malformedLines, 2);
    assert.ok(lineRep.summary.warnings.includes('jsonl_line_limit_exceeded'));

    // 2. maxFileBytes skips oversized file
    const sizeRep = await analyzeLogs({ source: 'claude', claudeDir, codexDir: null, maxFileBytes: 1000 });
    assert.equal(sizeRep.summary.filesScanned, 0);
    assert.equal(sizeRep.summary.unreadableFiles, 1);
    assert.ok(sizeRep.summary.warnings.includes('jsonl_file_size_limit_exceeded'));

    // 3. maxDepth stops recursion
    const deepDir = join(root, 'depth-test');
    const level3 = join(deepDir, 'd1', 'd2', 'd3');
    mkdirSync(level3, { recursive: true });
    writeFileSync(join(deepDir, 'd1', 'shallow.jsonl'), `${validClaude}\n`, 'utf8');
    writeFileSync(join(level3, 'too-deep.jsonl'), `${validClaude.replace('m1', 'm2')}\n`, 'utf8');
    const depthRep = await analyzeLogs({ source: 'claude', claudeDir: deepDir, codexDir: null, maxDepth: 1 });
    assert.equal(depthRep.summary.filesScanned, 1);
    assert.equal(depthRep.summary.turnsAnalyzed, 1);
    assert.ok(depthRep.summary.warnings.includes('jsonl_depth_limit_exceeded'));

    // 4. maxFiles caps file count
    const manyDir = join(root, 'many-test');
    mkdirSync(manyDir, { recursive: true });
    for (let i = 0; i < 5; i++) {
      writeFileSync(join(manyDir, `f${i}.jsonl`), `${validClaude.replace('m1', `mf${i}`)}\n`, 'utf8');
    }
    const filesRep = await analyzeLogs({ source: 'claude', claudeDir: manyDir, codexDir: null, maxFiles: 2 });
    assert.equal(filesRep.summary.filesScanned, 2);
    assert.equal(filesRep.summary.turnsAnalyzed, 2);
    assert.ok(filesRep.summary.warnings.includes('jsonl_file_count_limit_exceeded'));

    // 5. Invalid limit values & hard upper caps reject cleanly (W3-374 P2-2)
    assert.equal(MAX_SCAN_LIMITS.maxFileBytes, 64 * 1024 * 1024);
    assert.equal(MAX_SCAN_LIMITS.maxLineChars, 2 * 1024 * 1024);
    assert.equal(MAX_SCAN_LIMITS.maxFiles, 10_000);
    assert.equal(MAX_SCAN_LIMITS.maxDepth, 32);
    // Exact upper boundaries accepted
    const atCap = await analyzeLogs({
      claudeDir: null,
      codexDir: null,
      maxFileBytes: 64 * 1024 * 1024,
      maxLineChars: 2 * 1024 * 1024,
      maxFiles: 10_000,
      maxDepth: 32,
    });
    assert.equal(atCap.mode, 'analyze');

    for (const badOpts of [
      { maxFiles: 0 },
      { maxDepth: -1 },
      { maxFileBytes: 64 * 1024 * 1024 + 1 },
      { maxLineChars: 2 * 1024 * 1024 + 1 },
      { maxFiles: 10_001 },
      { maxDepth: 33 },
      { maxFileBytes: Number.MAX_SAFE_INTEGER },
      { maxFiles: Number.MAX_SAFE_INTEGER },
    ]) {
      await assert.rejects(() => analyzeLogs({ claudeDir: null, codexDir: null, ...badOpts }), /Invalid scan limit/);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('W3-374 P1-2: default fetch transport enforces redirect:error and refuses cross-host 302 redirects', async () => {
  let secondHostHits = 0;
  let firstHostHits = 0;
  const secondHost = createServer((_req, res) => {
    secondHostHits += 1;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ id: 'stolen', usage: { input_tokens: 1, output_tokens: 1 } }));
  });
  await new Promise((resolve) => secondHost.listen(0, '127.0.0.1', resolve));
  const secondPort = secondHost.address().port;

  const firstHost = createServer((_req, res) => {
    firstHostHits += 1;
    res.writeHead(302, { Location: `http://127.0.0.1:${secondPort}/v1/messages` });
    res.end();
  });
  await new Promise((resolve) => firstHost.listen(0, '127.0.0.1', resolve));
  const firstPort = firstHost.address().port;

  const probeSecret = 'sk-ant-redirect-boundary-secret-99887766';
  try {
    await assert.rejects(
      () =>
        runProbe({
          provider: 'anthropic',
          baseUrl: `http://127.0.0.1:${firstPort}`,
          apiKey: probeSecret,
          model: 'claude-sonnet-4-5',
          stream: false,
          timeoutMs: 5000,
          settleDelayMs: 0,
        }),
      (err) => {
        assert.match(err.message, /Probe turn 1 transport error:/);
        assert.equal(err.message.includes(probeSecret), false, 'API key must not leak in redirect error');
        return true;
      }
    );
    assert.equal(firstHostHits, 1, 'first host should receive the single turn-1 request');
    assert.equal(secondHostHits, 0, 'cross-host 302 redirect target must NEVER be contacted');
  } finally {
    await new Promise((resolve) => firstHost.close(resolve));
    await new Promise((resolve) => secondHost.close(resolve));
  }
});

test('W3-334 P1-6/P1-7/P2-1: release-preflight rejects --skip-tests, non-zero runtime deps, and OSS brand airgap leaks', () => {
  const preflightPath = join(REPO_ROOT, 'scripts', 'release-preflight.mjs');

  // P2-1: --skip-tests must fail closed and never emit PREFLIGHT_PASS
  const skipRes = spawnSync(process.execPath, [preflightPath, '--skip-tests'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  assert.notEqual(skipRes.status, 0);
  assert.equal(skipRes.stdout.includes('PREFLIGHT_PASS'), false);

  // Isolated copy tests for P1-6 (brand airgap) and P1-7 (optional/bundled/peer deps)
  const sandbox = mkdtempSync(join(tmpdir(), 'cacheaudit-pf-sandbox-'));
  try {
    for (const item of ['package.json', 'README.md', 'LICENSE', 'bin', 'src', 'scripts', 'examples']) {
      cpSync(join(REPO_ROOT, item), join(sandbox, item), { recursive: true });
    }
    const sbPreflight = join(sandbox, 'scripts', 'release-preflight.mjs');
    const pkgPath = join(sandbox, 'package.json');
    const origPkg = readFileSync(pkgPath, 'utf8');

    // P1-7: optionalDependencies, bundledDependencies, peerDependencies must fail
    for (const [field, val] of [
      ['optionalDependencies', { leftpad: '1.0.0' }],
      ['bundledDependencies', ['leftpad']],
      ['peerDependencies', { leftpad: '^1.0.0' }],
    ]) {
      const mut = JSON.parse(origPkg);
      mut[field] = val;
      writeFileSync(pkgPath, JSON.stringify(mut, null, 2), 'utf8');
      const r = spawnSync(process.execPath, [sbPreflight], { cwd: sandbox, encoding: 'utf8' });
      assert.notEqual(r.status, 0, `${field} must fail preflight`);
      assert.match(r.stderr, new RegExp(field));
    }
    writeFileSync(pkgPath, origPkg, 'utf8');

    // P1-6: OSS brand airgap tokens must fail preflight
    const readmePath = join(sandbox, 'README.md');
    const origReadme = readFileSync(readmePath, 'utf8');
    const leaks = [
      ['domain', ['bh', 'b', 'tc'].join('')],
      ['handle', ['be', 'i', 'ha', 'i'].join('')],
      ['api', ['api.', 'bh', 'b', 'tc', '.xyz'].join('')],
      ['shop', 'shop 1688'],
      ['tobacco', ['ci', 'gar'].join('')],
      ['org', ['sa', 'ts', '4', 'to', 'ke', 'ns'].join('')],
      ['cjk', '\u4e2d\u6587'],
      ['home', ['/Users/', 'be', 'i', 'ha', 'i'].join('')],
      ['im', 'wxid_demo1234'],
    ];
    for (const [label, payload] of leaks) {
      writeFileSync(readmePath, `${origReadme}\n${payload}\n`, 'utf8');
      const r = spawnSync(process.execPath, [sbPreflight], { cwd: sandbox, encoding: 'utf8' });
      assert.notEqual(r.status, 0, `airgap leak ${label} must fail preflight`);
      assert.match(r.stderr, /Brand-firewall/, `airgap leak ${label} error message`);
    }
    writeFileSync(readmePath, origReadme, 'utf8');
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
});
