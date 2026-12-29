import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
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
  loadCompareInputs,
  renderCompareCard,
} from '../src/compare.mjs';
import { parseEd25519PublicKey, signReceipt } from '../src/receipt.mjs';

const BIN_PATH = join(dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'cacheaudit.mjs');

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

function assertClean16by9Svg(svg, expectedTheme) {
  assert.match(
    svg,
    /^<\?xml version="1\.0" encoding="UTF-8"\?>\n<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" width="1280" height="720" viewBox="0 0 1280 720"/
  );
  assert.match(svg.trimEnd(), /<\/svg>$/);
  assert.match(svg, new RegExp(`data-theme="${expectedTheme}"`));
  assert.match(svg, /data-mode="compare"/);
  assert.equal(/<script\b/i.test(svg), false);
  assert.equal(/<image\b/i.test(svg), false);
  assert.equal(/<foreignObject\b/i.test(svg), false);
  assert.equal(/@import\b/i.test(svg), false);
  assert.equal(/<[A-Za-z][^>]*\son[a-z]+\s*=/i.test(svg), false);
  assert.equal(/url\(\s*['"]?https?:/i.test(svg), false);
  assert.equal(/(?:xlink:)?href\s*=\s*['"]https?:/i.test(svg), false);

  const withoutXmlns = svg.replace('xmlns="http://www.w3.org/2000/svg"', '');
  assert.equal(/https?:\/\//i.test(withoutXmlns), false, 'SVG must contain zero HTTP(S) URLs');
  assert.equal(/\b(?:NaN|Infinity|undefined)\b/.test(svg), false);

  const stripped = svg.replace(/<\?xml[^?]*\?>/g, '').replace(/<!--[\s\S]*?-->/g, '');
  const stack = [];
  const tagRegex = /<\/?([A-Za-z_][A-Za-z0-9:_-]*)(?:\s[^<>]*?)?(\/?)>/g;
  let match;
  while ((match = tagRegex.exec(stripped)) !== null) {
    const [full, tagName, selfClosing] = match;
    if (full.startsWith('</')) {
      assert.equal(stack.pop(), tagName);
    } else if (selfClosing !== '/') {
      stack.push(tagName);
    }
  }
  assert.deepEqual(stack, []);
}

function makeProbeReport({
  endpoint = 'https://gw.example.com/v1/messages',
  provider = 'anthropic',
  model = 'claude-sonnet-5-5',
  verdict = 'pass',
  verdictSummary = 'Prompt-cache pass-through verified.',
  reasons = ['cache_pass_through_verified'],
  cachePassThroughRatio = 0.99,
  effectiveDiscountRatio = 0.94,
  effectiveInputMultiplier = 0.06,
  ttftTurn1Ms = 700,
  ttftTurn2Ms = 200,
  latencyDriftMs,
  inputPerMTok = 2.0,
  estimatedProbeCostUsd = 0.004,
  probeRunId = 'run-1',
  receipt,
  label,
} = {}) {
  const report = {
    mode: 'probe',
    schemaVersion: '1.0',
    timestamp: '2026-12-25T15:00:00.000Z',
    probeRunId,
    provider,
    endpoint,
    requestedModel: model,
    resolvedModel: model,
    keyFingerprint: 'sha256:0123456789ab',
    verdict,
    verdictSummary,
    reasons,
    notes: [],
    metrics: {
      cachePassThroughRatio,
      prefixCoverageRatio: cachePassThroughRatio,
      tokenImpliedDiscountRatio: effectiveDiscountRatio,
      billedDiscountRatio: null,
      effectiveDiscountRatio,
      effectiveInputMultiplier,
      maxTheoreticalCacheDiscount: 0.95,
      ttftTurn1Ms,
      ttftTurn2Ms,
      ttftSpeedupRatio:
        ttftTurn1Ms > 0 && ttftTurn2Ms > 0 ? Math.round((ttftTurn1Ms / ttftTurn2Ms) * 100) / 100 : null,
      turn1LatencyMs: ttftTurn1Ms + 60,
      turn2LatencyMs: ttftTurn2Ms + 40,
      estimatedProbeCostUsd,
      totalProbeDurationMs: 1200,
      ...(latencyDriftMs !== undefined ? { latencyDriftMs } : {}),
    },
    pricing: {
      family: model,
      inputPerMTok,
      outputPerMTok: inputPerMTok * 5,
      cacheReadMultiplier: 0.05,
      estimated: false,
    },
    turns: {
      turn1: { status: 200, streamed: true, ttftMs: ttftTurn1Ms, usage: { totalInputTokens: 2220 } },
      turn2: { status: 200, streamed: true, ttftMs: ttftTurn2Ms, usage: { totalInputTokens: 2222 } },
    },
  };
  if (label) report.label = label;
  if (receipt) report.receipt = receipt;
  return report;
}

test('compare: ranks gateways by verdict, cache hit, real cost, TTFT, drift, and Ed25519 receipt status', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pub = parseEd25519PublicKey(publicKey);

  const signedReceipt = signReceipt(
    {
      version: 1,
      type: 'audit',
      id: 'rcpt-verified-1',
      mode: 'probe',
      probeRunId: 'run-tie-verified',
      verdict: 'pass',
      issuedAt: '2026-12-25T15:00:00.000Z',
    },
    privateKey
  );

  const invalidReceipt = structuredClone(signedReceipt);
  invalidReceipt.payload.verdict = 'skimming';

  const inputs = [
    // #7: Skimming gateway that fakes 95% reported cache_read but ignores billed discount
    makeProbeReport({
      label: 'FakeCache Relay',
      endpoint: 'https://fakecache.example.test/v1/messages',
      verdict: 'skimming',
      verdictSummary: 'Reported cached tokens but billed full uncached rate.',
      reasons: ['billed_cost_discount_mismatch'],
      cachePassThroughRatio: 0.95,
      effectiveDiscountRatio: 0.04,
      effectiveInputMultiplier: 0.96,
      ttftTurn1Ms: 500,
      ttftTurn2Ms: 190,
    }),
    // #6: Warn gateway (partial pass-through)
    makeProbeReport({
      label: 'Partial Proxy',
      endpoint: 'https://partial.example.test/v1/messages',
      verdict: 'warn',
      verdictSummary: 'Partial prompt-cache pass-through observed (48%).',
      reasons: ['partial_cache_pass_through'],
      cachePassThroughRatio: 0.48,
      effectiveDiscountRatio: 0.45,
      effectiveInputMultiplier: 0.55,
      ttftTurn1Ms: 650,
      ttftTurn2Ms: 420,
    }),
    // #5: Pass tie-break loser due to invalid receipt
    makeProbeReport({
      label: 'Tie Invalid Receipt',
      endpoint: 'https://tie-invalid.example.test/v1/messages',
      probeRunId: 'run-tie-verified',
      verdict: 'pass',
      cachePassThroughRatio: 0.98,
      effectiveDiscountRatio: 0.93,
      effectiveInputMultiplier: 0.07,
      ttftTurn1Ms: 700,
      ttftTurn2Ms: 250,
      latencyDriftMs: 10,
      receipt: invalidReceipt,
    }),
    // #4: Pass tie-break middle (no receipt)
    makeProbeReport({
      label: 'Tie No Receipt',
      endpoint: 'https://tie-none.example.test/v1/messages',
      verdict: 'pass',
      cachePassThroughRatio: 0.98,
      effectiveDiscountRatio: 0.93,
      effectiveInputMultiplier: 0.07,
      ttftTurn1Ms: 700,
      ttftTurn2Ms: 250,
      latencyDriftMs: 10,
    }),
    // #3: Pass tie-break winner (VERIFIED Ed25519 receipt!)
    makeProbeReport({
      label: 'Tie Verified Receipt',
      endpoint: 'https://tie-verified.example.test/v1/messages',
      probeRunId: 'run-tie-verified',
      verdict: 'pass',
      cachePassThroughRatio: 0.98,
      effectiveDiscountRatio: 0.93,
      effectiveInputMultiplier: 0.07,
      ttftTurn1Ms: 700,
      ttftTurn2Ms: 250,
      latencyDriftMs: 10,
      receipt: signedReceipt,
    }),
    // #2: Same 99% hit & 0.06x cost as #1, slower TTFT (280ms vs 180ms)
    makeProbeReport({
      label: 'Slower TTFT Pass',
      endpoint: 'https://slow-ttft.example.test/v1/messages',
      verdict: 'pass',
      cachePassThroughRatio: 0.99,
      effectiveDiscountRatio: 0.94,
      effectiveInputMultiplier: 0.06,
      ttftTurn1Ms: 700,
      ttftTurn2Ms: 280,
      latencyDriftMs: 0,
    }),
    // #1: Best overall (99% hit, 0.06x cost, 180ms TTFT)
    makeProbeReport({
      label: 'Fastest Honest GW',
      endpoint: 'https://fastest.example.test/v1/messages',
      verdict: 'pass',
      cachePassThroughRatio: 0.99,
      effectiveDiscountRatio: 0.94,
      effectiveInputMultiplier: 0.06,
      ttftTurn1Ms: 700,
      ttftTurn2Ms: 180,
      latencyDriftMs: 0,
    }),
  ];

  const report = compareProbes(inputs, {
    publicKey: pub.publicKeySpkiPem,
    timestamp: '2026-12-25T16:00:00.000Z',
  });

  assert.equal(report.mode, 'compare');
  assert.equal(report.summary.totalGateways, 7);
  assert.equal(report.summary.passCount, 5);
  assert.equal(report.summary.warnCount, 1);
  assert.equal(report.summary.skimmingCount, 1);
  assert.equal(report.summary.verifiedCount, 1);
  assert.equal(report.summary.invalidReceiptCount, 1);
  assert.equal(report.summary.status, 'skimming');
  assert.equal(report.summary.bestGateway, 'Fastest Honest GW');

  assert.deepEqual(
    report.entries.map((e) => e.label),
    [
      'Fastest Honest GW',
      'Slower TTFT Pass',
      'Tie Verified Receipt',
      'Tie No Receipt',
      'Tie Invalid Receipt',
      'Partial Proxy',
      'FakeCache Relay',
    ]
  );
  assert.deepEqual(
    report.entries.map((e) => e.rank),
    [1, 2, 3, 4, 5, 6, 7]
  );
  assert.equal(report.entries[2].receiptVerification.status, 'verified');
  assert.equal(report.entries[4].receiptVerification.status, 'invalid');
});

test('compare: multi-run latency drift breaks ties & aggregates accurately', () => {
  const stableRuns = {
    label: 'Stable Gateway',
    runs: [
      makeProbeReport({ endpoint: 'https://stable.example.test/v1/messages', ttftTurn1Ms: 700, ttftTurn2Ms: 210 }),
      makeProbeReport({ endpoint: 'https://stable.example.test/v1/messages', ttftTurn1Ms: 710, ttftTurn2Ms: 220 }),
      makeProbeReport({ endpoint: 'https://stable.example.test/v1/messages', ttftTurn1Ms: 690, ttftTurn2Ms: 230 }),
    ],
  };

  const jitteryRuns = {
    label: 'Jittery Gateway',
    runs: [
      makeProbeReport({ endpoint: 'https://jitter.example.test/v1/messages', ttftTurn1Ms: 700, ttftTurn2Ms: 120 }),
      makeProbeReport({ endpoint: 'https://jitter.example.test/v1/messages', ttftTurn1Ms: 700, ttftTurn2Ms: 220 }),
      makeProbeReport({ endpoint: 'https://jitter.example.test/v1/messages', ttftTurn1Ms: 700, ttftTurn2Ms: 920 }),
    ],
  };

  const report = compareProbes([jitteryRuns, stableRuns]);
  assert.equal(report.entries.length, 2);
  // Both have median TTFT = 220ms, same hit/cost; Stable has 20ms spread vs Jittery 800ms spread!
  assert.equal(report.entries[0].label, 'Stable Gateway');
  assert.equal(report.entries[0].metrics.latencyDriftMs, 20);
  assert.equal(report.entries[0].metrics.driftSource, 'cross_run_spread');
  assert.equal(report.entries[1].label, 'Jittery Gateway');
  assert.equal(report.entries[1].metrics.latencyDriftMs, 800);
});

test('compare: renders Markdown and 16:9 dark/light SVG cards with Skimming red highlight, XML/XSS escaping, and secret redaction', () => {
  const leakedSk = ['sk', 'ant-live-secret-998877665544'].join('-');
  const leakedCustom = 'custom-gw-token-never-print-4242';
  const entries = [
    makeProbeReport({
      label: 'Anthropic Direct',
      endpoint: 'https://api.anthropic.com/v1/messages',
      verdict: 'pass',
      cachePassThroughRatio: 0.99,
      effectiveDiscountRatio: 0.94,
      effectiveInputMultiplier: 0.06,
      ttftTurn1Ms: 680,
      ttftTurn2Ms: 190,
    }),
    makeProbeReport({
      label: 'Gateway Alpha',
      endpoint: 'https://gateway-a.example/v1/messages',
      verdict: 'pass',
      cachePassThroughRatio: 0.985,
      effectiveDiscountRatio: 0.935,
      effectiveInputMultiplier: 0.065,
      ttftTurn1Ms: 720,
      ttftTurn2Ms: 215,
    }),
    makeProbeReport({
      label: 'OpenRouter Pinned',
      endpoint: 'https://openrouter.ai/api/v1/responses',
      provider: 'openai',
      model: 'gpt-6.1-sol',
      verdict: 'pass',
      cachePassThroughRatio: 0.96,
      effectiveDiscountRatio: 0.91,
      effectiveInputMultiplier: 0.09,
      ttftTurn1Ms: 780,
      ttftTurn2Ms: 260,
    }),
    makeProbeReport({
      label: 'OpenRouter Default',
      endpoint: 'https://openrouter.ai/api/v1/responses',
      provider: 'openai',
      model: 'gpt-6.1-sol',
      verdict: 'warn',
      verdictSummary: 'Partial pass-through across rotating backends.',
      reasons: ['partial_cache_pass_through'],
      cachePassThroughRatio: 0.52,
      effectiveDiscountRatio: 0.49,
      effectiveInputMultiplier: 0.51,
      ttftTurn1Ms: 790,
      ttftTurn2Ms: 490,
    }),
    makeProbeReport({
      label: 'Router B',
      endpoint: 'https://router-b.example.test/v1/messages',
      verdict: 'pass',
      cachePassThroughRatio: 0.94,
      effectiveDiscountRatio: 0.89,
      effectiveInputMultiplier: 0.11,
      ttftTurn1Ms: 850,
      ttftTurn2Ms: 310,
    }),
    makeProbeReport({
      label: '<script>alert("xss")</script> | BadGW & Co',
      endpoint: `https://admin:${leakedCustom}@evil.example.test/v1/messages?api_key=${leakedSk}`,
      model: `claude-sonnet-5-5"<img src=x onerror=alert(1)>`,
      verdict: 'skimming',
      verdictSummary: `Dropped cache with key ${leakedSk} and ${leakedCustom} <svg onload=alert(1)>`,
      reasons: ['zero_cache_read_on_identical_prefix'],
      cachePassThroughRatio: 0,
      effectiveDiscountRatio: 0,
      effectiveInputMultiplier: 1.0,
      ttftTurn1Ms: 920,
      ttftTurn2Ms: 210,
    }),
  ];

  const report = compareProbes(entries, {
    secrets: [leakedSk, leakedCustom],
    timestamp: '2026-12-25T18:30:00.000Z',
  });

  // Verify Markdown output
  const md = formatCompareMarkdown(report, { secrets: [leakedSk, leakedCustom] });
  assert.match(md, /\| #1 \| Anthropic Direct \| \*\*PASS\*\* \|/);
  assert.match(md, /\| #6 \| .*BadGW & Co \| \*\*SKIMMING\*\* \|/);
  assert.match(md, /## Flagged Findings/);
  assert.match(md, /## Reproduce Locally/);
  // Table pipe inside malicious label must be escaped so row column count stays intact
  assert.match(md, /\\\| BadGW/);
  assert.equal(md.includes(leakedSk), false);
  assert.equal(md.includes(leakedCustom), false);

  // Verify 16:9 dark & light SVG output
  const darkSvg = renderCompareCard(report, {
    theme: 'dark',
    title: `6-Gateway Audit <A&B> ${leakedSk}`,
    secrets: [leakedSk, leakedCustom],
  });
  const lightSvg = renderCompareCard(report, {
    theme: 'light',
    secrets: [leakedSk, leakedCustom],
  });

  assertClean16by9Svg(darkSvg, 'dark');
  assertClean16by9Svg(lightSvg, 'light');
  assert.notEqual(darkSvg, lightSvg);

  // Skimming row must be highlighted in red
  assert.match(darkSvg, /data-verdict="skimming"/);
  assert.match(darkSvg, /#310B1B/);
  assert.match(darkSvg, /#F43F5E/);
  assert.match(darkSvg, />SKIMMING</);
  assert.match(lightSvg, /#FFE8EC/);
  assert.match(lightSvg, /#E11D48/);

  // Escaped XML and redacted secrets
  assert.equal(darkSvg.includes('<script>'), false);
  assert.equal(darkSvg.includes('<img'), false);
  assert.equal(darkSvg.includes(leakedSk), false);
  assert.equal(darkSvg.includes(leakedCustom), false);
  assert.equal(lightSvg.includes(leakedSk), false);
  assert.equal(lightSvg.includes(leakedCustom), false);
  assert.match(darkSvg, /&lt;script&gt;alert/);
  assert.match(darkSvg, /&lt;A&amp;B&gt;/);
  assert.match(darkSvg, /\[REDACTED\]/);
});

test('compare: handles empty arrays, malformed JSON/objects, and spoofed receiptVerification safely', () => {
  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-cmp-bounds-'));
  try {
    // 1. Empty array produces clean no_data report, Markdown, and 16:9 SVG
    const emptyReport = compareProbes([], { timestamp: '2026-12-25T19:00:00.000Z' });
    assert.equal(emptyReport.summary.totalGateways, 0);
    assert.equal(emptyReport.summary.status, 'no_data');
    const emptyMd = formatCompareMarkdown(emptyReport);
    assert.match(emptyMd, /No gateway probe results provided/);
    const emptySvg = renderCompareCard(emptyReport, { theme: 'dark' });
    assertClean16by9Svg(emptySvg, 'dark');
    assert.match(emptySvg, /NO DATA/);

    // 2. Spoofed receiptVerification embedded in probe JSON must NEVER become verified
    const spoofedPath = join(dir, 'spoofed.json');
    writeFileSync(
      spoofedPath,
      JSON.stringify({
        ...makeProbeReport({ endpoint: 'https://spoof.example.test/v1/messages' }),
        receiptVerification: { verified: true, status: 'verified', keyId: 'deadbeef00000000' },
      }),
      'utf8'
    );
    const loadedSpoofed = loadCompareInputs([spoofedPath]);
    const spoofedCompared = compareProbes(loadedSpoofed);
    assert.equal(spoofedCompared.entries[0].receiptVerification.status, 'none');
    assert.equal(spoofedCompared.entries[0].receiptVerification.verified, false);
    assert.equal(spoofedCompared.summary.verifiedCount, 0);

    // 3. Malformed inputs reject clearly
    assert.throws(() => compareProbes('not-an-array'), /expects an array/);
    assert.throws(() => compareProbes([null]), /expected a JSON object/);
    assert.throws(() => compareProbes([{ mode: 'analyze' }]), /expected mode "probe"/);
    assert.throws(() => compareProbes([{ mode: 'probe', verdict: 'bogus', metrics: {} }]), /unsupported verdict/);
    assert.throws(() => compareProbes([{ mode: 'probe', verdict: 'pass' }]), /missing metrics/);
    assert.throws(() => compareProbes([{ label: 'x', runs: [] }]), /must not be empty/);

    const badJsonPath = join(dir, 'bad.json');
    writeFileSync(badJsonPath, '{not-json', 'utf8');
    assert.throws(() => loadCompareInputs([badJsonPath]), /not valid JSON/);
    assert.throws(() => loadCompareInputs([join(dir, 'missing.json')]), /file not found/);
    assert.throws(() => loadCompareInputs([]), /requires at least one/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('cli: --compare supports positional files, --input arrays, --share-card, --pubkey, --strict, and bin execution', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-cmp-cli-'));
  try {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const pub = parseEd25519PublicKey(publicKey);
    const pubPath = join(dir, 'gw.pub.pem');
    writeFileSync(pubPath, `${pub.publicKeySpkiPem}\n`, 'utf8');

    const receipt = signReceipt(
      {
        version: 1,
        type: 'audit',
        id: 'cmp-rcpt-1',
        mode: 'probe',
        probeRunId: 'cmp-run-pass',
        verdict: 'pass',
        issuedAt: '2026-12-25T15:00:00.000Z',
      },
      privateKey
    );

    const passPath = join(dir, 'gw-pass.json');
    const warnPath = join(dir, 'gw-warn.json');
    const skimPath = join(dir, 'gw-skim.json');

    writeFileSync(
      passPath,
      JSON.stringify(
        makeProbeReport({
          label: 'Honest Gateway',
          endpoint: 'https://honest.example.test/v1/messages',
          probeRunId: 'cmp-run-pass',
          verdict: 'pass',
          cachePassThroughRatio: 0.99,
          effectiveDiscountRatio: 0.94,
          effectiveInputMultiplier: 0.06,
          ttftTurn1Ms: 700,
          ttftTurn2Ms: 180,
          receipt,
        })
      ),
      'utf8'
    );
    writeFileSync(
      warnPath,
      JSON.stringify(
        makeProbeReport({
          label: 'Partial Gateway',
          endpoint: 'https://partial.example.test/v1/messages',
          verdict: 'warn',
          reasons: ['partial_cache_pass_through'],
          cachePassThroughRatio: 0.45,
          effectiveDiscountRatio: 0.4,
          effectiveInputMultiplier: 0.6,
          ttftTurn1Ms: 700,
          ttftTurn2Ms: 410,
        })
      ),
      'utf8'
    );
    writeFileSync(
      skimPath,
      JSON.stringify(
        makeProbeReport({
          label: 'Skimming Gateway',
          endpoint: 'https://skimming.example.test/v1/messages',
          verdict: 'skimming',
          reasons: ['zero_cache_read_on_identical_prefix'],
          cachePassThroughRatio: 0,
          effectiveDiscountRatio: 0,
          effectiveInputMultiplier: 1.0,
          ttftTurn1Ms: 900,
          ttftTurn2Ms: 220,
        })
      ),
      'utf8'
    );

    // 1. Positional files with --compare -> Markdown stdout
    const mdOut = makeBufferStream();
    const mdCode = await runCli(['--compare', skimPath, passPath], {
      stdout: mdOut,
      stderr: makeBufferStream(),
    });
    assert.equal(mdCode, 0);
    assert.match(mdOut.toString(), /\| #1 \| Honest Gateway \| \*\*PASS\*\* \|/);
    assert.match(mdOut.toString(), /\| #2 \| Skimming Gateway \| \*\*SKIMMING\*\* \|/);

    // 2. Repeated --input + --pubkey + --share-card --out + --strict -> exit 2 on skimming
    const svgOutPath = join(dir, 'leaderboard-dark.svg');
    const cliOut = makeBufferStream();
    const cliCode = await runCli(
      [
        'compare',
        '--input',
        passPath,
        '--input',
        warnPath,
        '--input',
        skimPath,
        '--pubkey',
        pubPath,
        '--share-card',
        '--theme',
        'dark',
        '--out',
        svgOutPath,
        '--strict',
        '--json',
      ],
      { stdout: cliOut, stderr: makeBufferStream() }
    );
    assert.equal(cliCode, 2);
    const parsedCli = JSON.parse(cliOut.toString());
    assert.equal(parsedCli.mode, 'compare');
    assert.equal(parsedCli.summary.verifiedCount, 1);
    assert.equal(parsedCli.shareCard.path, svgOutPath);
    const svg = readFileSync(svgOutPath, 'utf8');
    assertClean16by9Svg(svg, 'dark');
    assert.match(svg, /VERIFIED/);
    assert.match(svg, /SKIMMING/);

    // 3. Warn only with --strict exits 1; pass only with --strict exits 0
    assert.equal(
      await runCli(['--compare', passPath, warnPath, '--strict'], {
        stdout: makeBufferStream(),
        stderr: makeBufferStream(),
      }),
      1
    );
    assert.equal(
      await runCli(['--compare', passPath, '--pubkey', pubPath, '--strict'], {
        stdout: makeBufferStream(),
        stderr: makeBufferStream(),
      }),
      0
    );

    // 4. Saved compare JSON re-rendered via --share-card --input strips forged verification
    const savedComparePath = join(dir, 'saved-compare.json');
    const forgedCompare = structuredClone(parsedCli);
    forgedCompare.entries[1].receiptVerification = { verified: true, status: 'verified', keyId: 'forged00' };
    writeFileSync(savedComparePath, JSON.stringify(forgedCompare), 'utf8');
    const rerenderedSvgOut = makeBufferStream();
    assert.equal(
      await runCli(['--share-card', '--input', savedComparePath, '--theme', 'light'], {
        stdout: rerenderedSvgOut,
        stderr: makeBufferStream(),
      }),
      0
    );
    assertClean16by9Svg(rerenderedSvgOut.toString(), 'light');
    assert.equal(rerenderedSvgOut.toString().includes('forged00'), false);
    assert.equal(rerenderedSvgOut.toString().includes('VERIFIED'), false);

    // 5. Real binary execution
    const binOut = execFileSync(
      process.execPath,
      [BIN_PATH, '--compare', passPath, warnPath, '--json'],
      { encoding: 'utf8' }
    );
    const binReport = JSON.parse(binOut);
    assert.equal(binReport.mode, 'compare');
    assert.equal(binReport.summary.totalGateways, 2);

    // 6. Conflict and missing input errors exit 1
    const badCombos = [
      ['--compare'],
      ['--compare', '--probe', passPath],
      ['--compare', '--analyze', passPath],
      ['--compare', '--receipt', passPath, passPath],
      ['--share-card', '--input', passPath, '--input', warnPath],
    ];
    for (const args of badCombos) {
      const errBuf = makeBufferStream();
      const code = await runCli(args, { stdout: makeBufferStream(), stderr: errBuf });
      assert.equal(code, 1, `Expected exit 1 for ${JSON.stringify(args)}`);
      assert.match(errBuf.toString(), /Error:/);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('security regression: rejects embedded item.publicKey forgery, mixed receipt coverage, prototype keys, and non-object receipts', () => {
  const attacker = generateKeyPairSync('ed25519');
  const trusted = generateKeyPairSync('ed25519');
  const attackerPub = parseEd25519PublicKey(attacker.publicKey).publicKeySpkiPem;
  const trustedPub = parseEd25519PublicKey(trusted.publicKey).publicKeySpkiPem;

  const forgedReceipt = signReceipt(
    {
      version: 1,
      type: 'audit',
      id: 'forged-1',
      mode: 'probe',
      verdict: 'pass',
      issuedAt: '2026-12-25T15:00:00.000Z',
    },
    attacker.privateKey
  );
  const validReceipt = signReceipt(
    {
      version: 1,
      type: 'audit',
      id: 'valid-1',
      mode: 'probe',
      verdict: 'pass',
      issuedAt: '2026-12-25T15:00:00.000Z',
    },
    trusted.privateKey
  );
  const invalidReceipt = structuredClone(validReceipt);
  invalidReceipt.signature = '00'.repeat(64);

  // 1. Embedded item.publicKey must NEVER auto-trust or override trusted options.publicKey
  const forgedEntry = {
    label: 'AttackerGW',
    publicKey: attackerPub,
    report: makeProbeReport({ receipt: forgedReceipt }),
  };
  const noOpt = compareProbes([forgedEntry]);
  assert.equal(noOpt.entries[0].receiptVerification.status, 'unverified');
  assert.equal(noOpt.summary.verifiedCount, 0);

  const withTrusted = compareProbes([forgedEntry], { publicKey: trustedPub });
  assert.equal(withTrusted.entries[0].receiptVerification.status, 'invalid');
  assert.equal(withTrusted.summary.verifiedCount, 0);
  assert.equal(withTrusted.summary.invalidReceiptCount, 1);

  // 2. Mixed signed + unsigned runs must NOT be marked verified
  const mixed = compareProbes(
    [
      {
        label: 'MixedGW',
        runs: [makeProbeReport({ receipt: validReceipt }), makeProbeReport()],
      },
    ],
    { publicKey: trustedPub }
  );
  assert.equal(mixed.entries[0].receiptVerification.status, 'unverified');
  assert.equal(mixed.entries[0].receiptVerification.reason, 'partial_receipt_coverage');
  assert.equal(mixed.summary.verifiedCount, 0);

  // 3. Aggregating a signed run and an unsigned run must also stay unverified
  const aggMixed = compareProbes(
    [
      makeProbeReport({ label: 'AggGW', receipt: validReceipt }),
      makeProbeReport({ label: 'AggGW' }),
    ],
    { aggregate: true, publicKey: trustedPub }
  );
  assert.equal(aggMixed.entries[0].receiptVerification.status, 'unverified');
  assert.equal(aggMixed.entries[0].receiptVerification.reason, 'partial_receipt_coverage');

  // 4. Invalid wrapper-level item.receipt must NOT be ignored when runs carry a valid receipt
  const dual = compareProbes(
    [
      {
        label: 'DualGW',
        receipt: invalidReceipt,
        runs: [makeProbeReport({ receipt: validReceipt })],
      },
    ],
    { publicKey: trustedPub }
  );
  assert.equal(dual.entries[0].receiptVerification.status, 'invalid');

  // 5. Same check across --aggregate
  const aggWrapper = compareProbes(
    [
      {
        label: 'WrapGW',
        receipt: invalidReceipt,
        report: makeProbeReport(),
      },
    ],
    { aggregate: true, publicKey: trustedPub }
  );
  assert.equal(aggWrapper.entries[0].receiptVerification.status, 'invalid');

  // 6. Non-object receipt field must fail closed as invalid
  const nonObj = compareProbes(
    [makeProbeReport({ label: 'BadType', receipt: 'forged-string' })],
    { publicKey: trustedPub }
  );
  assert.equal(nonObj.entries[0].receiptVerification.status, 'invalid');
  assert.equal(nonObj.entries[0].receiptVerification.reason, 'invalid_receipt_format');

  // 7. Prototype keys in options.publicKeys must never resolve
  const protoLookup = compareProbes(
    [makeProbeReport({ label: 'toString', receipt: validReceipt })],
    { publicKeys: {} }
  );
  assert.equal(protoLookup.entries[0].receiptVerification.status, 'unverified');
  assert.equal(protoLookup.entries[0].receiptVerification.reason, 'no_trusted_pubkey');
});

test('security regression: prevents numeric overflow, type coercion, secret leaks, lone surrogates, and MD/shell injection', () => {
  // 1. Extreme finite numbers must never overflow to Infinity in JSON, Markdown, or SVG
  const hugeReport = compareProbes([
    makeProbeReport({
      label: 'HugeA',
      inputPerMTok: 1e306,
      cachePassThroughRatio: 0.9,
      effectiveDiscountRatio: 0,
      effectiveInputMultiplier: 1e306,
      ttftTurn1Ms: 1e307,
      ttftTurn2Ms: 1e307,
    }),
    makeProbeReport({
      label: 'HugeB',
      inputPerMTok: 1e306,
      cachePassThroughRatio: 0.9,
      effectiveDiscountRatio: 0,
      effectiveInputMultiplier: 1e306,
      ttftTurn1Ms: 1e307,
      ttftTurn2Ms: 1e307,
    }),
  ]);
  for (const e of hugeReport.entries) {
    assert.equal(Number.isFinite(e.metrics.effectiveInputMultiplier), true);
    assert.equal(Number.isFinite(e.metrics.ttftTurn2Ms), true);
    assert.equal(e.metrics.effectiveCostPerMTokUsd, null);
  }
  const hugeSvg = renderCompareCard(hugeReport, { theme: 'dark' });
  assertClean16by9Svg(hugeSvg, 'dark');
  const hugeMd = formatCompareMarkdown(hugeReport);
  assert.equal(/Infinity|NaN/.test(hugeMd), false);

  // 2. Boolean/whitespace/negative values must not coerce into bogus numbers
  const coerced = compareProbes([
    {
      mode: 'probe',
      verdict: 'pass',
      endpoint: 'https://coerce.example.test/v1/messages',
      resolvedModel: 'claude-sonnet-5-5',
      pricing: { inputPerMTok: -5 },
      metrics: {
        cachePassThroughRatio: true,
        effectiveDiscountRatio: false,
        effectiveInputMultiplier: '   ',
        ttftTurn1Ms: true,
        ttftTurn2Ms: '   ',
      },
    },
  ]);
  assert.equal(coerced.entries[0].metrics.cachePassThroughRatio, 0);
  assert.equal(coerced.entries[0].metrics.baseInputPerMTokUsd, null);
  assert.equal(coerced.entries[0].metrics.ttftTurn1Ms, null);
  assert.equal(coerced.entries[0].metrics.ttftTurn2Ms, null);

  // 3. Markdown bash fence breakout, shell injection, HTML injection, and javascript: URI neutralization
  const evilMdReport = compareProbes([
    makeProbeReport({
      label: 'EvilMd',
      provider: 'anthropic;id',
      endpoint: 'javascript:alert(1)',
      model: 'm` ```\n# injected\n$(whoami)\n``` `',
      verdict: 'skimming',
      verdictSummary: 'bad <img src=x onerror=1>',
      reasons: ['r`injected`'],
    }),
  ]);
  const evilMd = formatCompareMarkdown(evilMdReport);
  assert.equal((evilMd.match(/```/g) || []).length, 2);
  assert.equal(evilMd.includes('javascript:'), false);
  assert.equal(evilMd.includes('<img'), false);
  assert.match(evilMd, /--provider 'anthropic;id'/);
  assert.match(evilMd, /--base-url 'https:\/\/api\.example\.com'/);

  // 4. Embedded URL credentials must be scrubbed from verdictSummary & error messages
  const urlSecret = 'EmbedPass98765Secret';
  const leakCheck = compareProbes([
    makeProbeReport({
      label: 'LeakTest',
      endpoint: `https://u:${urlSecret}@gw.example.test/v1/messages`,
      verdictSummary: `upstream echoed ${urlSecret} in body`,
    }),
  ]);
  assert.equal(leakCheck.entries[0].verdictSummary.includes(urlSecret), false);
  assert.match(leakCheck.entries[0].verdictSummary, /\[REDACTED\]/);

  const badSecret = 'sk-ant-leak9999999999999999';
  assert.throws(
    () => compareProbes([{ mode: badSecret, verdict: 'pass', metrics: {} }], { secrets: [badSecret] }),
    (err) => !err.message.includes(badSecret) && err.message.includes('[REDACTED]')
  );

  // 5. Emoji truncation must not emit lone UTF-16 surrogates in SVG
  const emojiReport = compareProbes([
    makeProbeReport({ label: `${'A'.repeat(24)}🚀🚀🚀🚀` }),
  ]);
  const emojiSvg = renderCompareCard(emojiReport, { theme: 'light' });
  assertClean16by9Svg(emojiSvg, 'light');
  assert.equal(
    /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(emojiSvg),
    false
  );

  // 6. Best cache hit KPI credits the entry that actually owns bestCacheHitRatio
  const mismatchReport = compareProbes([
    makeProbeReport({
      label: 'Honest90',
      endpoint: 'https://a.test/v1/messages',
      verdict: 'pass',
      cachePassThroughRatio: 0.9,
      effectiveDiscountRatio: 0.85,
      effectiveInputMultiplier: 0.15,
    }),
    makeProbeReport({
      label: 'FakeSkim99',
      endpoint: 'https://b.test/v1/messages',
      verdict: 'skimming',
      cachePassThroughRatio: 0.99,
      effectiveDiscountRatio: 0,
      effectiveInputMultiplier: 1.0,
    }),
  ]);
  const mismatchSvg = renderCompareCard(mismatchReport, { theme: 'dark' });
  assertClean16by9Svg(mismatchSvg, 'dark');
  assert.match(mismatchSvg, /99\.0%<\/text>\s*<text[^>]*>FakeSkim99<\/text>/);
});

test('security regression: --strict fails closed on empty compare and saved skimming compare, and CI template pins version', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-cmp-strict-'));
  try {
    const emptyPath = join(dir, 'empty.json');
    writeFileSync(emptyPath, '[]', 'utf8');
    assert.equal(
      await runCli(['--compare', '--input', emptyPath, '--strict'], {
        stdout: makeBufferStream(),
        stderr: makeBufferStream(),
      }),
      1
    );

    const savedSkimPath = join(dir, 'saved-skim.json');
    writeFileSync(
      savedSkimPath,
      JSON.stringify(compareProbes([makeProbeReport({ verdict: 'skimming' })])),
      'utf8'
    );
    assert.equal(
      await runCli(['--share-card', '--input', savedSkimPath, '--strict'], {
        stdout: makeBufferStream(),
        stderr: makeBufferStream(),
      }),
      2
    );

    const ciTemplatePath = join(
      dirname(fileURLToPath(import.meta.url)),
      '..',
      'examples',
      'ci-cache-regression.yml'
    );
    const pkgVersion = JSON.parse(
      readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'package.json'), 'utf8')
    ).version;
    const ciTemplate = readFileSync(ciTemplatePath, 'utf8');
    assert.equal(ciTemplate.includes('@latest'), false);
    assert.equal(ciTemplate.includes(`CACHE_AUDIT_VERSION: '${pkgVersion}'`), true);
    assert.match(ciTemplate, /persist-credentials:\s*false/);
    assert.match(ciTemplate, /timeout-minutes:/);
    assert.match(ciTemplate, /--ignore-scripts/);
    assert.equal(/inputs\.base_url/.test(ciTemplate), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
