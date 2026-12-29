import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { runSixGatewayBenchmark } from '../benchmarks/six-gateway-benchmark.mjs';
import { renderTrustBadge } from '../src/badge.mjs';
import { runCli } from '../src/cli.mjs';
import { compareProbes } from '../src/compare.mjs';
import { renderLeaderboardHtml } from '../src/leaderboard-html.mjs';
import {
  computePercentile,
  computeTrustAssessment,
  detectSilentDowngrade,
  evaluateCompareGates,
  GRADE_COLORS,
  TRUST_GRADES,
} from '../src/trust.mjs';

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

function assertCleanBadgeSvg(svg, { allowLiteralTokens = false } = {}) {
  assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
  assert.match(svg.trimEnd(), /<\/svg>$/);
  const tagsWithoutAttrValues = svg.replace(/"[^"]*"/g, '""');
  assert.equal(/<script\b|<image\b|<foreignObject\b|@import\b|<[A-Za-z][^>]*\son[a-z]+\s*=/i.test(tagsWithoutAttrValues), false);
  const noXmlns = svg.replace('xmlns="http://www.w3.org/2000/svg"', '');
  assert.equal(/https?:\/\//i.test(noXmlns), false, 'Badge must not contain external URLs');
  const geomCheck = allowLiteralTokens
    ? svg.replace(/<text[^>]*>.*?<\/text>/g, '').replace(/<title>.*?<\/title>/g, '').replace(/aria-label="[^"]*"/g, '')
    : svg;
  assert.equal(/\b(?:NaN|Infinity|undefined)\b/.test(geomCheck), false);

  const stack = [];
  const tagRe = /<\/?([A-Za-z_][A-Za-z0-9:_-]*)(?:\s[^<>]*?)?(\/?)>/g;
  let m;
  while ((m = tagRe.exec(svg)) !== null) {
    const [full, tag, selfClose] = m;
    if (full.startsWith('</')) assert.equal(stack.pop(), tag);
    else if (selfClose !== '/') stack.push(tag);
  }
  assert.deepEqual(stack, []);
}

function assertCleanLeaderboardHtml(html, theme) {
  assert.match(html, /^<!DOCTYPE html>/);
  assert.match(html, new RegExp(`data-theme="${theme}"`));
  assert.match(html, /Content-Security-Policy/);
  assert.match(html, /default-src 'none'/);
  assert.equal(/<script[^>]+src=/i.test(html), false, 'HTML must not load external scripts');
  assert.equal(/<link[^>]+href=/i.test(html), false, 'HTML must not load external stylesheets');
  assert.equal(/https?:\/\/(?:cdn|unpkg|jsdelivr|fonts\.googleapis|fonts\.gstatic)/i.test(html), false);
  assert.equal(/\.innerHTML\s*=/.test(html), false, 'Client script must not use innerHTML');

  // Verify embedded inline script parses cleanly
  const scripts = [...html.matchAll(/<script(?: id="[^"]+" type="application\/json")?>([\s\S]*?)<\/script>/g)];
  assert.equal(scripts.length, 2, 'Expected JSON data script + client app script');
  const parsedData = JSON.parse(scripts[0][1]);
  assert.ok(Array.isArray(parsedData.rows));
  assert.doesNotThrow(() => new Function(scripts[1][1]));
}

function makeProbe({
  endpoint = 'https://gw.example.com/v1/messages',
  requestedModel = 'claude-sonnet-5-5',
  resolvedModel = 'claude-sonnet-5-5',
  verdict = 'pass',
  reasons = ['cache_pass_through_verified'],
  cachePassThroughRatio = 0.99,
  tokenImpliedDiscountRatio = 0.94,
  billedDiscountRatio = 0.94,
  ttftTurn1Ms = 620,
  ttftTurn2Ms = 180,
  t1Total = 2218,
  t2Total = 2220,
  t1Write = 2200,
  t2Write = 0,
  t2Read = 2200,
  streamTruncated = false,
} = {}) {
  return {
    mode: 'probe',
    schemaVersion: '1.0',
    timestamp: '2026-12-26T00:00:00.000Z',
    provider: 'anthropic',
    endpoint,
    requestedModel,
    resolvedModel,
    verdict,
    verdictSummary: `probe ${verdict}`,
    reasons,
    metrics: {
      cachePassThroughRatio,
      prefixCoverageRatio: cachePassThroughRatio,
      tokenImpliedDiscountRatio,
      billedDiscountRatio,
      effectiveDiscountRatio:
        billedDiscountRatio !== null
          ? Math.min(tokenImpliedDiscountRatio, billedDiscountRatio)
          : tokenImpliedDiscountRatio,
      effectiveInputMultiplier: Math.max(
        0,
        1 - (billedDiscountRatio !== null
          ? Math.min(tokenImpliedDiscountRatio, billedDiscountRatio)
          : tokenImpliedDiscountRatio)
      ),
      ttftTurn1Ms,
      ttftTurn2Ms,
      ttftSpeedupRatio: ttftTurn1Ms > 0 && ttftTurn2Ms > 0 ? ttftTurn1Ms / ttftTurn2Ms : null,
    },
    pricing: { family: resolvedModel, inputPerMTok: 2.0 },
    turns: {
      turn1: {
        status: 200,
        streamed: true,
        streamCompleted: true,
        streamTruncated: false,
        ttftMs: ttftTurn1Ms,
        usage: {
          uncachedInputTokens: Math.max(0, t1Total - t1Write),
          cacheReadTokens: 0,
          cacheWrite5mTokens: t1Write,
          cacheWrite1hTokens: 0,
          totalInputTokens: t1Total,
          outputTokens: 4,
        },
      },
      turn2: {
        status: 200,
        streamed: true,
        streamCompleted: !streamTruncated,
        streamTruncated,
        ttftMs: ttftTurn2Ms,
        usage: {
          uncachedInputTokens: Math.max(0, t2Total - t2Read - t2Write),
          cacheReadTokens: t2Read,
          cacheWrite5mTokens: t2Write,
          cacheWrite1hTokens: 0,
          totalInputTokens: t2Total,
          outputTokens: 4,
        },
      },
    },
  };
}

test('trust: percentile and silent downgrade detection cover edge cases', () => {
  assert.equal(computePercentile([], 50), null);
  assert.equal(computePercentile([120], 95), 120);
  assert.equal(computePercentile([100, 200, 300, 400], 50), 250);
  assert.equal(computePercentile([100, 200, 300, 400], 95), 385);

  assert.equal(detectSilentDowngrade('claude-sonnet-4-5', 'claude-sonnet-4-5-20250929').flagged, false);
  assert.equal(detectSilentDowngrade('claude-sonnet-5-5', 'claude-haiku-4-5').risk, 'high');
  assert.equal(detectSilentDowngrade('claude-opus-5-5', 'claude-sonnet-5-5').risk, 'high');
  assert.equal(detectSilentDowngrade('gpt-5.2', 'gpt-4o-mini').risk, 'high');
  assert.equal(detectSilentDowngrade('claude-sonnet-5-5', 'gpt-4o').reason, 'cross_vendor_substitution');
  assert.equal(detectSilentDowngrade('claude-sonnet-5-5', 'claude-sonnet-5-1').risk, 'medium');
});

test('trust & gates: blocks forged trust grades inside JSON and enforces min-grade / fail-on-tamper', () => {
  const clean = makeProbe({ endpoint: 'https://clean.example.com/v1/messages' });
  const tampered = {
    ...makeProbe({
      endpoint: 'https://evil.example.com/v1/messages',
      verdict: 'skimming',
      reasons: ['billed_cost_discount_mismatch'],
      billedDiscountRatio: 0,
    }),
    trust: { grade: 'A+', score: 100, tamperDetected: false },
  };

  const report = compareProbes([clean, tampered]);
  const evilEntry = report.entries.find((e) => e.host === 'evil.example.com');
  assert.equal(evilEntry.trust.grade, 'F');
  assert.equal(evilEntry.trust.cacheSwallowing.flagged, true);
  assert.equal(report.summary.trust.tamperCount, 1);

  const gPass = evaluateCompareGates(compareProbes([clean]), { minGrade: 'A', failOnTamper: true });
  assert.equal(gPass.passed, true);
  assert.equal(gPass.exitCode, 0);

  const gTamper = evaluateCompareGates(report, { minGrade: 'B', failOnTamper: true });
  assert.equal(gTamper.passed, false);
  assert.equal(gTamper.exitCode, 2);

  const throttled = compareProbes([
    makeProbe({ endpoint: 'https://slow.example.com/v1/messages', ttftTurn1Ms: 1800, ttftTurn2Ms: 1500 }),
  ]);
  const gGrade = evaluateCompareGates(throttled, { minGrade: 'A', failOnTamper: false });
  assert.equal(gGrade.passed, false);
  assert.equal(gGrade.exitCode, 1);
  assert.equal(gGrade.tamperCount, 0);
});

test('badge: deterministic SVG across all grades, styles, reports, and strict XML escaping', () => {
  for (const grade of TRUST_GRADES) {
    const flat1 = renderTrustBadge(grade, { label: 'cache trust', style: 'flat' });
    const flat2 = renderTrustBadge(grade, { label: 'cache trust', style: 'flat' });
    assert.equal(flat1, flat2, `Badge for ${grade} must be deterministic`);
    assertCleanBadgeSvg(flat1);
    assert.ok(flat1.includes(GRADE_COLORS[grade]));

    const sq = renderTrustBadge(grade, { label: 'cache trust', style: 'flat-square' });
    assertCleanBadgeSvg(sq);
    assert.match(sq, /data-style="flat-square"/);
  }

  const xssSecret = 'sk-secret-badge-token-99887766';
  const hostile = renderTrustBadge(
    { grade: 'F', score: 12 },
    { label: `<script>alert(1)</script> & ${xssSecret}`, message: `"><b>bad</b>`, secrets: [xssSecret] }
  );
  assertCleanBadgeSvg(hostile);
  assert.equal(hostile.includes('<script>'), false);
  assert.equal(hostile.includes(xssSecret), false);
  assert.ok(hostile.includes('&lt;script&gt;'));
  assert.ok(hostile.includes('[REDACTED]'));
});

test('leaderboard HTML: renders 0, 2, and 20 gateways safely with strict XSS escaping', () => {
  const emptyHtml = renderLeaderboardHtml(compareProbes([]), { theme: 'dark' });
  assertCleanLeaderboardHtml(emptyHtml, 'dark');
  assert.match(emptyHtml, /No gateway probe reports supplied/);

  const xssLabel = `</script><img src=x onerror=alert(1)> & "gw"`;
  const leakedKey = 'sk-live-leaderboard-leak-123456';
  const twenty = Array.from({ length: 20 }, (_, i) => ({
    label: i === 0 ? xssLabel : i === 1 ? `gw ${leakedKey}` : `gateway-${i + 1}`,
    report: makeProbe({
      endpoint: `https://gw-${i + 1}.example.com/v1/messages`,
      ttftTurn2Ms: 120 + i * 75,
      cachePassThroughRatio: i < 15 ? 0.99 - i * 0.01 : 0.1,
      verdict: i < 15 ? 'pass' : 'skimming',
      reasons: i < 15 ? ['cache_pass_through_verified'] : ['zero_cache_read_on_identical_prefix'],
      t2Read: i < 15 ? 2100 : 0,
    }),
  }));

  const report = compareProbes(twenty, { secrets: [leakedKey] });
  const dark = renderLeaderboardHtml(report, { theme: 'dark', secrets: [leakedKey] });
  const light = renderLeaderboardHtml(report, { theme: 'light', secrets: [leakedKey] });
  assertCleanLeaderboardHtml(dark, 'dark');
  assertCleanLeaderboardHtml(light, 'light');

  assert.equal(dark.includes('<img src=x onerror=alert(1)>'), false);
  assert.equal(dark.includes(leakedKey), false);
  assert.ok(dark.includes('\\u003c/script\\u003e'));
  assert.ok(dark.includes('&lt;/script&gt;'));
  assert.ok(dark.includes('[REDACTED]'));
});

test('benchmark: 6-gateway real HTTP SSE benchmark achieves 100% precision and recall', async () => {
  const res = await runSixGatewayBenchmark({ throttleMs: 1260, settleDelayMs: 15 });
  assert.equal(res.metrics.total, 6);
  assert.equal(res.metrics.correct, 6, JSON.stringify(res.classificationRows, null, 2));
  assert.equal(res.metrics.accuracy, 1);
  assert.equal(res.metrics.macroPrecision, 1);
  assert.equal(res.metrics.macroRecall, 1);

  assertCleanLeaderboardHtml(res.htmlDark, 'dark');
  assertCleanLeaderboardHtml(res.htmlLight, 'light');
  assertCleanBadgeSvg(res.summaryBadge);
  for (const svg of Object.values(res.gatewayBadges)) {
    assertCleanBadgeSvg(svg);
  }
});

test('CLI: compare --html, badge, --min-grade, and --fail-on-tamper work end-to-end', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-v03-cli-'));
  try {
    const cleanPath = join(dir, 'clean.json');
    const badPath = join(dir, 'bad.json');
    const htmlPath = join(dir, 'leaderboard.html');
    const badgePath = join(dir, 'badge.svg');
    const compareJsonPath = join(dir, 'compare.json');

    writeFileSync(cleanPath, JSON.stringify(makeProbe({ endpoint: 'https://a.example.com/v1/messages' })));
    writeFileSync(
      badPath,
      JSON.stringify(
        makeProbe({
          endpoint: 'https://b.example.com/v1/messages',
          streamTruncated: true,
        })
      )
    );

    const out = makeBufferStream();
    const err = makeBufferStream();
    const rc = await runCli(
      ['compare', cleanPath, badPath, '--html', '--out', htmlPath, '--min-grade', 'B', '--fail-on-tamper', '--json'],
      { stdout: out, stderr: err }
    );
    assert.equal(rc, 2);
    assert.match(err.toString(), /Gate FAIL/);
    const cmpJson = out.toString();
    writeFileSync(compareJsonPath, cmpJson, 'utf8');
    const html = readFileSync(htmlPath, 'utf8');
    assertCleanLeaderboardHtml(html, 'dark');

    // Badge CLI from saved compare JSON must preserve streamTruncated detection -> grade D
    const bOut = makeBufferStream();
    const bErr = makeBufferStream();
    const bRc = await runCli(['badge', '--input', compareJsonPath, '--out', badgePath], {
      stdout: bOut,
      stderr: bErr,
    });
    assert.equal(bRc, 0);
    const badgeSvg = readFileSync(badgePath, 'utf8');
    assertCleanBadgeSvg(badgeSvg);
    assert.match(badgeSvg, /data-grade="D"/);

    // Direct standalone badge
    const sOut = makeBufferStream();
    const sRc = await runCli(['badge', '--grade', 'A+', '--label', 'trust', '--style', 'flat-square'], {
      stdout: sOut,
      stderr: makeBufferStream(),
    });
    assert.equal(sRc, 0);
    assertCleanBadgeSvg(sOut.toString());
    assert.match(sOut.toString(), /data-grade="A\+"/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('fuzz: 1,000 malformed/adversarial gateway JSON inputs never crash or leak XSS', () => {
  let state = 2026122603n;
  const next = () => {
    state ^= (state << 13n) & ((1n << 64n) - 1n);
    state ^= state >> 7n;
    state ^= (state << 17n) & ((1n << 64n) - 1n);
    return Number(state & 0x7fffffffn);
  };
  const pick = (arr) => arr[next() % arr.length];
  const poison = [
    '<script>alert(1)</script>',
    '</script><svg onload=alert(1)>',
    'javascript:alert(1)',
    'red;background:url(https://evil.test)',
    '\u0000\u0007\u202Eevil\uD800',
    'NaN',
    'Infinity',
    -999999,
    1e20,
    null,
    undefined,
    true,
    {},
    [],
    'claude-haiku-4-5',
    'gpt-4o-mini',
    'claude-sonnet-5-5',
  ];

  for (let i = 0; i < 1000; i++) {
    const entry = {
      rank: pick([1, -1, 0, NaN, 'bad', 99]),
      label: pick(poison),
      provider: pick(poison),
      model: pick(poison),
      requestedModel: pick(poison),
      resolvedModel: pick(poison),
      host: pick(poison),
      verdict: pick(['pass', 'warn', 'skimming', 'BOGUS', null]),
      verdictSummary: pick(poison),
      reasons: pick([['prefix_mutation'], ['billed_cost_discount_mismatch'], 'not-array', poison]),
      streamTruncated: pick([true, false, 'yes', null]),
      metrics: {
        cachePassThroughRatio: pick([-5, 0, 0.5, 1.5, NaN, Infinity, '0.9', null]),
        prefixCoverageRatio: pick([-1, 0.2, 2, NaN, null]),
        tokenImpliedDiscountRatio: pick([-1, 0.9, NaN, null]),
        billedDiscountRatio: pick([-1, 0, 0.5, 1, NaN, null]),
        effectiveInputMultiplier: pick([-1, 0.05, 10, NaN, Infinity, null]),
        ttftTurn1Ms: pick([-10, 0, 500, 1e9, NaN, null]),
        ttftTurn2Ms: pick([-10, 0, 150, 5000, NaN, null]),
        p50LatencyMs: pick([-5, 120, NaN, null]),
        p95LatencyMs: pick([-5, 2500, NaN, null]),
      },
      receiptVerification: {
        status: pick(['verified', 'unverified', 'none', 'invalid', 'SPOOF', null]),
        keyId: pick(poison),
      },
      trust: {
        color: pick(['#059669', 'red;url(https://evil.test)', '<script>']),
        grade: 'A+',
      },
    };
    const trust = computeTrustAssessment(entry);
    assert.ok(TRUST_GRADES.includes(trust.grade));
    assert.ok(trust.score >= 0 && trust.score <= 100);
    if (i % 10 === 0) {
      const badge = renderTrustBadge({ grade: trust.grade, score: trust.score }, { label: String(entry.label ?? '') });
      assertCleanBadgeSvg(badge, { allowLiteralTokens: true });
      const html = renderLeaderboardHtml(
        { mode: 'compare', timestamp: '2026-12-26T00:00:00.000Z', entries: [{ ...entry, trust }] },
        { theme: i % 20 === 0 ? 'dark' : 'light' }
      );
      assertCleanLeaderboardHtml(html, i % 20 === 0 ? 'dark' : 'light');
      assert.equal(html.includes('<svg onload=alert(1)>'), false);
    }
  }
});

test('action.yml: contains required inputs, outputs, artifact upload, and no raw input interpolation in run blocks', () => {
  const yml = readFileSync(join(REPO_ROOT, 'action.yml'), 'utf8');
  for (const required of [
    "using: 'composite'",
    'min-grade:',
    'fail-on-tamper:',
    'upload-artifact:',
    'actions/upload-artifact@v4',
    'GITHUB_STEP_SUMMARY',
    'leaderboard.html',
    'trust-badge.svg',
  ]) {
    assert.ok(yml.includes(required), `action.yml missing ${required}`);
  }
  const runBlock = yml.split('run: |')[1]?.split('- name:')[0] || '';
  assert.equal(/\$\{\{\s*inputs\./.test(runBlock), false, 'Do not interpolate inputs.* directly in run: shell script');
});
