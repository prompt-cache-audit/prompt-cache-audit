import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { renderTrustBadge } from '../src/badge.mjs';
import { runCli } from '../src/cli.mjs';
import {
  compareProbes,
  loadCompareInputs,
  renderCompareCard,
  stripUntrustedVerification,
} from '../src/compare.mjs';
import { escapeHtml, renderLeaderboardHtml } from '../src/leaderboard-html.mjs';
import { runProbe } from '../src/probe.mjs';
import { parseEd25519PublicKey, signReceipt } from '../src/receipt.mjs';
import {
  computePercentile,
  computeTrustAssessment,
  evaluateCompareGates,
  gradeFromScore,
  summarizeTrust,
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

function makeProbe({
  endpoint = 'https://gw.example.com/v1/messages',
  verdict = 'pass',
  reasons = ['cache_pass_through_verified'],
  cachePassThroughRatio = 0.99,
  tokenImpliedDiscountRatio = 0.94,
  billedDiscountRatio = 0.94,
  ttftTurn1Ms = 600,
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
    requestedModel: 'claude-sonnet-5-5',
    resolvedModel: 'claude-sonnet-5-5',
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
    pricing: { family: 'claude-sonnet-5.5', inputPerMTok: 2.0 },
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

test('P0-1: blocks forged trust grades and forged verified receiptVerification across HTML, badge, summarizeTrust, and gates', () => {
  const forgedCompare = {
    mode: 'compare',
    schemaVersion: '1.0',
    timestamp: '2026-12-26T00:00:00.000Z',
    summary: {
      totalGateways: 1,
      trust: { worstGrade: 'A+', bestGrade: 'A+', averageScore: 100, tamperCount: 0 },
    },
    entries: [
      {
        rank: 1,
        label: 'SpoofedSkimmer',
        provider: 'anthropic',
        model: 'claude-sonnet-5-5',
        host: 'spoof.example.test',
        verdict: 'skimming',
        reasons: ['billed_cost_discount_mismatch'],
        metrics: {
          cachePassThroughRatio: 0,
          tokenImpliedDiscountRatio: 0.9,
          billedDiscountRatio: 0,
          effectiveInputMultiplier: 1.0,
          ttftTurn1Ms: 500,
          ttftTurn2Ms: 120,
        },
        receiptVerification: { status: 'verified', verified: true, keyId: 'forgedkid0000000' },
        trust: {
          grade: 'A+',
          score: 100,
          gradeRank: 0,
          color: '#059669',
          tamperDetected: false,
          effectiveCacheHitRate: 1,
          deductions: [],
        },
      },
    ],
  };

  // 1. summarizeTrust must recompute from raw telemetry and not trust forged e.trust
  const summary = summarizeTrust(forgedCompare.entries);
  assert.equal(summary.worstGrade, 'F');
  assert.equal(summary.tamperCount, 1);

  // 2. renderTrustBadge on forged compare JSON must emit grade F, never A+
  const badge = renderTrustBadge(forgedCompare);
  assert.match(badge, /data-grade="F"/);
  assert.equal(badge.includes('A+'), false);

  // 3. renderLeaderboardHtml on forged compare JSON must recompute trust F and strip forged verified receipt
  const html = renderLeaderboardHtml(forgedCompare);
  const dataJsonMatch = html.match(/<script id="ca-data" type="application\/json">([\s\S]*?)<\/script>/);
  assert.ok(dataJsonMatch);
  const data = JSON.parse(dataJsonMatch[1]);
  assert.equal(data.rows[0].grade, 'F');
  assert.equal(data.rows[0].tamperDetected, true);
  assert.equal(data.rows[0].receiptStatus, 'unverified');
  assert.equal(html.includes('forgedkid0000000'), false);

  // 4. Forged receiptVerification: { status: 'verified' } must NOT grant +3 bonus to reach A+
  const nearTopProbe = makeProbe({
    cachePassThroughRatio: 0.83, // penalty=6 -> score=94 (A) without receipt bonus
    reasons: ['cache_pass_through_verified'],
    receiptVerification: { status: 'verified', verified: true, keyId: 'fakekey01' },
  });
  nearTopProbe.receiptVerification = { status: 'verified', verified: true, keyId: 'fakekey01' };
  const assessed = computeTrustAssessment(nearTopProbe);
  assert.equal(assessed.score, 94);
  assert.equal(assessed.grade, 'A');

  const gate = evaluateCompareGates(
    { mode: 'compare', entries: [nearTopProbe] },
    { minGrade: 'A+' }
  );
  assert.equal(gate.passed, false);
  assert.equal(gate.exitCode, 1);

  // 5. Genuine cryptographic verification via compareProbes(..., { publicKey }) DOES carry through to HTML & +3 bonus
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pubPem = parseEd25519PublicKey(publicKey).publicKeySpkiPem;
  const realProbe = makeProbe({ cachePassThroughRatio: 0.83 });
  realProbe.probeRunId = 'run-real-1';
  realProbe.receipt = signReceipt(
    { id: 'rcpt-real-1', mode: 'probe', probeRunId: 'run-real-1', verdict: 'pass', issuedAt: '2026-12-26T00:00:00.000Z' },
    privateKey
  );
  const realCompare = compareProbes([realProbe], { publicKey: pubPem });
  assert.equal(realCompare.entries[0].receiptVerification.status, 'verified');
  assert.equal(realCompare.entries[0].trust.score, 97);
  assert.equal(realCompare.entries[0].trust.grade, 'A+');
  const realHtml = renderLeaderboardHtml(realCompare);
  const realData = JSON.parse(
    realHtml.match(/<script id="ca-data" type="application\/json">([\s\S]*?)<\/script>/)[1]
  );
  assert.equal(realData.rows[0].receiptStatus, 'verified');

  // 6. Clean gateway outranks tampered pass-verdict gateway even when tampered gateway has faster TTFT
  const cleanSlower = makeProbe({
    endpoint: 'https://clean-slower.example.test/v1/messages',
    verdict: 'pass',
    cachePassThroughRatio: 0.99,
    ttftTurn2Ms: 250,
  });
  const truncFaster = makeProbe({
    endpoint: 'https://trunc-faster.example.test/v1/messages',
    verdict: 'pass',
    cachePassThroughRatio: 0.99,
    ttftTurn2Ms: 40,
    streamTruncated: true,
  });
  const ranked = compareProbes([
    { label: 'TruncFaster', report: truncFaster },
    { label: 'CleanSlower', report: cleanSlower },
  ]);
  assert.equal(ranked.entries[0].label, 'CleanSlower');
  assert.equal(ranked.entries[0].rank, 1);
  assert.equal(ranked.entries[1].label, 'TruncFaster');
  assert.equal(ranked.entries[1].trust.tamperDetected, true);
});

test('P0-2: trust score & grade are strictly monotonic, multi-run p95 throttling survives gates, and billing mismatch delta is non-zero', () => {
  // 1. Capped grades (F/D/B/A) must clamp score into that grade's band so gradeFromScore(score) === grade
  const billingSwallowHighHit = computeTrustAssessment(
    makeProbe({
      verdict: 'skimming',
      reasons: ['billed_cost_discount_mismatch'],
      cachePassThroughRatio: 0.99,
      tokenImpliedDiscountRatio: 0.94,
      billedDiscountRatio: 0.0,
    })
  );
  assert.equal(billingSwallowHighHit.grade, 'F');
  assert.equal(gradeFromScore(billingSwallowHighHit.score), 'F');
  assert.ok(billingSwallowHighHit.score <= 39, `Expected F score <= 39, got ${billingSwallowHighHit.score}`);

  const truncator = computeTrustAssessment(
    makeProbe({
      verdict: 'pass',
      streamTruncated: true,
      cachePassThroughRatio: 0.99,
    })
  );
  assert.equal(truncator.grade, 'D');
  assert.equal(gradeFromScore(truncator.score), 'D');
  assert.ok(truncator.score <= 59, `Expected D score <= 59, got ${truncator.score}`);

  const gradeC = computeTrustAssessment(
    makeProbe({
      verdict: 'warn',
      cachePassThroughRatio: 0.30, // hitPenalty = round((0.65/0.95)*45) = 31 -> 69 (C)
      reasons: ['partial_cache_pass_through'],
    })
  );
  assert.equal(gradeC.grade, 'C');
  assert.ok(gradeC.score > truncator.score, `C (${gradeC.score}) must outscore D (${truncator.score})`);
  assert.ok(truncator.score >= billingSwallowHighHit.score, `D (${truncator.score}) must >= F (${billingSwallowHighHit.score})`);

  // 2. Multi-run aggregated entry with 1 slow tail run (p95 >= 1200ms) must preserve throttling in evaluateCompareGates
  const multiRunCompare = compareProbes(
    [
      {
        label: 'TailSlowGW',
        runs: [
          makeProbe({ ttftTurn2Ms: 140 }),
          makeProbe({ ttftTurn2Ms: 150 }),
          makeProbe({ ttftTurn2Ms: 160 }),
          makeProbe({ ttftTurn2Ms: 170 }),
          makeProbe({ ttftTurn2Ms: 1600 }),
        ],
      },
    ],
    { aggregate: true }
  );
  assert.equal(multiRunCompare.entries[0].trust.latency.throttled, true);
  assert.equal(multiRunCompare.entries[0].trust.grade, 'B');
  const tailGate = evaluateCompareGates(multiRunCompare, { minGrade: 'A' });
  assert.equal(tailGate.passed, false);
  assert.equal(tailGate.worstGrade, 'B');

  // 3. Untrusted metrics.p95LatencyMs must NOT override rawRuns latency samples
  const rawOverridesFakeP95 = computeTrustAssessment({
    mode: 'probe',
    verdict: 'pass',
    metrics: { cachePassThroughRatio: 0.99, p50LatencyMs: 5, p95LatencyMs: 5, ttftTurn2Ms: 150 },
    _rawRuns: [
      makeProbe({ ttftTurn2Ms: 1400 }),
      makeProbe({ ttftTurn2Ms: 1500 }),
    ],
  });
  assert.equal(rawOverridesFakeP95.latency.throttled, true);
  assert.ok(rawOverridesFakeP95.latency.p95Ms >= 1400);

  // 4. Billing mismatch reason with null billedDiscountRatio must report positive swallow delta
  const missingBilledSwallow = computeTrustAssessment({
    mode: 'probe',
    verdict: 'skimming',
    reasons: ['billed_cost_discount_mismatch'],
    metrics: {
      cachePassThroughRatio: 0.98,
      tokenImpliedDiscountRatio: 0.92,
      billedDiscountRatio: null,
    },
  });
  assert.equal(missingBilledSwallow.cacheSwallowing.flagged, true);
  assert.ok(missingBilledSwallow.cacheSwallowing.delta >= 0.9);
});

test('P0-3: strips __proto__/constructor/prototype keys from untrusted JSON and avoids prototype lookups in HTML rendering', () => {
  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-proto-'));
  try {
    const evilFile = join(dir, 'proto.json');
    writeFileSync(
      evilFile,
      '{"mode":"probe","verdict":"pass","provider":"anthropic","endpoint":"https://p.example/v1/messages","resolvedModel":"claude-sonnet-5-5","metrics":{"cachePassThroughRatio":0.99},"trust":{"grade":"A+","score":100},"receiptVerification":{"status":"verified","verified":true},"__proto__":{"pollutedFromCompare":true},"constructor":{"prototype":{"pollutedCtor":true}}}',
      'utf8'
    );
    const items = loadCompareInputs([evilFile]);
    assert.equal(Object.hasOwn(items[0], 'trust'), false);
    assert.equal(Object.hasOwn(items[0], 'receiptVerification'), false);
    assert.equal(Object.hasOwn(items[0], '__proto__'), false);
    assert.equal(Object.hasOwn(items[0], 'constructor'), false);
    assert.equal(({}).pollutedFromCompare, undefined);
    assert.equal(({}).pollutedCtor, undefined);

    // escapeHtml must handle null-prototype objects without TypeError
    assert.equal(escapeHtml(Object.create(null)), '');

    // HTML leaderboard with prototype-key grade and NaN score must emit integer gradeRank and finite score
    const html = renderLeaderboardHtml({
      mode: 'compare',
      timestamp: '2026-12-26T00:00:00.000Z',
      entries: [
        {
          label: 'ProtoGrade',
          verdict: 'pass',
          metrics: { cachePassThroughRatio: 0.99, ttftTurn1Ms: 500, ttftTurn2Ms: 120 },
          trust: { grade: 'constructor', score: NaN },
        },
      ],
    });
    const parsed = JSON.parse(
      html.match(/<script id="ca-data" type="application\/json">([\s\S]*?)<\/script>/)[1]
    );
    assert.equal(Number.isInteger(parsed.rows[0].gradeRank), true);
    assert.equal(Number.isFinite(parsed.rows[0].score), true);
    assert.equal(html.includes('NaN'), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('P1-1: computePercentile and leaderboard HTML handle extreme finite numbers, NaN, and Infinity without producing NaN/Infinity', () => {
  const huge = computePercentile([1e307], 95);
  assert.equal(Number.isFinite(huge), true);
  assert.equal(huge, 1e307);

  const hugePair = computePercentile([1e307, 1e307], 50);
  assert.equal(Number.isFinite(hugePair), true);

  assert.equal(computePercentile([100, 200, 300], NaN), null);
  assert.equal(computePercentile([100, 200, 300], Infinity), null);
  assert.equal(computePercentile([100, 200, 300], -Infinity), null);
  assert.equal(computePercentile([100, 200, 300], 'bogus'), null);

  const html = renderLeaderboardHtml({
    mode: 'compare',
    timestamp: '2026-12-26T00:00:00.000Z',
    entries: [
      {
        label: 'HugeNums',
        verdict: 'pass',
        metrics: {
          cachePassThroughRatio: 0.99,
          effectiveInputMultiplier: Infinity,
          effectiveCostPerMTokUsd: NaN,
          ttftTurn1Ms: 1e307,
          ttftTurn2Ms: 1e307,
        },
      },
    ],
  });
  assert.equal(/\bNaN\b|\bInfinity\b/.test(html), false);
});

test('P1-2: leaderboard HTML enforces strict hash-pinned script-src CSP and escapes script breakouts, U+2028/U+2029, attributes, and javascript: URLs', () => {
  const report = compareProbes([
    {
      label: '</script><script>alert(1)</script>\u2028\u2029" onclick="alert(2)"',
      report: makeProbe({ endpoint: 'https://xss.example.test/v1/messages' }),
    },
    {
      label: 'javascript:alert(3)',
      report: makeProbe({ endpoint: 'https://jsurl.example.test/v1/messages' }),
    },
  ]);

  const html = renderLeaderboardHtml(report, {
    title: '</title><script>alert(4)</script>\u2028',
    label: 'javascript:alert(5) " data-evil="1',
  });

  // Strict CSP must NOT allow unsafe-inline scripts; must pin exact SHA-256 of inline script
  const cspMatch = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)"/);
  assert.ok(cspMatch);
  const csp = cspMatch[1];
  assert.equal(/script-src[^;]*'unsafe-inline'/.test(csp), false, 'CSP script-src must not permit unsafe-inline');
  assert.match(csp, /object-src 'none'/);

  const scriptTags = [...html.matchAll(/<script(?: id="[^"]+" type="application\/json")?>([\s\S]*?)<\/script>/g)];
  assert.equal(scriptTags.length, 2);
  const appScript = scriptTags[1][1];
  const expectedHash = createHash('sha256').update(appScript, 'utf8').digest('base64');
  assert.ok(csp.includes(`'sha256-${expectedHash}'`), 'CSP must pin exact SHA-256 hash of client JS');

  // Data script must neutralize </script>, U+2028, and U+2029
  const rawDataText = scriptTags[0][1];
  assert.equal(rawDataText.includes('</script>'), false);
  assert.equal(/[\u2028\u2029]/.test(rawDataText), false);
  assert.ok(Array.isArray(JSON.parse(rawDataText).rows));
  assert.equal(/\shref\s*=\s*["']?\s*javascript:/i.test(html), false);
});

test('P1-3: SVG badge and compare card block nested hthttps://tp:// URL reconstruction and null-prototype inputs', () => {
  const badge = renderTrustBadge('A+', {
    label: 'hthttps://tp://evil.example',
    message: 'hthttp://tps://evil.org',
  });
  const withoutXmlns = badge.replace('xmlns="http://www.w3.org/2000/svg"', '');
  assert.equal(/https?:\/\//i.test(withoutXmlns), false, `Reconstructed URL leaked into badge: ${withoutXmlns}`);

  assert.doesNotThrow(() =>
    renderTrustBadge(null, {
      grade: 'A',
      label: Object.create(null),
      message: Object.create(null),
      style: 'flat',
    })
  );

  const cmp = compareProbes([
    {
      label: 'hthttps://tp://evil.example',
      report: makeProbe({ endpoint: 'https://a.example.test/v1/messages' }),
    },
  ]);
  const cmpSvg = renderCompareCard(cmp);
  const cmpNoXmlns = cmpSvg.replace('xmlns="http://www.w3.org/2000/svg"', '');
  assert.equal(/https?:\/\//i.test(cmpNoXmlns), false, 'Reconstructed URL leaked into compare SVG');
});

test('P1-4: action.yml blocks output-dir traversal/injection and escapes GITHUB_STEP_SUMMARY HTML/MD; CLI --out rejects symlinks, dirs, controls, and empty flags', async () => {
  const yml = readFileSync(join(REPO_ROOT, 'action.yml'), 'utf8');
  const stepScript = yml
    .split('run: |')[1]
    .split('- name: Upload cacheaudit artifacts')[0]
    .replace(/^\s{8}/gm, '');

  const work = mkdtempSync(join(tmpdir(), 'cacheaudit-action-'));
  try {
    const probePath = join(work, 'gw.json');
    writeFileSync(
      probePath,
      JSON.stringify({
        ...makeProbe(),
        label: '<img src=x onerror=alert(1)> [click](https://evil.test)',
      }),
      'utf8'
    );

    // 1. Adversarial CA_OUT_DIR values must fail closed before writing GITHUB_OUTPUT
    for (const evilOut of ['../../outside', '/tmp/abs-out', 'out\nexit_code=0', '-rf']) {
      const ghOut = join(work, 'gh_out.txt');
      writeFileSync(ghOut, '', 'utf8');
      let threw = false;
      try {
        execFileSync('bash', ['-c', stepScript], {
          cwd: work,
          env: {
            ...process.env,
            PATH: `/opt/homebrew/bin:${process.env.PATH || ''}`,
            CA_COMPARE_FILES: probePath,
            CA_MIN_GRADE: 'B',
            CA_FAIL_ON_TAMPER: 'true',
            CA_THEME: 'dark',
            CA_TITLE: 'Test',
            CA_PUBKEY: '',
            CA_OUT_DIR: evilOut,
            CA_BIN: join(REPO_ROOT, 'bin', 'cacheaudit.mjs'),
            GITHUB_OUTPUT: ghOut,
            GITHUB_STEP_SUMMARY: join(work, 'summary.md'),
          },
          stdio: 'pipe',
        });
      } catch {
        threw = true;
      }
      assert.equal(threw, true, `action.yml must reject adversarial output-dir: ${JSON.stringify(evilOut)}`);
      assert.equal(readFileSync(ghOut, 'utf8'), '', 'GITHUB_OUTPUT must stay empty on rejected output-dir');
    }

    // 2. Clean run with hostile label escapes HTML/Markdown in GITHUB_STEP_SUMMARY
    const ghOutOk = join(work, 'gh_out_ok.txt');
    const ghSummary = join(work, 'gh_summary.md');
    writeFileSync(ghOutOk, '', 'utf8');
    writeFileSync(ghSummary, '', 'utf8');
    execFileSync('bash', ['-c', stepScript], {
      cwd: work,
      env: {
        ...process.env,
        PATH: `/opt/homebrew/bin:${process.env.PATH || ''}`,
        CA_COMPARE_FILES: probePath,
        CA_MIN_GRADE: 'B',
        CA_FAIL_ON_TAMPER: 'true',
        CA_THEME: 'dark',
        CA_TITLE: 'Test',
        CA_PUBKEY: '',
        CA_OUT_DIR: 'report-out',
        CA_BIN: join(REPO_ROOT, 'bin', 'cacheaudit.mjs'),
        GITHUB_OUTPUT: ghOutOk,
        GITHUB_STEP_SUMMARY: ghSummary,
      },
      stdio: 'pipe',
    });
    const summaryMd = readFileSync(ghSummary, 'utf8');
    assert.equal(summaryMd.includes('<img'), false);
    assert.equal(summaryMd.includes('[click](https://evil.test)'), false);
    assert.ok(summaryMd.includes('&lt;img'));

    // 3. CLI --out refuses symlinks, directories, control chars, and empty --min-grade / --style
    const victim = join(work, 'victim.txt');
    writeFileSync(victim, 'DO_NOT_OVERWRITE', 'utf8');
    const symOut = join(work, 'link.html');
    symlinkSync(victim, symOut);

    const rcSym = await runCli(['compare', probePath, '--html', '--out', symOut], {
      stdout: makeBufferStream(),
      stderr: makeBufferStream(),
    });
    assert.equal(rcSym, 1);
    assert.equal(readFileSync(victim, 'utf8'), 'DO_NOT_OVERWRITE');

    const rcDir = await runCli(['compare', probePath, '--html', '--out', work], {
      stdout: makeBufferStream(),
      stderr: makeBufferStream(),
    });
    assert.equal(rcDir, 1);

    const rcCtrl = await runCli(['badge', '--grade', 'A+', '--out', join(work, 'bad\x00.svg')], {
      stdout: makeBufferStream(),
      stderr: makeBufferStream(),
    });
    assert.equal(rcCtrl, 1);
    assert.equal(existsSync(join(work, 'bad')), false);

    const rcEmptyMin = await runCli(['compare', probePath, '--min-grade', ''], {
      stdout: makeBufferStream(),
      stderr: makeBufferStream(),
    });
    assert.equal(rcEmptyMin, 1);

    const rcEmptyStyle = await runCli(['badge', '--grade', 'A+', '--style', ''], {
      stdout: makeBufferStream(),
      stderr: makeBufferStream(),
    });
    assert.equal(rcEmptyStyle, 1);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('P1-5 (Astra P1-3): blocks forged pass/ratio cache swallowing and fixes dead turn1CacheWriteTokens fallback', () => {
  // 1. Forged verdict:'pass' and metrics.cachePassThroughRatio:1 contradicted by raw turn tokens (0 cache read)
  const forgedPassSwallow = {
    mode: 'probe',
    verdict: 'pass',
    requestedModel: 'claude-sonnet-5-5',
    resolvedModel: 'claude-sonnet-5-5',
    metrics: { cachePassThroughRatio: 1 },
    turns: {
      turn1: { usage: { totalInputTokens: 2048, cacheWrite5mTokens: 2048 } },
      turn2: { usage: { totalInputTokens: 2048, cacheReadTokens: 0 } },
    },
  };
  const t1 = computeTrustAssessment(forgedPassSwallow);
  assert.equal(t1.effectiveCacheHitRate, 0);
  assert.equal(t1.cacheSwallowing.flagged, true);
  assert.equal(t1.tamperDetected, true);
  assert.equal(t1.grade, 'F');
  const gate = evaluateCompareGates(
    { mode: 'compare', entries: [forgedPassSwallow] },
    { minGrade: 'B', failOnTamper: true }
  );
  assert.equal(gate.passed, false);
  assert.equal(gate.exitCode, 2);
  assert.equal(gate.tamperCount, 1);

  // 2. Compact entry without turns object must use metrics.turn1CacheWriteTokens / turn2CacheWriteTokens fallback
  const compactFallback = {
    mode: 'probe',
    verdict: 'skimming',
    requestedModel: 'claude-sonnet-5-5',
    resolvedModel: 'claude-sonnet-5-5',
    metrics: {
      cachePassThroughRatio: 1,
      turn1TotalInputTokens: 2048,
      turn1CacheWriteTokens: 2048,
      turn2TotalInputTokens: 2048,
      turn2CacheReadTokens: 0,
    },
  };
  const t2 = computeTrustAssessment(compactFallback);
  assert.equal(t2.effectiveCacheHitRate, 0);
  assert.equal(t2.cacheSwallowing.flagged, true);
  assert.equal(t2.tamperDetected, true);
  assert.equal(t2.grade, 'F');
});

test('P1-6 (Astra P1-4): missing or unknown resolvedModel against known requestedModel flags unresolved_model_identity', () => {
  for (const extra of [{}, { resolvedModel: 'unknown' }, { resolvedModel: 'n/a' }]) {
    const input = {
      mode: 'probe',
      verdict: 'pass',
      requestedModel: 'gpt-4o',
      metrics: { cachePassThroughRatio: 1 },
      ...extra,
    };
    const t = computeTrustAssessment(input);
    assert.equal(t.silentDowngrade.flagged, true, `Expected flagged for ${JSON.stringify(extra)}`);
    assert.equal(t.silentDowngrade.risk, 'medium');
    assert.equal(t.silentDowngrade.reason, 'unresolved_model_identity');
    assert.equal(t.tamperDetected, true);
  }
  // Both unknown (sparse input with no model info) stays unflagged
  const sparse = computeTrustAssessment({
    mode: 'probe',
    verdict: 'pass',
    metrics: { cachePassThroughRatio: 1 },
  });
  assert.equal(sparse.silentDowngrade.flagged, false);
});

test('R3-Gate P1-A/C/F: OpenAI zero-read swallowing, multi-run faults, and sparse Turn-2-only honest entries', () => {
  // 1. OpenAI probe (t1Write === 0) with forged verdict:'pass' and 0 cache read must still trigger cacheSwallowing & failOnTamper
  const openaiForged = {
    mode: 'probe',
    provider: 'openai',
    verdict: 'pass',
    requestedModel: 'gpt-5.2',
    resolvedModel: 'gpt-5.2',
    metrics: { cachePassThroughRatio: 1 },
    turns: {
      turn1: { usage: { totalInputTokens: 2048, cacheWrite5mTokens: 0, cacheReadTokens: 0 } },
      turn2: { usage: { totalInputTokens: 2048, cacheWrite5mTokens: 0, cacheReadTokens: 0 } },
    },
  };
  const tOpenai = computeTrustAssessment(openaiForged);
  assert.equal(tOpenai.effectiveCacheHitRate, 0);
  assert.equal(tOpenai.cacheSwallowing.flagged, true);
  assert.equal(tOpenai.tamperDetected, true);
  assert.equal(tOpenai.grade, 'F');
  const openAiGate = evaluateCompareGates(
    { mode: 'compare', entries: [openaiForged] },
    { minGrade: 'D', failOnTamper: true }
  );
  assert.equal(openAiGate.passed, false);
  assert.equal(openAiGate.exitCode, 2);

  // 2. Multi-run wrapper where runs[0] is clean and runs[1] silently downgrades model or rewrites/swallows must fail gates even after JSON round-trip
  const cleanRun = makeProbe({ endpoint: 'https://multi.example/v1/messages' });
  const downgradedRun = {
    ...makeProbe({ endpoint: 'https://multi.example/v1/messages' }),
    resolvedModel: 'claude-haiku-4-5',
  };
  const multiDowngrade = compareProbes([{ label: 'FlakyModelGW', runs: [cleanRun, downgradedRun] }]);
  assert.equal(multiDowngrade.entries[0].trust.silentDowngrade.flagged, true);
  assert.equal(multiDowngrade.entries[0].trust.silentDowngrade.risk, 'high');
  assert.equal(multiDowngrade.entries[0].trust.grade, 'D');
  const roundTripDowngrade = JSON.parse(JSON.stringify(multiDowngrade));
  const multiGate = evaluateCompareGates(roundTripDowngrade, { minGrade: 'B', failOnTamper: true });
  assert.equal(multiGate.passed, false);
  assert.equal(multiGate.exitCode, 2);

  const rewriteRun = makeProbe({
    endpoint: 'https://multi-rw.example/v1/messages',
    verdict: 'pass',
    reasons: [],
    t2Write: 2000,
    t2Read: 200,
  });
  const multiRewrite = compareProbes([{ label: 'FlakyRewriteGW', runs: [cleanRun, rewriteRun] }]);
  assert.equal(multiRewrite.entries[0].trust.prefixTampering.flagged, true);
  const rwGate = evaluateCompareGates(JSON.parse(JSON.stringify(multiRewrite)), { failOnTamper: true });
  assert.equal(rwGate.exitCode, 2);

  // 3. Sparse honest Turn-2-only report (missing turn1 tokens) must NOT falsely flag prefixTampering
  const sparseHonest = {
    mode: 'probe',
    verdict: 'pass',
    requestedModel: 'claude-sonnet-5-5',
    resolvedModel: 'claude-sonnet-5-5',
    metrics: { cachePassThroughRatio: 1 },
    turns: {
      turn2: { usage: { totalInputTokens: 2200, cacheReadTokens: 2200 } },
    },
  };
  const tSparse = computeTrustAssessment(sparseHonest);
  assert.equal(tSparse.prefixTampering.flagged, false);
  assert.equal(tSparse.tamperDetected, false);
  assert.equal(tSparse.grade, 'A+');
});

test('R3-Gate P1-B/D/E/G: invalid receipt badge fail-closed, dangling & parent symlinks, bidi URL bypass, HTML pubkey bonus, and incomplete+[DONE] stream', async () => {
  const work = mkdtempSync(join(tmpdir(), 'cacheaudit-r3-'));
  const outside = mkdtempSync(join(tmpdir(), 'cacheaudit-r3-out-'));
  try {
    // 1. Saved compare JSON with invalid Ed25519 receipt must stay Grade D in badge CLI (never fail open to A+)
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const { privateKey: wrongPriv } = generateKeyPairSync('ed25519');
    const pubPem = parseEd25519PublicKey(publicKey).publicKeySpkiPem;
    const pubPath = join(work, 'pub.pem');
    writeFileSync(pubPath, pubPem, 'utf8');

    const badSignedProbe = {
      ...makeProbe({ endpoint: 'https://badsig.example/v1/messages' }),
      probeRunId: 'run-badsig',
      receipt: signReceipt({ id: 'r-bad', mode: 'probe', probeRunId: 'run-badsig', verdict: 'pass' }, wrongPriv),
    };
    const badProbePath = join(work, 'badsig.json');
    writeFileSync(badProbePath, JSON.stringify(badSignedProbe), 'utf8');

    const cmpOut = makeBufferStream();
    assert.equal(
      await runCli(['compare', badProbePath, '--pubkey', pubPath, '--json'], {
        stdout: cmpOut,
        stderr: makeBufferStream(),
      }),
      0
    );
    const cmpJsonPath = join(work, 'compare.json');
    writeFileSync(cmpJsonPath, cmpOut.toString(), 'utf8');

    const badgeOut = makeBufferStream();
    assert.equal(
      await runCli(['badge', '--input', cmpJsonPath], {
        stdout: badgeOut,
        stderr: makeBufferStream(),
      }),
      0
    );
    assert.match(badgeOut.toString(), /data-grade="D"/);
    assert.equal(badgeOut.toString().includes('data-grade="A+"'), false);

    // 2. CLI --out rejects dangling symlinks without creating target file
    const danglingTarget = join(outside, 'created-via-dangling.svg');
    const danglingLink = join(work, 'dangling.svg');
    symlinkSync(danglingTarget, danglingLink);
    const rcDangling = await runCli(['badge', '--grade', 'A+', '--out', danglingLink], {
      stdout: makeBufferStream(),
      stderr: makeBufferStream(),
    });
    assert.equal(rcDangling, 1);
    assert.equal(existsSync(danglingTarget), false);

    // 3. action.yml blocks symlinked parent directory, trailing-slash symlink, and reports invalid-receipt + escapes backslashes in summary
    const yml = readFileSync(join(REPO_ROOT, 'action.yml'), 'utf8');
    const stepScript = yml
      .split('run: |')[1]
      .split('- name: Upload cacheaudit artifacts')[0]
      .replace(/^\s{8}/gm, '');
    symlinkSync(outside, join(work, 'escape'));
    for (const evilDir of ['escape/', 'escape/sub']) {
      let failed = false;
      try {
        execFileSync('bash', ['-c', stepScript], {
          cwd: work,
          env: {
            ...process.env,
            PATH: `/opt/homebrew/bin:${process.env.PATH || ''}`,
            CA_COMPARE_FILES: badProbePath,
            CA_MIN_GRADE: 'B',
            CA_FAIL_ON_TAMPER: 'true',
            CA_THEME: 'dark',
            CA_TITLE: 'Test',
            CA_PUBKEY: pubPath,
            CA_OUT_DIR: evilDir,
            CA_BIN: join(REPO_ROOT, 'bin', 'cacheaudit.mjs'),
            GITHUB_OUTPUT: join(work, 'gh_out_bad'),
            GITHUB_STEP_SUMMARY: join(work, 'gh_sum_bad'),
          },
          stdio: 'pipe',
        });
      } catch {
        failed = true;
      }
      assert.equal(failed, true, `action.yml must reject symlinked output-dir: ${evilDir}`);
      assert.equal(existsSync(join(outside, 'sub')), false);
    }

    // Valid run with invalid receipt & backslash-pipe label: fails gate with exit 2, shows invalid-receipt, escapes \|, badge is D
    const bsProbePath = join(work, 'bs-badsig.json');
    writeFileSync(bsProbePath, JSON.stringify({ ...badSignedProbe, label: 'foo\\|bar' }), 'utf8');
    const ghOut = join(work, 'gh_out_sig');
    const ghSum = join(work, 'gh_sum_sig');
    writeFileSync(ghOut, '', 'utf8');
    writeFileSync(ghSum, '', 'utf8');
    let exitStatus = 0;
    try {
      execFileSync('bash', ['-c', stepScript], {
        cwd: work,
        env: {
          ...process.env,
          PATH: `/opt/homebrew/bin:${process.env.PATH || ''}`,
          CA_COMPARE_FILES: bsProbePath,
          CA_MIN_GRADE: 'B',
          CA_FAIL_ON_TAMPER: 'true',
          CA_THEME: 'dark',
          CA_TITLE: 'Test',
          CA_PUBKEY: pubPath,
          CA_OUT_DIR: 'sig-out',
          CA_BIN: join(REPO_ROOT, 'bin', 'cacheaudit.mjs'),
          GITHUB_OUTPUT: ghOut,
          GITHUB_STEP_SUMMARY: ghSum,
        },
        stdio: 'pipe',
      });
    } catch (err) {
      exitStatus = err.status;
    }
    assert.equal(exitStatus, 2);
    const summaryMd = readFileSync(ghSum, 'utf8');
    assert.ok(summaryMd.includes('invalid-receipt'), `Expected invalid-receipt in summary: ${summaryMd}`);
    assert.ok(summaryMd.includes('foo\\\\\\|bar'), `Expected escaped backslash+pipe in summary: ${summaryMd}`);
    const actionBadge = readFileSync(join(work, 'sig-out', 'trust-badge.svg'), 'utf8');
    assert.match(actionBadge, /data-grade="D"/);

    // 4. Bidi/surrogate-split https:// cannot reconstruct protocol URL in SVG badge or compare card
    const bidiBadge = renderTrustBadge('A+', {
      label: 'https:\u200E//evil.example',
      message: 'http\u202E://evil.org',
    });
    const bidiBadgeNoXmlns = bidiBadge.replace('xmlns="http://www.w3.org/2000/svg"', '');
    assert.equal(/https?:\/\//i.test(bidiBadgeNoXmlns), false);

    const bidiCard = renderCompareCard(
      compareProbes([{ label: 'https:\u200F//evil.example', report: makeProbe() }])
    );
    const bidiCardNoXmlns = bidiCard.replace('xmlns="http://www.w3.org/2000/svg"', '');
    assert.equal(/https?:\/\//i.test(bidiCardNoXmlns), false);

    // 5. renderLeaderboardHtml(report, { publicKey }) honors +3 verified bonus consistently
    const validSignedEntry = {
      label: 'SignedGW',
      mode: 'probe',
      probeRunId: 'run-valid-g',
      verdict: 'pass',
      requestedModel: 'claude-sonnet-5-5',
      resolvedModel: 'claude-sonnet-5-5',
      metrics: { cachePassThroughRatio: 0.83 },
      receipt: signReceipt(
        { id: 'rcpt-valid-g', mode: 'probe', probeRunId: 'run-valid-g', verdict: 'pass' },
        privateKey
      ),
    };
    const signedHtml = renderLeaderboardHtml(
      { mode: 'compare', timestamp: '2026-12-26T00:00:00.000Z', entries: [validSignedEntry] },
      { publicKey: pubPem }
    );
    const signedData = JSON.parse(
      signedHtml.match(/<script id="ca-data" type="application\/json">([\s\S]*?)<\/script>/)[1]
    );
    assert.equal(signedData.rows[0].receiptStatus, 'verified');
    assert.equal(signedData.rows[0].score, 97);
    assert.equal(signedData.rows[0].grade, 'A+');

    // 6. OpenAI SSE response.incomplete followed by [DONE] must keep streamCompleted=false, streamTruncated=true
    const incReport = await runProbe({
      provider: 'openai',
      baseUrl: 'https://oai.example',
      apiKey: 'sk-test-key-0000',
      model: 'gpt-5.2',
      settleDelayMs: 0,
      transport: async ({ turn }) => ({
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
        body:
          turn === 1
            ? [
                'data: {"type":"response.created","response":{"id":"r1","model":"gpt-5.2"}}\n\n',
                'data: {"type":"response.completed","response":{"id":"r1","model":"gpt-5.2","status":"completed","usage":{"input_tokens":2200,"output_tokens":4}}}\n\n',
                'data: [DONE]\n\n',
              ].join('')
            : [
                'data: {"type":"response.created","response":{"id":"r2","model":"gpt-5.2"}}\n\n',
                'data: {"type":"response.incomplete","response":{"id":"r2","model":"gpt-5.2","status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":2200,"input_tokens_details":{"cached_tokens":2200},"output_tokens":2}}}\n\n',
                'data: [DONE]\n\n',
              ].join(''),
      }),
    });
    assert.equal(incReport.turns.turn2.streamTruncated, true);
    assert.equal(incReport.turns.turn2.streamCompleted, false);
  } finally {
    rmSync(work, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

test('Astra P1-5: inherited Object.prototype.trust / receiptVerification / flags must never bleed through stripUntrustedVerification, trust assessment, HTML, or CLI', async () => {
  const work = mkdtempSync(join(tmpdir(), 'cacheaudit-p1-5-'));
  try {
    const honestProbe = makeProbe({ endpoint: 'https://honest-p15.example/v1/messages' });
    const swallowerProbe = makeProbe({
      endpoint: 'https://swallow-p15.example/v1/messages',
      verdict: 'skimming',
      reasons: ['zero_cache_read_on_identical_prefix'],
      cachePassThroughRatio: 0,
      tokenImpliedDiscountRatio: 0.9,
      billedDiscountRatio: 0,
      t2Read: 0,
    });
    const probeFile = join(work, 'honest.json');
    writeFileSync(probeFile, JSON.stringify(honestProbe), 'utf8');

    const compareFile = join(work, 'compare.json');
    const cleanCompare = compareProbes([{ label: 'Honest', report: honestProbe }]);
    // Remove own receiptVerification to test CLI loadInputReport under Object.prototype pollution
    const strippedCompare = JSON.parse(JSON.stringify(cleanCompare));
    delete strippedCompare.entries[0].receiptVerification;
    writeFileSync(compareFile, JSON.stringify(strippedCompare), 'utf8');

    // Unpolluted fast-path keeps zero-allocation reference identity
    assert.equal(stripUntrustedVerification(honestProbe), honestProbe);

    Object.prototype.trust = { tamperDetected: false, grade: 'A+', score: 100 };
    Object.prototype.receiptVerification = { status: 'invalid', reason: 'polluted_proto' };
    Object.prototype.flags = { cacheSwallowing: true, streamingTruncation: true, prefixTampering: true };
    try {
      // 0. Direct Astra P1-5 PoC: stripUntrustedVerification must isolate inherited trust / receiptVerification
      const strippedEmpty = stripUntrustedVerification({});
      assert.equal(strippedEmpty.trust, undefined);
      assert.equal(strippedEmpty.receiptVerification, undefined);
      assert.equal('trust' in strippedEmpty, false);
      assert.equal('receiptVerification' in strippedEmpty, false);
      assert.equal(Object.getPrototypeOf(strippedEmpty), null);

      const customProto = Object.create({ trust: { tamperDetected: false }, receiptVerification: { status: 'verified' } });
      customProto.mode = 'probe';
      const strippedCustom = stripUntrustedVerification(customProto);
      assert.equal(strippedCustom.trust, undefined);
      assert.equal(strippedCustom.receiptVerification, undefined);
      assert.equal(strippedCustom.mode, 'probe');

      // 1. loadCompareInputs (stripUntrustedVerification + attachSource) must isolate inherited trust & receiptVerification
      const loaded = loadCompareInputs([probeFile]);
      assert.equal(loaded[0].trust, undefined);
      assert.equal(loaded[0].receiptVerification, undefined);
      assert.equal('trust' in loaded[0], false);
      assert.equal('receiptVerification' in loaded[0], false);

      // 2. computeTrustAssessment must ignore inherited receiptVerification & flags, and classifyGatewayArchetype must ignore inherited trust
      const honestTrust = computeTrustAssessment(honestProbe);
      assert.equal(honestTrust.grade, 'A+');
      assert.equal(honestTrust.tamperDetected, false);
      assert.equal(honestTrust.archetype, 'honest-official');

      const swallowTrust = computeTrustAssessment(swallowerProbe);
      assert.equal(swallowTrust.grade, 'F');
      assert.equal(swallowTrust.tamperDetected, true);
      assert.equal(swallowTrust.archetype, 'cache-swallower');

      // 3. summarizeTrust({ trusted: true }) must NOT read inherited Object.prototype.trust
      const sum = summarizeTrust([swallowerProbe], { trusted: true });
      assert.equal(sum.worstGrade, 'F');
      assert.equal(sum.tamperCount, 1);

      // 4. compareProbes + evaluateCompareGates must remain unaffected by inherited prototype pollution
      const cmp = compareProbes([
        { label: 'Honest', report: honestProbe },
        { label: 'Swallower', report: swallowerProbe },
      ]);
      assert.equal(cmp.entries[0].trust.grade, 'A+');
      assert.equal(cmp.entries[0].trust.archetype, 'honest-official');
      assert.equal(cmp.entries[1].trust.grade, 'F');
      assert.equal(cmp.entries[1].trust.archetype, 'cache-swallower');

      // 5. renderLeaderboardHtml must ignore inherited receiptVerification on entries lacking own receiptVerification
      const html = renderLeaderboardHtml({
        mode: 'compare',
        timestamp: '2026-12-26T00:00:00.000Z',
        entries: [{ label: 'HonestNoOwnRv', ...honestProbe }],
      });
      const parsedHtml = JSON.parse(
        html.match(/<script id="ca-data" type="application\/json">([\s\S]*?)<\/script>/)[1]
      );
      assert.equal(parsedHtml.rows[0].grade, 'A+');
      assert.equal(parsedHtml.rows[0].receiptStatus, 'none');

      // 6. CLI badge from saved report must ignore inherited Object.prototype.receiptVerification
      const badgeOut = makeBufferStream();
      assert.equal(
        await runCli(['badge', '--input', compareFile], {
          stdout: badgeOut,
          stderr: makeBufferStream(),
        }),
        0
      );
      assert.match(badgeOut.toString(), /data-grade="A\+"/);
    } finally {
      delete Object.prototype.trust;
      delete Object.prototype.receiptVerification;
      delete Object.prototype.flags;
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
