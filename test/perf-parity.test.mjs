import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { renderTrustBadge } from '../src/badge.mjs';
import { compareProbes, formatCompareMarkdown, renderCompareCard } from '../src/compare.mjs';
import { escapeHtml, renderLeaderboardHtml } from '../src/leaderboard-html.mjs';
import { cleanSingleLine, escapeXml, stripHttpProtocols } from '../src/share-card.mjs';
import { computePercentile, computeTrustAssessment, detectSilentDowngrade } from '../src/trust.mjs';

const sha256 = (s) => createHash('sha256').update(s, 'utf8').digest('hex');

function naiveEscape(value, aposEntity) {
  const clean = String(value ?? '')
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\uFFFE\uFFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '');
  return clean
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, aposEntity);
}

function naiveMeasureBadgeWidth(text) {
  let w = 0;
  for (const ch of String(text ?? '')) {
    if (ch === 'i' || ch === 'l' || ch === 'I' || ch === '.' || ch === ':' || ch === '!' || ch === '|') w += 4.2;
    else if (ch === ' ' || ch === '-' || ch === '(' || ch === ')' || ch === '/') w += 4.6;
    else if (ch === 'm' || ch === 'w' || ch === 'M' || ch === 'W') w += 9.2;
    else if (ch === '+' || ch === '%') w += 8.2;
    else if (ch >= 'A' && ch <= 'Z') w += 7.6;
    else if (ch >= '0' && ch <= '9') w += 7.0;
    else w += 6.6;
  }
  return Math.ceil(w);
}

function makeRng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function build20x50Workload(seed = 0x5EED) {
  const rng = makeRng(seed);
  const archetypes = [
    'honest-official',
    'prefix-injector',
    'cache-swallower',
    'model-downgrader',
    'latency-throttled',
    'streaming-truncator',
  ];
  const fixedTs = '2026-12-26T00:00:00.000Z';
  const flatRuns = [];
  const grouped = [];

  for (let g = 0; g < 20; g++) {
    const arch = archetypes[g % archetypes.length];
    const label = g === 0
      ? 'Alpha <Relay> & "Fast" \u{1F680}'
      : g === 1
        ? 'Beta\u00A0NBSP\u202Ebidi\'s GW'
        : g === 2
          ? 'Gamma https://evil.test/x'
          : `gateway-${String(g + 1).padStart(2, '0')} (${arch})`;
    const endpoint = `https://gw-${String(g + 1).padStart(2, '0')}.relay.example.test/v1/messages`;
    const reqModel = g % 3 === 0 ? 'claude-sonnet-5-5' : g % 3 === 1 ? 'claude-opus-4-6' : 'gpt-5-codex';
    const resModel = arch === 'model-downgrader' ? (g % 3 === 2 ? 'gpt-4o-mini' : 'claude-haiku-4-5') : reqModel;
    const runs = [];

    for (let r = 0; r < 50; r++) {
      const jitter = Math.floor(rng() * 80);
      const t1Ms = arch === 'cache-swallower' ? 450 + jitter : arch === 'latency-throttled' ? 1600 + jitter * 4 : 550 + jitter;
      const t2Ms = arch === 'cache-swallower' ? 90 + Math.floor(rng() * 40) : arch === 'latency-throttled' ? 1300 + jitter * 5 : 150 + Math.floor(rng() * 60);
      const hit = arch === 'cache-swallower' ? 0 : arch === 'prefix-injector' ? 0.3 : 0.96 + rng() * 0.035;
      const disc = arch === 'cache-swallower' ? 0 : arch === 'prefix-injector' ? 0.2 : 0.87 + rng() * 0.03;
      const t2Read = arch === 'prefix-injector' ? 600 : Math.round(2200 * hit);
      const t2Write = arch === 'prefix-injector' ? 2100 : 0;
      const run = {
        mode: 'probe',
        provider: g % 3 === 2 ? 'openai' : 'anthropic',
        endpoint,
        label,
        requestedModel: reqModel,
        resolvedModel: resModel,
        verdict: arch === 'cache-swallower' ? 'skimming' : arch === 'honest-official' ? 'pass' : 'warn',
        verdictSummary: `arch=<${arch}> & r=${r} "q" 's'`,
        reasons: arch === 'prefix-injector'
          ? ['unexpected_turn2_cache_rewrite', 'prefix_mutation']
          : arch === 'cache-swallower'
            ? ['zero_cache_read_on_identical_prefix']
            : arch === 'streaming-truncator'
              ? ['stream_truncated']
              : [],
        expectedPrefixChars: 4200,
        streamTruncated: arch === 'streaming-truncator',
        timestamp: fixedTs,
        pricing: { inputPerMTok: g % 3 === 1 ? 15 : 3 },
        turns: {
          turn1: { ttftMs: t1Ms, usage: { totalInputTokens: 2220, cacheWrite5mTokens: 2200, cacheWrite1hTokens: 0, cacheReadTokens: 0, uncachedInputTokens: 20 } },
          turn2: { ttftMs: t2Ms, streamTruncated: arch === 'streaming-truncator', stopReason: arch === 'streaming-truncator' ? 'truncated' : 'end_turn', usage: { totalInputTokens: arch === 'prefix-injector' ? 3280 : 2220, cacheWrite5mTokens: t2Write, cacheWrite1hTokens: 0, cacheReadTokens: t2Read, uncachedInputTokens: 20 } },
        },
        metrics: {
          cachePassThroughRatio: Number(hit.toFixed(4)),
          prefixCoverageRatio: Number(hit.toFixed(4)),
          tokenImpliedDiscountRatio: Number((disc + 0.02).toFixed(4)),
          effectiveDiscountRatio: Number(disc.toFixed(4)),
          effectiveInputMultiplier: Number(Math.max(0, 1 - disc).toFixed(4)),
          billedDiscountRatio: Number(Math.max(0, disc - 0.01).toFixed(4)),
          ttftTurn1Ms: t1Ms,
          ttftTurn2Ms: t2Ms,
          ttftSpeedupRatio: Number((t1Ms / t2Ms).toFixed(2)),
          estimatedProbeCostUsd: 0.004 + rng() * 0.002,
        },
      };
      runs.push(run);
      flatRuns.push(run);
    }
    grouped.push({ label, runs });
  }

  return { flatRuns, grouped, fixedTs };
}

test('perf parity: charCodeAt escapeHtml/escapeXml and stripHttpProtocols match naive reference on edge cases', () => {
  const rocket = '\u{1F680}';
  const samples = [
    '',
    'plain ascii 1234567890-=_+./:',
    '&<>"\'',
    `<script src="x" data-a='y'>&ok</script>`,
    `tabs\tand\nlf\rcr\u0000\u0008\u000B\u000C\u000E\u001F\u007F\uFFFE\uFFFFend`,
    `\uD800\uD800\uDC00mid\uD800\uDC00\uDC00tail\uDC00\uD800${rocket}`,
    `bidi\u202E\u2066\u061C\u200Fhthttps://tp://secret.example/path`,
    `prefix shttps://k-abcdef1234567890 suffix`,
  ];

  for (const s of samples) {
    assert.equal(escapeHtml(s), naiveEscape(s, '&#39;'));
    assert.equal(escapeXml(s), naiveEscape(s, '&apos;'));
  }
  assert.equal(stripHttpProtocols('clean ascii label'), 'clean ascii label');
  assert.equal(stripHttpProtocols('hthttps://tp://evil.test/x'), 'evil.test/x');

  // Re-sanitization after stripping http(s):// must stay active in badges and compare cards.
  const hiddenSecretBadge = renderTrustBadge('A+', { label: 'shttps://k-abcdef1234567890' });
  assert.equal(hiddenSecretBadge.includes('abcdef1234567890'), false);
  assert.match(hiddenSecretBadge, /\[REDACTED\]/);

  // Surrogate pairs count as a single glyph width in badges.
  const emojiLabel = `ok ${rocket}${rocket}!!`;
  const expectedTotalW = Math.max(36, naiveMeasureBadgeWidth(emojiLabel) + 12) + Math.max(30, naiveMeasureBadgeWidth('A+') + 12);
  const emojiBadge = renderTrustBadge('A+', { label: emojiLabel, message: 'A+' });
  assert.match(emojiBadge, new RegExp(`width="${expectedTotalW}"`));

  // cleanSingleLine parity
  assert.equal(cleanSingleLine('a\u00A0b  c\t\nd', 32), 'a b c d');
  assert.equal(detectSilentDowngrade('claude-sonnet-5-5', 'claude-sonnet-5-5').flagged, false);
  assert.equal(detectSilentDowngrade('unknown', 'unknown').flagged, false);
  assert.equal(detectSilentDowngrade('', '').requested, 'unknown');
  assert.equal(computePercentile([30, 'bad', -5, 10, 20], 50), 20);
});

test('perf parity: 20-gateway x 50-run aggregate vs grouped pipeline produces identical SHA-256 outputs', () => {
  const { flatRuns, grouped, fixedTs } = build20x50Workload(0x5EED);

  const cmpAgg = compareProbes(flatRuns, { aggregate: true, timestamp: fixedTs });
  const cmpGrp = compareProbes(grouped, { timestamp: fixedTs });

  assert.equal(cmpAgg.entries.length, 20);
  assert.equal(sha256(JSON.stringify(cmpAgg)), sha256(JSON.stringify(cmpGrp)));

  const htmlDarkA = renderLeaderboardHtml(cmpAgg, { theme: 'dark' });
  const htmlDarkB = renderLeaderboardHtml(cmpGrp, { theme: 'dark' });
  assert.equal(sha256(htmlDarkA), sha256(htmlDarkB));

  const htmlLightA = renderLeaderboardHtml(cmpAgg, { theme: 'light' });
  const htmlLightB = renderLeaderboardHtml(cmpGrp, { theme: 'light' });
  assert.equal(sha256(htmlLightA), sha256(htmlLightB));

  // Verify embedded JSON payload escapes <, >, &, U+2028, U+2029.
  const dataMatch = htmlDarkA.match(/<script id="ca-data" type="application\/json">([\s\S]*?)<\/script>/);
  assert.ok(dataMatch);
  assert.equal(/[<>&\u2028\u2029]/.test(dataMatch[1]), false);

  assert.equal(sha256(renderTrustBadge(cmpAgg, { label: 'fleet' })), sha256(renderTrustBadge(cmpGrp, { label: 'fleet' })));
  assert.equal(sha256(renderCompareCard(cmpAgg, { theme: 'dark' })), sha256(renderCompareCard(cmpGrp, { theme: 'dark' })));
  assert.equal(sha256(formatCompareMarkdown(cmpAgg)), sha256(formatCompareMarkdown(cmpGrp)));

  // Raw multi-run computeTrustAssessment preserves determinism and accepts precompiled secret plan inputs.
  const rawEntry = { ...flatRuns[0], _rawRuns: grouped[0].runs };
  const t1 = computeTrustAssessment(rawEntry, { secrets: ['alpha-secret-token'] });
  const t2 = computeTrustAssessment(rawEntry, { secrets: ['alpha-secret-token'] });
  assert.equal(sha256(JSON.stringify(t1)), sha256(JSON.stringify(t2)));
});
