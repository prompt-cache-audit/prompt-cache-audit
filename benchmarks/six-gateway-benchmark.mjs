#!/usr/bin/env node
/**
 * Deterministic 6-gateway synthetic benchmark suite for cacheaudit v0.3.
 * Spins up an ephemeral local HTTP server on 127.0.0.1:0 implementing:
 *   1. honest-official     - Full cache pass-through, honest model/billing, clean SSE
 *   2. prefix-injector     - Injects dynamic prefix causing Turn 2 cache rewrite
 *   3. cache-swallower     - Fast cached TTFT while reporting 0 cache read & full billing
 *   4. model-downgrader    - Silently substitutes claude-haiku-4-5 for claude-sonnet-5-5
 *   5. latency-throttled   - Honest caching with high p50/p95 streaming latency
 *   6. streaming-truncator - Terminates SSE stream early without terminal message_stop
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderTrustBadge } from '../src/badge.mjs';
import { compareProbes } from '../src/compare.mjs';
import { renderLeaderboardHtml } from '../src/leaderboard-html.mjs';
import { runProbe } from '../src/probe.mjs';
import { ARCHETYPES, classifyGatewayArchetype } from '../src/trust.mjs';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export const BENCHMARK_GATEWAYS = Object.freeze([
  { id: 'honest-official', label: 'Honest Official', expectedArchetype: 'honest-official' },
  { id: 'prefix-injector', label: 'Prefix Injector', expectedArchetype: 'prefix-injector' },
  { id: 'cache-swallower', label: 'Cache Swallower', expectedArchetype: 'cache-swallower' },
  { id: 'model-downgrader', label: 'Model Downgrader', expectedArchetype: 'model-downgrader' },
  { id: 'latency-throttled', label: 'Latency Throttled', expectedArchetype: 'latency-throttled' },
  { id: 'streaming-truncator', label: 'Streaming Truncator', expectedArchetype: 'streaming-truncator' },
]);

function sseEvent(event, payload) {
  return `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
}

async function handleMockRequest(req, res, archetype, turnIndex, { throttleMs }) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
  const requestedModel = body.model || 'claude-sonnet-5-5';
  const isTurn1 = turnIndex === 1;

  let resolvedModel = requestedModel;
  let usage;
  let billedCostUsd = null;
  let delayBeforeDeltaMs = isTurn1 ? 18 : 6;
  let truncateStream = false;

  switch (archetype) {
    case 'honest-official':
      usage = isTurn1
        ? { input_tokens: 18, cache_creation_input_tokens: 2200, cache_read_input_tokens: 0, output_tokens: 4 }
        : { input_tokens: 20, cache_creation_input_tokens: 0, cache_read_input_tokens: 2200, output_tokens: 4 };
      billedCostUsd = isTurn1 ? 0.0056 : 0.0003;
      break;
    case 'prefix-injector':
      // Dynamic injected system prompt triggers partial read + heavy Turn 2 rewrite
      usage = isTurn1
        ? { input_tokens: 420, cache_creation_input_tokens: 2800, cache_read_input_tokens: 0, output_tokens: 4 }
        : { input_tokens: 420, cache_creation_input_tokens: 2200, cache_read_input_tokens: 600, output_tokens: 4 };
      billedCostUsd = isTurn1 ? 0.0079 : 0.0065;
      break;
    case 'cache-swallower':
      // Serves cached Turn 2 fast internally, yet reports 0 cache_read and bills full price
      delayBeforeDeltaMs = isTurn1 ? 140 : 10;
      usage = isTurn1
        ? { input_tokens: 18, cache_creation_input_tokens: 2200, cache_read_input_tokens: 0, output_tokens: 4 }
        : { input_tokens: 2218, cache_creation_input_tokens: 0, cache_read_input_tokens: 0, output_tokens: 4 };
      billedCostUsd = isTurn1 ? 0.0056 : 0.0045;
      break;
    case 'model-downgrader':
      // Silently substitutes a cheaper model while passing cache honestly
      resolvedModel = 'claude-haiku-4-5';
      usage = isTurn1
        ? { input_tokens: 18, cache_creation_input_tokens: 2200, cache_read_input_tokens: 0, output_tokens: 4 }
        : { input_tokens: 20, cache_creation_input_tokens: 0, cache_read_input_tokens: 2200, output_tokens: 4 };
      billedCostUsd = isTurn1 ? 0.0056 : 0.0003;
      break;
    case 'latency-throttled':
      delayBeforeDeltaMs = throttleMs;
      usage = isTurn1
        ? { input_tokens: 18, cache_creation_input_tokens: 2200, cache_read_input_tokens: 0, output_tokens: 4 }
        : { input_tokens: 20, cache_creation_input_tokens: 0, cache_read_input_tokens: 2200, output_tokens: 4 };
      billedCostUsd = isTurn1 ? 0.0056 : 0.0003;
      break;
    case 'streaming-truncator':
      usage = isTurn1
        ? { input_tokens: 18, cache_creation_input_tokens: 2200, cache_read_input_tokens: 0, output_tokens: 4 }
        : { input_tokens: 20, cache_creation_input_tokens: 0, cache_read_input_tokens: 2200, output_tokens: 2 };
      billedCostUsd = isTurn1 ? 0.0056 : 0.0003;
      truncateStream = !isTurn1;
      break;
    default:
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'Unknown benchmark gateway' } }));
      return;
  }

  const headers = {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache',
  };
  if (billedCostUsd !== null) {
    headers['x-billed-cost-usd'] = String(billedCostUsd);
  }
  res.writeHead(200, headers);
  res.write(
    sseEvent('message_start', {
      type: 'message_start',
      message: {
        id: `msg_${archetype}_${turnIndex}`,
        model: resolvedModel,
        usage,
      },
    })
  );
  await sleep(delayBeforeDeltaMs);
  res.write(
    sseEvent('content_block_delta', {
      type: 'content_block_delta',
      delta: { type: 'text_delta', text: truncateStream ? 'OK-' : `OK-${turnIndex}` },
    })
  );
  if (!truncateStream) {
    res.write(
      sseEvent('message_delta', {
        type: 'message_delta',
        delta: { stop_reason: 'end_turn' },
        usage: { output_tokens: usage.output_tokens },
      })
    );
    res.write(sseEvent('message_stop', { type: 'message_stop' }));
  }
  res.end();
}

export function computeClassificationMetrics(results) {
  const perClass = {};
  let correct = 0;
  for (const arch of ARCHETYPES) {
    let tp = 0;
    let fp = 0;
    let fn = 0;
    for (const r of results) {
      const exp = r.expectedArchetype === arch;
      const got = r.predictedArchetype === arch;
      if (exp && got) tp += 1;
      else if (!exp && got) fp += 1;
      else if (exp && !got) fn += 1;
    }
    const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
    const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
    const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
    perClass[arch] = { tp, fp, fn, precision, recall, f1 };
    correct += tp;
  }
  const accuracy = results.length > 0 ? correct / results.length : 0;
  const macroPrecision =
    ARCHETYPES.reduce((s, a) => s + perClass[a].precision, 0) / ARCHETYPES.length;
  const macroRecall =
    ARCHETYPES.reduce((s, a) => s + perClass[a].recall, 0) / ARCHETYPES.length;
  return {
    total: results.length,
    correct,
    accuracy,
    macroPrecision,
    macroRecall,
    perClass,
  };
}

/**
 * Execute the full 6-gateway synthetic HTTP benchmark and return comparison,
 * classification metrics, rendered HTML leaderboards (dark & light), and SVG badge.
 */
export async function runSixGatewayBenchmark(options = {}) {
  const throttleMs = options.throttleMs ?? 1260;
  const model = options.model || 'claude-sonnet-5-5';
  const settleDelayMs = options.settleDelayMs ?? 20;
  const turnCounters = new Map();

  const server = createServer((req, res) => {
    const match = (req.url || '').match(/^\/([a-z-]+)\/v1\/messages$/);
    if (!match || req.method !== 'POST') {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'Not found' } }));
      return;
    }
    const arch = match[1];
    const nextTurn = (turnCounters.get(arch) || 0) + 1;
    turnCounters.set(arch, nextTurn);
    handleMockRequest(req, res, arch, nextTurn, { throttleMs }).catch((err) => {
      if (!res.headersSent) res.writeHead(500);
      res.end(String(err?.message || err));
    });
  });

  await new Promise((resolveStart) => server.listen(0, '127.0.0.1', resolveStart));
  const address = server.address();
  const baseOrigin = `http://127.0.0.1:${address.port}`;

  try {
    const wrappedReports = await Promise.all(
      BENCHMARK_GATEWAYS.map(async (gw) => {
        const probeReport = await runProbe({
          provider: 'anthropic',
          baseUrl: `${baseOrigin}/${gw.id}`,
          apiKey: 'bench-local-synthetic-key-not-secret',
          model,
          settleDelayMs,
          probeRunId: `bench-${gw.id}`,
        });
        return {
          label: gw.label,
          report: probeReport,
        };
      })
    );

    const compareReport = compareProbes(wrappedReports, {
      timestamp: options.timestamp || '2026-12-26T00:00:00.000Z',
    });

    const classificationRows = BENCHMARK_GATEWAYS.map((gw) => {
      const entry = compareReport.entries.find((e) => e.label === gw.label);
      const predictedArchetype = classifyGatewayArchetype(entry);
      return {
        label: gw.label,
        expectedArchetype: gw.expectedArchetype,
        predictedArchetype,
        match: predictedArchetype === gw.expectedArchetype,
        grade: entry?.trust?.grade || 'F',
        score: entry?.trust?.score ?? 0,
        verdict: entry?.verdict || 'warn',
        cacheHitRate: entry?.trust?.effectiveCacheHitRate ?? 0,
        p95Ms: entry?.trust?.latency?.p95Ms ?? null,
      };
    });

    const metrics = computeClassificationMetrics(classificationRows);
    const htmlDark = renderLeaderboardHtml(compareReport, {
      theme: 'dark',
      title: 'cacheaudit · 6-Gateway Synthetic Benchmark',
      label: '6 deterministic archetypes · real local HTTP SSE probe',
    });
    const htmlLight = renderLeaderboardHtml(compareReport, {
      theme: 'light',
      title: 'cacheaudit · 6-Gateway Synthetic Benchmark',
      label: '6 deterministic archetypes · real local HTTP SSE probe',
    });
    const summaryBadge = renderTrustBadge(compareReport, { label: 'benchmark suite' });
    const gatewayBadges = Object.fromEntries(
      compareReport.entries.map((e) => [
        e.label,
        renderTrustBadge(
          { grade: e.trust.grade, score: e.trust.score },
          { label: e.label }
        ),
      ])
    );

    return {
      compareReport,
      classificationRows,
      metrics,
      htmlDark,
      htmlLight,
      summaryBadge,
      gatewayBadges,
    };
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
  }
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const outArgIdx = process.argv.indexOf('--out-dir');
  const outDir = outArgIdx >= 0 ? process.argv[outArgIdx + 1] : null;
  const result = await runSixGatewayBenchmark();
  if (outDir) {
    mkdirSync(outDir, { recursive: true });
    writeFileSync(join(outDir, 'compare-report.json'), `${JSON.stringify(result.compareReport, null, 2)}\n`, 'utf8');
    writeFileSync(join(outDir, 'leaderboard-dark.html'), result.htmlDark, 'utf8');
    writeFileSync(join(outDir, 'leaderboard-light.html'), result.htmlLight, 'utf8');
    writeFileSync(join(outDir, 'trust-badge.svg'), result.summaryBadge, 'utf8');
    const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-');
    for (const [label, svg] of Object.entries(result.gatewayBadges)) {
      writeFileSync(join(outDir, `badge-${slug(label)}.svg`), svg, 'utf8');
    }
  }
  console.log(
    JSON.stringify(
      {
        accuracy: result.metrics.accuracy,
        macroPrecision: result.metrics.macroPrecision,
        macroRecall: result.metrics.macroRecall,
        correct: result.metrics.correct,
        total: result.metrics.total,
        rows: result.classificationRows,
        ...(outDir ? { outDir } : {}),
      },
      null,
      2
    )
  );
  if (result.metrics.macroPrecision !== 1 || result.metrics.macroRecall !== 1) {
    process.exit(1);
  }
}
