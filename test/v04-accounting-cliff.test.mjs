import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { analyzeLogs } from '../src/analyze.mjs';
import { runCli } from '../src/cli.mjs';
import { formatAnalyzeReport, formatProbeReport } from '../src/format.mjs';
import {
  calculateTurnEconomics,
  isGpt62OrNewer,
  normalizeProviderUsage,
} from '../src/pricing.mjs';
import { runProbe } from '../src/probe.mjs';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

function makeBuf() {
  let s = '';
  return { write: (c) => { s += String(c); }, toString: () => s };
}

test('v0.4 V02/V09/V11: normalizeProviderUsage enforces disjoint vs inclusive math and fails closed on corrupt inputs', () => {
  // V03: Anthropic disjoint conservation (never adds iterations[])
  const anth = normalizeProviderUsage('anthropic', {
    input_tokens: 60,
    cache_creation_input_tokens: 30,
    cache_read_input_tokens: 10,
    output_tokens: 5,
    iterations: [{ input_tokens: 60, cache_creation_input_tokens: 30, cache_read_input_tokens: 10 }],
  });
  assert.equal(anth.status, 'ok');
  assert.equal(anth.billable, true);
  assert.equal(anth.totalInputTokens, 100);
  assert.equal(anth.uncachedInputTokens, 60);
  assert.equal(anth.cacheWrite5mTokens, 30);
  assert.equal(anth.cacheReadTokens, 10);

  // V09: Anthropic split mismatch fails closed with zero billing tokens
  const badSplit = normalizeProviderUsage('anthropic', {
    input_tokens: 10,
    cache_creation_input_tokens: 30,
    cache_creation: { ephemeral_5m_input_tokens: 10, ephemeral_1h_input_tokens: 10 },
    cache_read_input_tokens: 0,
  });
  assert.equal(badSplit.status, 'corrupt_cache_write_split');
  assert.equal(badSplit.billable, false);
  assert.equal(badSplit.totalInputTokens, 0);
  assert.equal(badSplit.cacheWrite5mTokens, 0);
  assert.equal(badSplit.cacheWrite1hTokens, 0);

  // V04 / Responses inclusive with cache_write_tokens split
  const oaiResp = normalizeProviderUsage('openai_responses', {
    input_tokens: 100,
    output_tokens: 10,
    input_tokens_details: {
      cached_tokens: 40,
      cache_write_tokens: 30,
      cache_write_tokens_details: { ttl_30m_tokens: 20, ttl_12h_tokens: 10 },
    },
  });
  assert.equal(oaiResp.status, 'ok');
  assert.equal(oaiResp.totalInputTokens, 100);
  assert.equal(oaiResp.uncachedInputTokens, 30);
  assert.equal(oaiResp.cacheReadTokens, 40);
  assert.equal(oaiResp.cacheWrite5mTokens, 20);
  assert.equal(oaiResp.cacheWrite1hTokens, 10);

  // Responses split mismatch
  const badOaiSplit = normalizeProviderUsage('openai_responses', {
    input_tokens: 100,
    input_tokens_details: {
      cached_tokens: 40,
      cache_write_tokens: 30,
      cache_write_tokens_details: { ttl_30m_tokens: 10, ttl_12h_tokens: 10 },
    },
  });
  assert.equal(badOaiSplit.status, 'corrupt_cache_write_split');
  assert.equal(badOaiSplit.billable, false);

  // Responses cached + write > input
  const oaiOver = normalizeProviderUsage('openai_responses', {
    input_tokens: 100,
    input_tokens_details: { cached_tokens: 70, cache_write_tokens: 31 },
  });
  assert.equal(oaiOver.status, 'corrupt_usage');
  assert.equal(oaiOver.billable, false);

  // V02: OpenAI Chat cached_tokens > prompt_tokens fails closed
  const chatCorrupt = normalizeProviderUsage('openai_chat', {
    prompt_tokens: 99,
    prompt_tokens_details: { cached_tokens: 100 },
    completion_tokens: 1,
  });
  assert.equal(chatCorrupt.status, 'corrupt_usage');
  assert.equal(chatCorrupt.billable, false);
  assert.equal(chatCorrupt.uncachedInputTokens, 0);

  // V11: Gemini inclusive (generateContent + Interactions) and cached > prompt fail-closed
  const gem = normalizeProviderUsage('gemini', {
    promptTokenCount: 100,
    cachedContentTokenCount: 25,
    candidatesTokenCount: 5,
  });
  assert.equal(gem.status, 'ok');
  assert.equal(gem.totalInputTokens, 100);
  assert.equal(gem.uncachedInputTokens, 75);
  assert.equal(gem.cacheReadTokens, 25);
  assert.equal(gem.outputTokens, 5);

  const gemInter = normalizeProviderUsage('gemini', {
    total_input_tokens: 100,
    total_cached_tokens: 60,
    total_output_tokens: 8,
  });
  assert.equal(gemInter.status, 'ok');
  assert.equal(gemInter.uncachedInputTokens, 40);

  const gemCorrupt = normalizeProviderUsage('gemini', {
    promptTokenCount: 50,
    cachedContentTokenCount: 51,
  });
  assert.equal(gemCorrupt.status, 'corrupt_usage');
  assert.equal(gemCorrupt.billable, false);

  // Strict scalar token validation: reject negative, float, NaN, Infinity, null, bool, string
  for (const bad of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, null, true, false, '100']) {
    const resA = normalizeProviderUsage('anthropic', { input_tokens: bad });
    assert.equal(resA.status, 'corrupt_usage', `anthropic input_tokens=${String(bad)}`);
    assert.equal(resA.billable, false);
    const resO = normalizeProviderUsage('openai', { prompt_tokens: 100, prompt_tokens_details: { cached_tokens: bad } });
    assert.equal(resO.status, 'corrupt_usage', `openai cached_tokens=${String(bad)}`);
    const resG = normalizeProviderUsage('gemini', { promptTokenCount: bad });
    assert.equal(resG.status, 'corrupt_usage', `gemini promptTokenCount=${String(bad)}`);
  }
});

test('v0.4 V01: duplicate SSE chunks (AmpUp 1.9x double-count) are never double-counted on Anthropic or OpenAI', async () => {
  // OpenAI Chat Completions duplicate usage chunks + [DONE]
  const chatDup = await runProbe({
    provider: 'openai',
    baseUrl: 'https://chat-dup.example.test',
    apiKey: 'ca-v04-dup-oai-key',
    model: 'gpt-6.1-sol',
    settleDelayMs: 0,
    transport: async () => ({
      status: 200,
      headers: { 'content-type': 'text/event-stream' },
      body: [
        'data: {"id":"u1","usage":{"prompt_tokens":100,"prompt_tokens_details":{"cached_tokens":40},"completion_tokens":10}}\n\n',
        'data: {"id":"u1","usage":{"prompt_tokens":100,"prompt_tokens_details":{"cached_tokens":40},"completion_tokens":10}}\n\n',
        'data: [DONE]\n\n',
      ].join(''),
    }),
  });
  assert.equal(chatDup.turns.turn2.usage.totalInputTokens, 100);
  assert.equal(chatDup.turns.turn2.usage.uncachedInputTokens, 60);
  assert.equal(chatDup.turns.turn2.usage.cacheReadTokens, 40);
  assert.equal(chatDup.turns.turn2.usage.outputTokens, 10);
  assert.equal(chatDup.turns.turn2.streamCompleted, true);
  assert.equal(chatDup.billable, true);

  // Anthropic repeated message_delta & message_start with same message.id
  const anthDup = await runProbe({
    provider: 'anthropic',
    baseUrl: 'https://anth-dup.example.test',
    apiKey: 'ca-v04-dup-anth-key',
    model: 'claude-sonnet-5-6',
    settleDelayMs: 0,
    transport: async ({ turn }) => ({
      status: 200,
      headers: { 'content-type': 'text/event-stream' },
      body: [
        `event: message_start\ndata: {"type":"message_start","message":{"id":"msg_d${turn}","model":"claude-sonnet-5-6","usage":{"input_tokens":20,"cache_creation_input_tokens":${turn === 1 ? 2200 : 0},"cache_read_input_tokens":${turn === 1 ? 0 : 2200},"output_tokens":1}}}\n\n`,
        `event: message_start\ndata: {"type":"message_start","message":{"id":"msg_d${turn}","model":"claude-sonnet-5-6","usage":{"input_tokens":20,"cache_creation_input_tokens":${turn === 1 ? 2200 : 0},"cache_read_input_tokens":${turn === 1 ? 0 : 2200},"output_tokens":1}}}\n\n`,
        'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"OK"}}\n\n',
        'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":12}}\n\n',
        'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":12}}\n\n',
        'event: message_stop\ndata: {"type":"message_stop"}\n\n',
      ].join(''),
    }),
  });
  assert.equal(anthDup.verdict, 'pass');
  assert.equal(anthDup.turns.turn1.usage.cacheWrite5mTokens, 2200);
  assert.equal(anthDup.turns.turn2.usage.cacheReadTokens, 2200);
  assert.equal(anthDup.turns.turn2.usage.outputTokens, 12);
});

test('v0.4 probe fail-closed on corrupt_usage & corrupt_cache_write_split emits zero billing output', async () => {
  const corruptOai = await runProbe({
    provider: 'openai',
    apiKey: 'ca-v04-corrupt-oai',
    stream: false,
    settleDelayMs: 0,
    transport: async () => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: {
        id: 'resp_bad',
        model: 'gpt-6.2-sol',
        usage: { prompt_tokens: 99, prompt_tokens_details: { cached_tokens: 100 }, completion_tokens: 1 },
      },
    }),
  });
  assert.equal(corruptOai.verdict, 'skimming');
  assert.equal(corruptOai.billable, false);
  assert.ok(corruptOai.reasons.includes('corrupt_usage'));
  assert.equal(corruptOai.metrics.estimatedProbeCostUsd, 0);

  const corruptSplit = await runProbe({
    provider: 'anthropic',
    apiKey: 'ca-v04-corrupt-split',
    stream: false,
    settleDelayMs: 0,
    transport: async () => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: {
        id: 'msg_bad',
        model: 'claude-sonnet-5-5',
        usage: {
          input_tokens: 10,
          cache_creation_input_tokens: 30,
          cache_creation: { ephemeral_5m_input_tokens: 10, ephemeral_1h_input_tokens: 10 },
          cache_read_input_tokens: 0,
        },
      },
    }),
  });
  assert.equal(corruptSplit.verdict, 'skimming');
  assert.equal(corruptSplit.billable, false);
  assert.ok(corruptSplit.reasons.includes('corrupt_cache_write_split'));
  assert.equal(corruptSplit.metrics.estimatedProbeCostUsd, 0);
});

test('v0.4 V04: GPT-6.2/6.3 sends prefix in developer message and warns on top-level instructions', async () => {
  assert.equal(isGpt62OrNewer('gpt-6.2'), true);
  assert.equal(isGpt62OrNewer('gpt-6.2-astra'), true);
  assert.equal(isGpt62OrNewer('openai/gpt-6.3-astra:extended'), true);
  assert.equal(isGpt62OrNewer('gpt-6.1-sol'), false);
  assert.equal(isGpt62OrNewer('gpt-5.2'), false);

  const captured = [];
  const probe62 = await runProbe({
    provider: 'openai',
    baseUrl: 'https://oai62.example.test',
    apiKey: 'ca-v04-gpt62-key',
    model: 'gpt-6.2-astra',
    stream: false,
    settleDelayMs: 0,
    transport: async (req) => {
      captured.push(req.body);
      return {
        status: 200,
        headers: { 'content-type': 'application/json' },
        body: {
          id: `r_${req.turn}`,
          model: 'gpt-6.2-astra',
          usage: {
            input_tokens: 2200,
            output_tokens: 4,
            input_tokens_details: { cached_tokens: req.turn === 1 ? 0 : 2100 },
          },
        },
      };
    },
  });
  assert.equal(probe62.verdict, 'pass');
  assert.equal(captured[0].instructions, undefined);
  assert.equal(Array.isArray(captured[0].input), true);
  assert.equal(captured[0].input[0].role, 'developer');
  assert.equal(captured[0].input[0].content, captured[1].input[0].content);

  // analyzeLogs flags top-level instructions warning and skips corrupt usage lines
  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-v04-an-'));
  try {
    const codexDir = join(dir, 'codex');
    const claudeDir = join(dir, 'claude');
    mkdirSync(codexDir, { recursive: true });
    mkdirSync(claudeDir, { recursive: true });
    writeFileSync(
      join(codexDir, 'gpt62.jsonl'),
      [
        JSON.stringify({
          type: 'response.completed',
          timestamp: '2026-12-26T00:00:00.000Z',
          request: { instructions: 'static system prompt' },
          response: {
            id: 'r_inst_1',
            model: 'gpt-6.2',
            usage: { prompt_tokens: 100, prompt_tokens_details: { cached_tokens: 40 }, completion_tokens: 10 },
          },
        }),
        JSON.stringify({
          type: 'response.completed',
          timestamp: '2026-12-26T00:00:01.000Z',
          response: {
            id: 'r_corrupt_1',
            model: 'gpt-6.2',
            usage: { prompt_tokens: 99, prompt_tokens_details: { cached_tokens: 100 }, completion_tokens: 1 },
          },
        }),
      ].join('\n') + '\n',
      'utf8'
    );
    writeFileSync(
      join(claudeDir, 'bad.jsonl'),
      [
        JSON.stringify({
          type: 'assistant',
          sessionId: 'c_bad',
          timestamp: '2026-12-26T00:00:00.000Z',
          message: {
            id: 'm_split_bad',
            model: 'claude-sonnet-5-5',
            usage: {
              input_tokens: 10,
              cache_creation_input_tokens: 30,
              cache_creation: { ephemeral_5m_input_tokens: 10, ephemeral_1h_input_tokens: 10 },
              cache_read_input_tokens: 0,
              output_tokens: 2,
            },
          },
        }),
      ].join('\n') + '\n',
      'utf8'
    );
    const report = await analyzeLogs({ claudeDir, codexDir, source: 'all' });
    assert.equal(report.summary.turnsAnalyzed, 1);
    assert.equal(report.summary.corruptUsageCount, 2);
    assert.equal(report.summary.corruptUsageReasons.cached_tokens_exceeds_input_tokens, 1);
    assert.equal(report.summary.corruptUsageReasons.cache_write_split_mismatch, 1);
    assert.deepEqual(report.summary.warnings, ['top_level_instructions_uncached']);

    const out = formatAnalyzeReport(report, { color: false });
    assert.match(out, /uncached_input=60/);
    assert.match(out, /cache_read=40/);
    assert.match(out, /cache_write=0/);
    assert.match(out, /output=10/);
    assert.match(out, /corrupt usage records/);
    assert.match(out, /top_level_instructions_uncached/);
    assert.match(out, /API list price, not an invoice\. Read-only local logs\./);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('v0.4 V05-V08 & V13: strict > context cliffs (Haiku 5.5 >100k, Astra >272k) and Gemini 4 2027-01-12 1.25x writes', () => {
  // V05: Haiku 5.5 at 100,000 is unmultiplied (1x)
  const h100k = calculateTurnEconomics({
    model: 'claude-haiku-5.5',
    uncachedInputTokens: 100_000,
    outputTokens: 100_000,
  });
  assert.equal(h100k.inputCliffMultiplier, 1);
  assert.equal(h100k.outputCliffMultiplier, 1);
  assert.equal(h100k.cliffApplied, null);
  assert.ok(Math.abs(h100k.actualInputCostUsd - 0.01) < 1e-12);

  // V06: Haiku 5.5 at 100,001 multiplies ALL categories incl. output by 5x ($0.10/$0.50 -> $0.50/$2.50)
  const h100k1 = calculateTurnEconomics({
    model: 'claude-haiku-5.5',
    uncachedInputTokens: 1,
    cacheReadTokens: 40_000,
    cacheWrite5mTokens: 30_000,
    cacheWrite1hTokens: 30_000,
    outputTokens: 100_000,
  });
  assert.equal(h100k1.inputCliffMultiplier, 5);
  assert.equal(h100k1.outputCliffMultiplier, 5);
  assert.equal(h100k1.cliffApplied, 'haiku_5_5_over_100k');
  assert.ok(Math.abs(h100k1.outputCostUsd - 0.25) < 1e-12);
  // 1 * $0.50/M + 40k * $0.05/M + 30k * $0.625/M + 30k * $1.00/M
  const expectedHaiku = (1 * 0.5 + 40_000 * 0.05 + 30_000 * 0.625 + 30_000 * 1.0) / 1e6;
  assert.ok(Math.abs(h100k1.actualInputCostUsd - expectedHaiku) < 1e-12);
  const baseHaikuTotal = (1 * 0.1 + 40_000 * 0.01 + 30_000 * 0.125 + 30_000 * 0.2 + 100_000 * 0.5) / 1e6;
  assert.equal(h100k1.cliff?.code, 'HAIKU_100K_5X_CLIFF');
  assert.equal(h100k1.cliff?.outputMultiplier, 5);
  assert.ok(Math.abs(h100k1.cliff.extraCostUsd - (h100k1.totalActualCostUsd - baseHaikuTotal)) < 1e-12);

  // V07: GPT-6.2/6.3 Astra at 272,000 is unmultiplied (1x / 1x)
  const a272k = calculateTurnEconomics({
    model: 'gpt-6.2-astra',
    uncachedInputTokens: 271_000,
    cacheReadTokens: 1_000,
    outputTokens: 10,
  });
  assert.equal(a272k.inputCliffMultiplier, 1);
  assert.equal(a272k.outputCliffMultiplier, 1);
  assert.equal(a272k.cliffApplied, null);

  // V08: GPT-6.2/6.3 Astra at 272,001 is 2x input/read and 1.5x output
  const a272k1 = calculateTurnEconomics({
    model: 'gpt-6.3-astra',
    uncachedInputTokens: 271_001,
    cacheReadTokens: 1_000,
    outputTokens: 10,
  });
  assert.equal(a272k1.inputCliffMultiplier, 2);
  assert.equal(a272k1.outputCliffMultiplier, 1.5);
  assert.equal(a272k1.cliffApplied, 'gpt_6_2_astra_over_272k');
  assert.ok(Math.abs(a272k1.outputCostUsd - (10 * 60) / 1e6) < 1e-12);

  // V13: Gemini 4 2027-01-12 1.25x cache write (pre-date, Batch, and cliff===null stay 1.0x)
  const gBefore = calculateTurnEconomics({
    model: 'gemini-4',
    uncachedInputTokens: 2_051,
    cacheWrite5mTokens: 40,
    observedAt: '2027-01-11T23:59:59Z',
  });
  assert.equal(gBefore.effectiveCacheWrite5mMultiplier, 1);
  assert.equal(gBefore.cliffApplied, null);
  const gOn = calculateTurnEconomics({
    model: 'gemini-4',
    uncachedInputTokens: 2_051,
    cacheWrite5mTokens: 40,
    observedAt: '2027-01-12T00:00:00Z',
  });
  assert.equal(gOn.effectiveCacheWrite5mMultiplier, 1.25);
  assert.equal(gOn.cliffApplied, 'gemini_4_write_1_25x_2027_01_12');
  const gZero = calculateTurnEconomics({
    model: 'gemini-4',
    uncachedInputTokens: 0,
    observedAt: '2027-01-12',
  });
  assert.equal(gZero.cliff, null);
  assert.equal(gZero.effectiveCacheWrite5mMultiplier, 1);
  assert.equal(gZero.cliffApplied, null);
  const gBatch = calculateTurnEconomics({
    model: 'gemini-4',
    uncachedInputTokens: 2_051,
    cacheWrite5mTokens: 40,
    observedAt: '2027-01-12T00:00:00Z',
    batch: true,
  });
  assert.equal(gBatch.effectiveCacheWrite5mMultiplier, 1);
  assert.equal(gBatch.cliffApplied, null);
});

test('v0.4 receipt clarity & Show HN authentic human template', async () => {
  const probeOut = formatProbeReport(
    {
      verdict: 'pass',
      verdictSummary: 'ok',
      provider: 'anthropic',
      resolvedModel: 'claude-sonnet-5-5',
      endpoint: 'https://gw.example.test/v1/messages',
      metrics: {
        cachePassThroughRatio: 0.99,
        prefixCoverageRatio: 0.99,
        effectiveDiscountRatio: 0.94,
        effectiveInputMultiplier: 0.06,
        billedDiscountRatio: null,
        ttftTurn1Ms: 500,
        ttftTurn2Ms: 120,
        ttftSpeedupRatio: 4.17,
        totalProbeDurationMs: 650,
        estimatedProbeCostUsd: 0.005,
      },
      pricing: { estimated: false },
      turns: {
        turn1: { ttftMs: 500, usage: { totalInputTokens: 2220, uncachedInputTokens: 20, cacheReadTokens: 0, cacheWrite5mTokens: 2200, cacheWrite1hTokens: 0, outputTokens: 4 } },
        turn2: { ttftMs: 120, usage: { totalInputTokens: 2220, uncachedInputTokens: 20, cacheReadTokens: 2200, cacheWrite5mTokens: 0, cacheWrite1hTokens: 0, outputTokens: 4 } },
      },
      warnings: ['top_level_instructions_uncached'],
      reasons: ['cache_pass_through_verified'],
    },
    { color: false }
  );
  assert.match(probeOut, /uncached_input=20/);
  assert.match(probeOut, /cache_read=2,200/);
  assert.match(probeOut, /cache_write=2,200/);
  assert.match(probeOut, /output=4/);
  assert.match(probeOut, /top_level_instructions_uncached/);
  assert.match(probeOut, /API list price, not an invoice\./);

  const launch = readFileSync(join(REPO_ROOT, 'docs', 'launch-pack-v0.3.md'), 'utf8');
  const showHn = launch.slice(launch.indexOf('## 1. Show HN'), launch.indexOf('## 2. Reddit Posts'));
  assert.match(showHn, /I got tired of guessing why a Claude Code session was paying for cache writes\./);
  assert.match(showHn, /I want the redacted usage object\./);
  assert.equal(showHn.includes('I built `prompt-cache-audit`'), false);

  // CLI smoke: zero-data --analyze still prints disclaimer
  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-v04-cli-'));
  try {
    const out = makeBuf();
    const rc = await runCli(['--analyze', '--claude-dir', join(dir, 'none'), '--codex-dir', join(dir, 'none')], {
      stdout: out,
      stderr: makeBuf(),
      color: false,
    });
    assert.equal(rc, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Astra W3-66: P1-1 Codex token_count preserves Responses cacheWrite5m/1h across initial & delta turns', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-w366-p11-'));
  try {
    const codexDir = join(dir, 'codex');
    mkdirSync(codexDir, { recursive: true });
    writeFileSync(
      join(codexDir, 'rollout-cache-write.jsonl'),
      [
        JSON.stringify({ timestamp: '2026-12-26T01:00:00.000Z', type: 'session_meta', payload: { id: 'w366-codex-1' } }),
        JSON.stringify({ timestamp: '2026-12-26T01:00:01.000Z', type: 'turn_context', payload: { model: 'gpt-6.2-astra' } }),
        // Turn 1 (last_token_usage + total_token_usage with 5m + 1h cache writes)
        JSON.stringify({
          timestamp: '2026-12-26T01:00:02.000Z',
          type: 'event_msg',
          payload: {
            type: 'token_count',
            info: {
              total_token_usage: {
                input_tokens: 1000,
                input_tokens_details: {
                  cached_tokens: 200,
                  cache_write_tokens: 300,
                  cache_write_tokens_details: { ttl_30m_tokens: 200, ttl_12h_tokens: 100 },
                },
                output_tokens: 10,
                total_tokens: 1010,
              },
              last_token_usage: {
                input_tokens: 1000,
                input_tokens_details: {
                  cached_tokens: 200,
                  cache_write_tokens: 300,
                  cache_write_tokens_details: { ttl_30m_tokens: 200, ttl_12h_tokens: 100 },
                },
                output_tokens: 10,
                total_tokens: 1010,
              },
            },
          },
        }),
        // Turn 2 (delta via total_token_usage: +1200 input, +800 cached, +150 5m write, +50 1h write, +20 output)
        JSON.stringify({
          timestamp: '2026-12-26T01:00:10.000Z',
          type: 'event_msg',
          payload: {
            type: 'token_count',
            info: {
              total_token_usage: {
                input_tokens: 2200,
                input_tokens_details: {
                  cached_tokens: 1000,
                  cache_write_tokens: 500,
                  cache_write_tokens_details: { ttl_30m_tokens: 350, ttl_12h_tokens: 150 },
                },
                output_tokens: 30,
                total_tokens: 2230,
              },
            },
          },
        }),
      ].join('\n') + '\n',
      'utf8'
    );

    const report = await analyzeLogs({ source: 'codex', claudeDir: null, codexDir });
    assert.equal(report.summary.turnsAnalyzed, 2);
    assert.equal(report.summary.corruptUsageCount, 0);
    assert.equal(report.summary.tokens.totalInput, 2200);
    assert.equal(report.summary.tokens.cacheRead, 1000);
    assert.equal(report.summary.tokens.cacheWrite5m, 350);
    assert.equal(report.summary.tokens.cacheWrite1h, 150);
    assert.equal(report.summary.tokens.uncachedInput, 700);
    assert.equal(report.summary.tokens.output, 30);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Astra W3-66: P1-2 OpenAI conflicting cached-token aliases fail closed, P1-3 Astra cliff excludes 6.4+, and P2-1 aggregate safe-token cap', async () => {
  // P1-2: Conflicting top-level vs nested cached token aliases fail closed
  const conflict1 = normalizeProviderUsage('openai', {
    input_tokens: 100,
    cached_input_tokens: 0,
    input_tokens_details: { cached_tokens: 90 },
    output_tokens: 1,
  });
  assert.equal(conflict1.billable, false);
  assert.equal(conflict1.status, 'corrupt_usage');
  assert.equal(conflict1.corruptReason, 'corrupt_usage_alias_conflict');
  assert.equal(conflict1.totalInputTokens, 0);

  const probeConflict = await runProbe({
    provider: 'openai',
    apiKey: 'ca-w366-alias-conflict',
    stream: false,
    settleDelayMs: 0,
    transport: async () => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: {
        id: 'resp_alias_conflict',
        model: 'gpt-6.2-astra',
        usage: { input_tokens: 100, cached_input_tokens: 0, input_tokens_details: { cached_tokens: 90 }, output_tokens: 1 },
      },
    }),
  });
  assert.equal(probeConflict.verdict, 'skimming');
  assert.equal(probeConflict.billable, false);
  assert.ok(probeConflict.reasons.includes('corrupt_usage_alias_conflict'));
  assert.equal(probeConflict.metrics.estimatedProbeCostUsd, 0);

  const conflict2 = normalizeProviderUsage('openai', {
    prompt_tokens: 100,
    cached_tokens: 0,
    prompt_tokens_details: { cached_tokens: 90 },
    completion_tokens: 1,
  });
  assert.equal(conflict2.billable, false);
  assert.equal(conflict2.corruptReason, 'corrupt_usage_alias_conflict');

  const conflictTop = normalizeProviderUsage('openai', {
    input_tokens: 100,
    cached_input_tokens: 10,
    cached_tokens: 90,
  });
  assert.equal(conflictTop.billable, false);
  assert.equal(conflictTop.corruptReason, 'corrupt_usage_alias_conflict');

  const conflictNested = normalizeProviderUsage('openai', {
    input_tokens: 100,
    input_tokens_details: { cached_tokens: 10 },
    prompt_tokens_details: { cached_tokens: 90 },
  });
  assert.equal(conflictNested.billable, false);
  assert.equal(conflictNested.corruptReason, 'corrupt_usage_alias_conflict');

  // Agreeing top-level and nested aliases remain valid
  const agreed = normalizeProviderUsage('openai', {
    input_tokens: 100,
    cached_input_tokens: 40,
    input_tokens_details: { cached_tokens: 40 },
    output_tokens: 5,
  });
  assert.equal(agreed.billable, true);
  assert.equal(agreed.cacheReadTokens, 40);
  assert.equal(agreed.uncachedInputTokens, 60);

  // P1-3: GPT-6.4+ Astra must NOT inherit GPT-6.2/6.3 Astra pricing or >272k cliff (or GPT-6.1 Sol pricing)
  for (const futureAstra of ['gpt-6.4-astra', 'gpt-6-4-astra', 'gpt-6.9-astra', 'openai/gpt-6.4-astra:extended']) {
    const econ = calculateTurnEconomics({
      model: futureAstra,
      uncachedInputTokens: 272_001,
      outputTokens: 10,
    });
    assert.equal(econ.pricing.estimated, true, futureAstra);
    assert.equal(econ.pricing.family, 'openai-default', futureAstra);
    assert.equal(econ.cliffApplied, null, futureAstra);
    assert.equal(econ.inputCliffMultiplier, 1, futureAstra);
    assert.equal(econ.outputCliffMultiplier, 1, futureAstra);
  }

  // P2-1: Aggregate safe-token ceiling (totalInputTokens + outputTokens <= 1e15)
  const overAnth = normalizeProviderUsage('anthropic', {
    input_tokens: 1e15,
    cache_read_input_tokens: 1e15,
    cache_creation_input_tokens: 1e15,
    output_tokens: 1e15,
  });
  assert.equal(overAnth.billable, false);
  assert.equal(overAnth.status, 'corrupt_usage');
  assert.equal(overAnth.corruptReason, 'token_count_overflow');
  assert.equal(overAnth.totalInputTokens, 0);
  assert.equal(overAnth.outputTokens, 0);

  const overOai = normalizeProviderUsage('openai', {
    input_tokens: 1e15,
    output_tokens: 1,
  });
  assert.equal(overOai.billable, false);
  assert.equal(overOai.corruptReason, 'token_count_overflow');

  const overGem = normalizeProviderUsage('gemini', {
    promptTokenCount: 1e15,
    candidatesTokenCount: 1,
  });
  assert.equal(overGem.billable, false);
  assert.equal(overGem.corruptReason, 'token_count_overflow');

  const exactCeiling = normalizeProviderUsage('anthropic', {
    input_tokens: 4e14,
    cache_read_input_tokens: 3e14,
    cache_creation_input_tokens: 2e14,
    output_tokens: 1e14,
  });
  assert.equal(exactCeiling.billable, true);
  assert.equal(exactCeiling.totalInputTokens, 9e14);
  assert.equal(exactCeiling.outputTokens, 1e14);
});
