import { createReadStream, existsSync, lstatSync, readdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import {
  calculateTurnEconomics,
  isGpt62OrNewer,
  normalizeProviderUsage,
  parseStrictTokenField,
} from './pricing.mjs';

const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'worktrees', 'shell_snapshots', 'skills', 'vendor_imports',
  'backups', 'cache', 'attachments', 'generated_images', 'plugins', 'pets',
  'visualizations', 'tmp', '.tmp', 'sqlite', 'state', 'browser',
]);
const CODEX_SKIP_FILES = new Set(['history.jsonl', 'session_index.jsonl', 'transcription-history.jsonl']);
export const DEFAULT_SCAN_LIMITS = Object.freeze({
  maxFileBytes: 64 * 1024 * 1024,
  maxLineChars: 2 * 1024 * 1024,
  maxFiles: 10_000,
  maxDepth: 16,
});
export const MAX_SCAN_LIMITS = Object.freeze({
  maxFileBytes: 64 * 1024 * 1024,
  maxLineChars: 2 * 1024 * 1024,
  maxFiles: 10_000,
  maxDepth: 32,
});
const MAX_ROUND2 = Math.floor(Number.MAX_SAFE_INTEGER / 100);
const MAX_ROUND4 = Math.floor(Number.MAX_SAFE_INTEGER / 1e4);
const NANO_PER_USD = 1_000_000_000n;
const MAX_SAFE_BI = BigInt(Number.MAX_SAFE_INTEGER);
const round2 = (n) => {
  if (typeof n !== 'number' || !Number.isFinite(n) || Math.abs(n) > MAX_ROUND2) return null;
  const s = Math.round(n * 100);
  return Number.isSafeInteger(s) ? (s === 0 ? 0 : s / 100) : null;
};
export const round4 = (n) => {
  if (typeof n !== 'number' || !Number.isFinite(n) || Math.abs(n) > MAX_ROUND4) return null;
  const s = Math.round(n * 1e4);
  return Number.isSafeInteger(s) ? (s === 0 ? 0 : s / 1e4) : null;
};
const usdToNano = (d) => {
  if (typeof d !== 'number' || !Number.isFinite(d) || Math.abs(d) > MAX_ROUND4) return null;
  const whole = Math.trunc(d);
  const frac = Math.round((d - whole) * 1e9);
  return BigInt(whole) * NANO_PER_USD + BigInt(frac);
};
const divRoundHalf = (num, den) => {
  const neg = num < 0n;
  const a = neg ? -num : num;
  const q = (a + den / 2n) / den;
  return neg ? -q : q;
};
const nanoToUsd = (n) => {
  const micro = divRoundHalf(n, 1000n);
  const absMicro = micro < 0n ? -micro : micro;
  if (absMicro <= MAX_SAFE_BI) return micro === 0n ? 0 : Number(micro) / 1e6;
  const s4 = divRoundHalf(n, 100_000n);
  const absS4 = s4 < 0n ? -s4 : s4;
  return absS4 <= MAX_SAFE_BI ? (s4 === 0n ? 0 : Number(s4) / 1e4) : null;
};
export const addCliffCost = (s, d) => {
  if (s.overflow) return s;
  const dn = usdToNano(d);
  if (dn === null || dn < 0n) { s.overflow = true; return s; }
  const nextNano = (s._nano ?? usdToNano(s.sum) ?? 0n) + dn;
  const s4 = divRoundHalf(nextNano, 100_000n);
  if (s4 > MAX_SAFE_BI) { s.overflow = true; return s; }
  s._nano = nextNano;
  s.sum = Number(s4) / 1e4;
  return s;
};
const parseLimit = (v, fb, max) =>
  v === undefined || v === null ? fb : (typeof v === 'number' && Number.isSafeInteger(v) && v >= 1 && v <= max ? v : (() => { throw new Error(`Invalid scan limit: ${String(v)} (1..${max})`); })());

async function* readBoundedLines(filePath, { maxLineChars, maxFileBytes }) {
  const stream = createReadStream(filePath, { encoding: 'utf8', highWaterMark: 64 * 1024 });
  let buf = '', skipping = false, bytesRead = 0;
  try {
    for await (const chunk of stream) {
      bytesRead += Buffer.byteLength(chunk, 'utf8');
      if (bytesRead > maxFileBytes) { yield { fileLimit: true }; return; }
      let pos = 0;
      while (pos < chunk.length) {
        const nl = chunk.indexOf('\n', pos);
        if (skipping) {
          if (nl === -1) break;
          skipping = false;
          pos = nl + 1;
          continue;
        }
        const seg = nl === -1 ? chunk.slice(pos) : chunk.slice(pos, nl);
        if (buf.length + seg.length > maxLineChars) {
          buf = '';
          yield { oversized: true };
          if (nl === -1) { skipping = true; break; }
          pos = nl + 1;
          continue;
        }
        if (nl === -1) { buf += seg; break; }
        const line = buf ? buf + seg : seg;
        buf = '';
        yield { oversized: false, line };
        pos = nl + 1;
      }
    }
    if (!skipping && buf.length > 0) {
      yield buf.length > maxLineChars ? { oversized: true } : { oversized: false, line: buf };
    }
  } finally {
    stream.destroy();
  }
}

function parseTimestampMs(raw) {
  if (raw instanceof Date) return Number.isFinite(raw.getTime()) ? raw.getTime() : null;
  if (typeof raw === 'number' && Number.isFinite(raw)) return raw > 1e12 ? raw : raw * 1000;
  if (typeof raw === 'string' && raw.trim()) { const p = Date.parse(raw); return Number.isFinite(p) ? p : null; }
  return null;
}

function walkJsonlFiles(rootDir, { skipFiles = new Set(), maxFiles = DEFAULT_SCAN_LIMITS.maxFiles, maxDepth = DEFAULT_SCAN_LIMITS.maxDepth, maxFileBytes = DEFAULT_SCAN_LIMITS.maxFileBytes } = {}) {
  const files = [];
  if (!rootDir || !existsSync(rootDir)) {
    return { exists: false, files, unreadableDirs: 0, oversizedFiles: 0, fileLimitHit: false, depthLimitHit: false };
  }
  let unreadableDirs = 0, oversizedFiles = 0, fileLimitHit = false, depthLimitHit = false;
  const walk = (dir, depth) => {
    if (files.length >= maxFiles) { fileLimitHit = true; return; }
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { unreadableDirs += 1; return; }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      if (files.length >= maxFiles) { fileLimitHit = true; return; }
      const full = join(dir, e.name);
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        if (depth >= maxDepth) { depthLimitHit = true; continue; }
        walk(full, depth + 1);
      } else if (e.isFile() && e.name.endsWith('.jsonl') && !skipFiles.has(e.name)) {
        try {
          if (lstatSync(full).size > maxFileBytes) { oversizedFiles += 1; continue; }
        } catch { unreadableDirs += 1; continue; }
        files.push(full);
      }
    }
  };
  walk(rootDir, 0);
  return { exists: true, files, unreadableDirs, oversizedFiles, fileLimitHit, depthLimitHit };
}

async function parseClaudeJsonlFile(filePath, globalDedupMap, limits = DEFAULT_SCAN_LIMITS) {
  const records = [];
  let malformedLines = 0;
  let corruptUsageCount = 0;
  const corruptUsageReasons = Object.create(null);
  const warnings = new Set();
  let lineIndex = 0;
  const fallbackSessionId = filePath;

  for await (const item of readBoundedLines(filePath, limits)) {
    if (item.fileLimit) { warnings.add('jsonl_file_size_limit_exceeded'); break; }
    lineIndex += 1;
    if (item.oversized) { malformedLines += 1; warnings.add('jsonl_line_limit_exceeded'); continue; }
    const line = item.line.trim();
    if (!line) continue;

    let entry;
    try {
      entry = JSON.parse(line);
    } catch {
      malformedLines += 1;
      continue;
    }

    if (!entry || typeof entry !== 'object') continue;

    let rawUsage = null;
    let model = null;
    let dedupKey = null;

    if (entry.message && typeof entry.message === 'object' && entry.message.usage && typeof entry.message.usage === 'object') {
      rawUsage = entry.message.usage;
      model = entry.message.model || entry.model || 'claude-unknown';
      dedupKey = entry.message.id || entry.requestId || null;
    } else if (
      entry.usage &&
      typeof entry.usage === 'object' &&
      ('cache_read_input_tokens' in entry.usage ||
        'cache_creation_input_tokens' in entry.usage ||
        String(entry.model || '').toLowerCase().startsWith('claude'))
    ) {
      rawUsage = entry.usage;
      model = entry.model || 'claude-unknown';
      dedupKey = entry.id || entry.requestId || null;
    }

    if (!rawUsage) continue;

    const usage = normalizeProviderUsage('anthropic', rawUsage);
    if (!usage.billable) {
      corruptUsageCount += 1;
      const reason = usage.corruptReason || usage.status || 'corrupt_usage';
      corruptUsageReasons[reason] = (corruptUsageReasons[reason] || 0) + 1;
      continue;
    }
    if (usage.totalInputTokens + usage.outputTokens === 0) continue;

    const timestampMs = parseTimestampMs(entry.timestamp ?? entry.created_at ?? entry.createdAt);
    const sessionId = String(entry.sessionId || entry.session_id || fallbackSessionId);
    const agentId = entry.agentId || entry.agent_id || null;
    const isSidechain = Boolean(entry.isSidechain || entry.is_sidechain);
    const isSubagentPath = /(?:^|[\\/])subagents[\\/]/.test(filePath);
    const timelineId = agentId
      ? `${sessionId}:agent:${agentId}`
      : isSidechain || isSubagentPath
        ? `${sessionId}:sidechain:${filePath}`
        : sessionId;

    if (dedupKey) {
      const ex = globalDedupMap.get(dedupKey);
      if (ex) {
        for (const k of ['uncachedInputTokens', 'cacheReadTokens', 'cacheWrite5mTokens', 'cacheWrite1hTokens', 'outputTokens']) {
          ex[k] = Math.max(ex[k], usage[k]);
        }
        ex.totalInputTokens = ex.uncachedInputTokens + ex.cacheReadTokens + ex.cacheWrite5mTokens + ex.cacheWrite1hTokens;
        if (!ex.timestampMs && timestampMs) ex.timestampMs = timestampMs;
        if (ex.model === 'claude-unknown' && model && model !== 'claude-unknown') ex.model = model;
        continue;
      }
    }
    const rec = {
      source: 'claude', provider: 'anthropic', model: String(model || 'claude-unknown'),
      sessionId, timelineId, timestampMs, orderKey: lineIndex, ...usage,
    };
    if (dedupKey) globalDedupMap.set(dedupKey, rec);
    records.push(rec);
  }

  return { records, malformedLines, corruptUsageCount, corruptUsageReasons, warnings: [...warnings] };
}

function hasNonEmptyInstructions(entry) {
  const inst = entry?.request?.instructions ?? entry?.instructions;
  return (typeof inst === 'string' && inst.trim().length > 0) || (Array.isArray(inst) && inst.length > 0);
}

const rebuildCodexUsage = (input, cached, w5, w1, output) =>
  w5 + w1 <= 0
    ? { input_tokens: input, cached_input_tokens: cached, output_tokens: output }
    : { input_tokens: input, input_tokens_details: { cached_tokens: cached, cache_write_tokens: w5 + w1, cache_write_tokens_details: { ttl_30m_tokens: w5, ttl_12h_tokens: w1 } }, output_tokens: output };
const fromNormCodex = (u) => rebuildCodexUsage(u.totalInputTokens, u.cacheReadTokens, u.cacheWrite5mTokens, u.cacheWrite1hTokens, u.outputTokens);

async function parseCodexJsonlFile(filePath, limits = DEFAULT_SCAN_LIMITS) {
  const tokenCountRecords = [];
  const fallbackRecords = [];
  const seenResponseIds = new Set();
  let malformedLines = 0;
  let corruptUsageCount = 0;
  const corruptUsageReasons = Object.create(null);
  const warnings = new Set();
  let lineIndex = 0;
  let sessionId = filePath;
  let currentModel = 'gpt-5-codex';
  let prevTotal = null;
  const noteCorrupt = (reason) => {
    corruptUsageCount += 1;
    corruptUsageReasons[reason] = (corruptUsageReasons[reason] || 0) + 1;
  };

  for await (const item of readBoundedLines(filePath, limits)) {
    if (item.fileLimit) { warnings.add('jsonl_file_size_limit_exceeded'); break; }
    lineIndex += 1;
    if (item.oversized) { malformedLines += 1; warnings.add('jsonl_line_limit_exceeded'); continue; }
    const line = item.line.trim();
    if (!line) continue;

    let entry;
    try {
      entry = JSON.parse(line);
    } catch {
      malformedLines += 1;
      continue;
    }

    if (!entry || typeof entry !== 'object') continue;

    if (entry.type === 'session_meta' && entry.payload && typeof entry.payload === 'object') {
      if (entry.payload.id) sessionId = String(entry.payload.id);
      if (entry.payload.model) currentModel = String(entry.payload.model);
      continue;
    }
    if (entry.type === 'turn_context' && entry.payload && typeof entry.payload === 'object') {
      const m = entry.payload.model || entry.payload.collaboration_mode?.settings?.model;
      if (m) currentModel = String(m);
      continue;
    }

    if (entry.type === 'event_msg' && entry.payload?.type === 'token_count') {
      const info = entry.payload.info;
      if (!info || typeof info !== 'object') continue;
      const { total_token_usage: total, last_token_usage: last } = info;
      let rawTurn = null;
      const normLast = () => (last && typeof last === 'object' ? normalizeProviderUsage('openai', last) : null);
      if (total && typeof total === 'object') {
        const totU = normalizeProviderUsage('openai', total);
        const totT = parseStrictTokenField(total, 'total_tokens');
        if (!totU.billable || !totT.ok) { noteCorrupt(totU.corruptReason || 'corrupt_usage'); continue; }
        const snap = { input: totU.totalInputTokens, cached: totU.cacheReadTokens, write5m: totU.cacheWrite5mTokens, write1h: totU.cacheWrite1hTokens, output: totU.outputTokens, totalTokens: totT.value };
        if (prevTotal && ['input', 'cached', 'write5m', 'write1h', 'output', 'totalTokens'].every((k) => snap[k] === prevTotal[k])) continue;
        const lastU = normLast();
        if (!prevTotal) {
          if (lastU && !lastU.billable) { noteCorrupt(lastU.corruptReason || 'corrupt_usage'); continue; }
          rawTurn = lastU && lastU.totalInputTokens + lastU.outputTokens > 0 ? fromNormCodex(lastU) : rebuildCodexUsage(snap.input, snap.cached, snap.write5m, snap.write1h, snap.output);
        } else if (snap.input >= prevTotal.input && snap.output >= prevTotal.output) {
          const dIn = snap.input - prevTotal.input, dRd = Math.max(0, snap.cached - prevTotal.cached), dOut = snap.output - prevTotal.output;
          let dW5 = Math.max(0, snap.write5m - prevTotal.write5m), dW1 = Math.max(0, snap.write1h - prevTotal.write1h);
          if (!dW5 && !dW1 && lastU?.billable && lastU.totalInputTokens === dIn && lastU.cacheReadTokens === dRd && lastU.outputTokens === dOut && lastU.cacheWrite5mTokens + lastU.cacheWrite1hTokens > 0) {
            dW5 = lastU.cacheWrite5mTokens; dW1 = lastU.cacheWrite1hTokens;
          }
          if (dRd + dW5 + dW1 > dIn) { noteCorrupt('cached_tokens_exceeds_input_tokens'); prevTotal = snap; continue; }
          if (!dIn && !dOut) { prevTotal = snap; continue; }
          rawTurn = rebuildCodexUsage(dIn, dRd, dW5, dW1, dOut);
        } else if (lastU) {
          if (!lastU.billable) { noteCorrupt(lastU.corruptReason || 'corrupt_usage'); continue; }
          rawTurn = fromNormCodex(lastU);
        }
        prevTotal = snap;
      } else if (last && typeof last === 'object') {
        const lastU = normLast();
        if (!lastU.billable) { noteCorrupt(lastU.corruptReason || 'corrupt_usage'); continue; }
        rawTurn = fromNormCodex(lastU);
      }
      if (!rawTurn) continue;
      const usage = normalizeProviderUsage('openai', rawTurn);
      if (!usage.billable) { noteCorrupt(usage.corruptReason || usage.status || 'corrupt_usage'); continue; }
      if (usage.totalInputTokens + usage.outputTokens === 0) continue;
      tokenCountRecords.push({ source: 'codex', provider: 'openai', model: currentModel, sessionId, timestampMs: parseTimestampMs(entry.timestamp), orderKey: lineIndex, ...usage });
      continue;
    }

    // Fallback: OpenAI Responses API style JSONL records (response.completed / response.done / direct usage)
    const respObj =
      entry.response && typeof entry.response === 'object' && entry.response.usage
        ? entry.response
        : entry.usage && typeof entry.usage === 'object'
          ? entry
          : null;

    if (respObj && respObj.usage && typeof respObj.usage === 'object') {
      const hasOpenAIFields =
        'input_tokens' in respObj.usage ||
        'prompt_tokens' in respObj.usage ||
        'cached_input_tokens' in respObj.usage;
      if (!hasOpenAIFields) continue;

      const respId = respObj.id || entry.id || null;
      if (respId) {
        if (seenResponseIds.has(respId)) continue;
        seenResponseIds.add(respId);
      }

      const usage = normalizeProviderUsage('openai', respObj.usage);
      if (!usage.billable) {
        noteCorrupt(usage.corruptReason || usage.status || 'corrupt_usage');
        continue;
      }
      if (usage.totalInputTokens + usage.outputTokens === 0) continue;

      const model = respObj.model || entry.model || currentModel;
      if (isGpt62OrNewer(model) && hasNonEmptyInstructions(entry) && usage.uncachedInputTokens > 0) {
        warnings.add('top_level_instructions_uncached');
      }
      fallbackRecords.push({
        source: 'codex',
        provider: 'openai',
        model: String(model),
        sessionId: String(entry.sessionId || entry.session_id || sessionId),
        timestampMs: parseTimestampMs(entry.timestamp ?? respObj.created_at ?? entry.created_at),
        orderKey: lineIndex,
        ...usage,
      });
    }
  }

  return {
    records: tokenCountRecords.length > 0 ? tokenCountRecords : fallbackRecords,
    malformedLines,
    corruptUsageCount,
    corruptUsageReasons,
    warnings: [...warnings],
  };
}

const createEmptyAccumulator = () => ({
  sessions: new Set(), turns: 0, warmTurns: 0,
  tokens: { totalInput: 0, uncachedInput: 0, cacheRead: 0, cacheWrite5m: 0, cacheWrite1h: 0, output: 0 },
  warmTokens: { totalInput: 0, cacheRead: 0 },
  actualInputNano: 0n, noCacheInputNano: 0n, totalActualNano: 0n, totalNoCacheNano: 0n,
  grossReadNano: 0n, writeSurchargeNano: 0n, savingsNano: 0n, bleedNano: 0n,
  costOverflow: false, cacheMissBleedTokens: 0, bleedEvents: 0,
});

function addNano(acc, field, usd) {
  if (acc.costOverflow) return;
  const n = usdToNano(usd);
  if (n === null) { acc.costOverflow = true; return; }
  acc[field] += n;
}

function addTurnToAccumulator(acc, turn, econ, bleed, isWarm) {
  acc.sessions.add(`${turn.source}:${turn.sessionId}`);
  acc.turns += 1;
  if (isWarm) {
    acc.warmTurns += 1;
    acc.warmTokens.totalInput += turn.totalInputTokens;
    acc.warmTokens.cacheRead += turn.cacheReadTokens;
  }
  const t = acc.tokens;
  t.totalInput += turn.totalInputTokens;
  t.uncachedInput += turn.uncachedInputTokens;
  t.cacheRead += turn.cacheReadTokens;
  t.cacheWrite5m += turn.cacheWrite5mTokens;
  t.cacheWrite1h += turn.cacheWrite1hTokens;
  t.output += turn.outputTokens;
  if (econ.valid === false) {
    acc.costOverflow = true;
  } else {
    addNano(acc, 'actualInputNano', econ.actualInputCostUsd);
    addNano(acc, 'noCacheInputNano', econ.noCacheInputCostUsd);
    addNano(acc, 'totalActualNano', econ.totalActualCostUsd);
    addNano(acc, 'totalNoCacheNano', econ.totalNoCacheCostUsd);
    addNano(acc, 'grossReadNano', econ.grossCacheReadSavingsUsd);
    addNano(acc, 'writeSurchargeNano', econ.cacheWriteSurchargeUsd);
    addNano(acc, 'savingsNano', econ.netSavingsUsd);
    addNano(acc, 'bleedNano', bleed.bleedUsd);
  }
  acc.cacheMissBleedTokens += bleed.bleedTokens;
  if (bleed.isBleedEvent) acc.bleedEvents += 1;
}

function finalizeAccumulator(acc, extra = {}) {
  const hr = acc.tokens.totalInput > 0 ? acc.tokens.cacheRead / acc.tokens.totalInput : 0;
  const whr = acc.warmTokens.totalInput > 0 ? acc.warmTokens.cacheRead / acc.warmTokens.totalInput : hr;
  const conv = (n) => (acc.costOverflow ? null : nanoToUsd(n));
  const actualInputCostUsd = conv(acc.actualInputNano);
  const noCacheInputCostUsd = conv(acc.noCacheInputNano);
  const totalActualCostUsd = conv(acc.totalActualNano);
  const totalNoCacheCostUsd = conv(acc.totalNoCacheNano);
  const grossCacheReadSavingsUsd = conv(acc.grossReadNano);
  const cacheWriteSurchargeUsd = conv(acc.writeSurchargeNano);
  const estimatedSavingsUsd = conv(acc.savingsNano);
  const cacheMissBleedUsd = conv(acc.bleedNano);
  const ovf = acc.costOverflow || [
    actualInputCostUsd, noCacheInputCostUsd, totalActualCostUsd, totalNoCacheCostUsd,
    grossCacheReadSavingsUsd, cacheWriteSurchargeUsd, estimatedSavingsUsd, cacheMissBleedUsd,
  ].includes(null);
  const nc = acc.noCacheInputNano;
  const effMult = ovf ? null : (nc > 0n ? round4(Number(acc.actualInputNano) / Number(nc)) : 1);
  const effDisc = ovf ? null : (nc > 0n ? round4(Number(acc.savingsNano) / Number(nc)) : 0);
  return {
    ...extra,
    sessions: acc.sessions.size, turns: acc.turns, warmTurns: acc.warmTurns, tokens: { ...acc.tokens },
    cacheHitRate: round4(hr) ?? 0, warmCacheHitRate: round4(whr) ?? 0,
    actualInputCostUsd: ovf ? null : actualInputCostUsd,
    noCacheInputCostUsd: ovf ? null : noCacheInputCostUsd,
    totalActualCostUsd: ovf ? null : totalActualCostUsd,
    totalNoCacheCostUsd: ovf ? null : totalNoCacheCostUsd,
    grossCacheReadSavingsUsd: ovf ? null : grossCacheReadSavingsUsd,
    cacheWriteSurchargeUsd: ovf ? null : cacheWriteSurchargeUsd,
    estimatedSavingsUsd: ovf ? null : estimatedSavingsUsd,
    effectiveInputMultiplier: effMult,
    effectiveDiscountRatio: effDisc,
    cacheMissBleedUsd: ovf ? null : cacheMissBleedUsd,
    cacheMissBleedTokens: acc.cacheMissBleedTokens, bleedEvents: acc.bleedEvents,
    ...(ovf ? { costOverflow: true } : {}),
  };
}

function computeWarmTurnBleed(turn, econ, prevIn, minTok) {
  if (turn.totalInputTokens < minTok || prevIn < minTok) return { bleedTokens: 0, bleedUsd: 0, isBleedEvent: false };
  const exp = Math.min(turn.totalInputTokens, prevIn);
  const missed = Math.max(0, exp - turn.cacheReadTokens);
  if (!missed) return { bleedTokens: 0, bleedUsd: 0, isBleedEvent: false };
  const inR = (econ.pricing.inputPerMTok / 1e6) * (econ.inputCliffMultiplier || 1);
  const rdR = inR * econ.pricing.cacheReadMultiplier;
  const w5R = inR * (econ.effectiveCacheWrite5mMultiplier ?? econ.pricing.cacheWrite5mMultiplier);
  const w1R = inR * econ.pricing.cacheWrite1hMultiplier;
  const w1 = Math.min(missed, turn.cacheWrite1hTokens);
  const w5 = Math.min(missed - w1, turn.cacheWrite5mTokens);
  const u = Math.max(0, missed - w1 - w5);
  return {
    bleedTokens: missed,
    bleedUsd: w1 * Math.max(0, w1R - rdR) + w5 * Math.max(0, w5R - rdR) + u * Math.max(0, inR - rdR),
    isBleedEvent: missed >= minTok && turn.cacheReadTokens < exp * 0.5,
  };
}

function classifyHealthStatus(s) {
  if (!s.turns || !s.tokens.totalInput) return 'no_data';
  const ref = s.warmTurns > 0 ? s.warmCacheHitRate : s.cacheHitRate;
  const bs = s.noCacheInputCostUsd > 0 ? s.cacheMissBleedUsd / s.noCacheInputCostUsd : 0;
  return ref < 0.25 || bs >= 0.35 ? 'bleeding' : ref < 0.65 || bs >= 0.15 ? 'degraded' : 'healthy';
}

export async function analyzeLogs(options = {}) {
  const source = String(options.source || 'all').toLowerCase();
  if (!['all', 'claude', 'codex'].includes(source)) {
    throw new Error(`Unsupported source "${source}"; expected "all", "claude", or "codex"`);
  }

  const home = options.homeDir || homedir();
  const claudeDir =
    options.claudeDir === null
      ? null
      : options.claudeDir || join(home, '.claude', 'projects');
  const codexDir =
    options.codexDir === null
      ? null
      : options.codexDir || join(home, '.codex');

  const nowMs = typeof options.nowMs === 'number' ? options.nowMs : Date.now();
  const optTs = (val, name) => {
    if (val == null) return null;
    const ms = parseTimestampMs(val);
    if (ms === null) throw new Error(`Invalid "${name}" timestamp: ${String(val)}`);
    return ms;
  };
  let sinceMs = optTs(options.since, 'since');
  const untilMs = optTs(options.until, 'until');

  let days = null;
  if (options.days !== undefined && options.days !== null) {
    if (typeof options.days === 'string' && options.days.trim() === '') {
      throw new Error('Invalid "days" value: expected a positive finite number');
    }
    days = Number(options.days);
    if (!Number.isFinite(days) || days <= 0) {
      throw new Error(
        `Invalid "days" value "${options.days}": expected a positive finite number`
      );
    }
    const daysSinceMs = nowMs - days * 86_400_000;
    sinceMs = sinceMs !== null ? Math.max(sinceMs, daysSinceMs) : daysSinceMs;
  }

  if (sinceMs !== null && untilMs !== null && sinceMs > untilMs) {
    throw new Error(
      `Invalid date range: "since" (${new Date(sinceMs).toISOString()}) is after "until" (${new Date(untilMs).toISOString()})`
    );
  }
  const hasDateFilter = sinceMs !== null || untilMs !== null;
  const minCacheableTokens = options.minCacheableTokens ?? 1024;
  const scanLimits = {
    maxFileBytes: parseLimit(options.maxFileBytes, DEFAULT_SCAN_LIMITS.maxFileBytes, MAX_SCAN_LIMITS.maxFileBytes),
    maxLineChars: parseLimit(options.maxLineChars, DEFAULT_SCAN_LIMITS.maxLineChars, MAX_SCAN_LIMITS.maxLineChars),
    maxFiles: parseLimit(options.maxFiles, DEFAULT_SCAN_LIMITS.maxFiles, MAX_SCAN_LIMITS.maxFiles),
    maxDepth: parseLimit(options.maxDepth, DEFAULT_SCAN_LIMITS.maxDepth, MAX_SCAN_LIMITS.maxDepth),
  };

  const allRecords = [];
  let totalMalformedLines = 0;
  let totalUnreadableFiles = 0;
  let totalCorruptUsage = 0;
  const corruptUsageReasons = Object.create(null);
  const warnings = new Set();
  const mergeCorrupt = (parsed) => {
    totalCorruptUsage += parsed.corruptUsageCount || 0;
    for (const [k, v] of Object.entries(parsed.corruptUsageReasons || {})) {
      corruptUsageReasons[k] = (corruptUsageReasons[k] || 0) + v;
    }
    for (const w of parsed.warnings || []) warnings.add(w);
  };

  const sourceMeta = {
    claude: { enabled: source === 'all' || source === 'claude', directory: claudeDir, directoryExists: false, filesScanned: 0 },
    codex: { enabled: source === 'all' || source === 'codex', directory: codexDir, directoryExists: false, filesScanned: 0 },
  };
  const globalClaudeDedup = new Map();
  for (const [key, dir, skipFiles, parseFn] of [
    ['claude', claudeDir, undefined, (fp) => parseClaudeJsonlFile(fp, globalClaudeDedup, scanLimits)],
    ['codex', codexDir, CODEX_SKIP_FILES, (fp) => parseCodexJsonlFile(fp, scanLimits)],
  ]) {
    if (!sourceMeta[key].enabled || !dir) continue;
    const discovered = walkJsonlFiles(dir, { ...(skipFiles ? { skipFiles } : {}), ...scanLimits });
    sourceMeta[key].directoryExists = discovered.exists;
    sourceMeta[key].filesScanned = discovered.files.length;
    if (discovered.oversizedFiles > 0) {
      totalUnreadableFiles += discovered.oversizedFiles;
      warnings.add('jsonl_file_size_limit_exceeded');
    }
    if (discovered.fileLimitHit) warnings.add('jsonl_file_count_limit_exceeded');
    if (discovered.depthLimitHit) warnings.add('jsonl_depth_limit_exceeded');
    for (const filePath of discovered.files) {
      try {
        const parsed = await parseFn(filePath);
        totalMalformedLines += parsed.malformedLines;
        mergeCorrupt(parsed);
        allRecords.push(...parsed.records);
      } catch {
        totalUnreadableFiles += 1;
      }
    }
  }

  const filteredRecords = hasDateFilter
    ? allRecords.filter((rec) => {
        if (rec.timestampMs === null) return false;
        if (sinceMs !== null && rec.timestampMs < sinceMs) return false;
        if (untilMs !== null && rec.timestampMs > untilMs) return false;
        return true;
      })
    : allRecords;

  const byTimeline = new Map();
  for (const rec of filteredRecords) {
    const key = `${rec.source}:${rec.timelineId || rec.sessionId}`;
    let list = byTimeline.get(key);
    if (!list) {
      list = [];
      byTimeline.set(key, list);
    }
    list.push(rec);
  }

  const overallAcc = createEmptyAccumulator();
  const sourceAccs = {
    claude: createEmptyAccumulator(),
    codex: createEmptyAccumulator(),
  };
  const modelAccs = new Map();
  const cliffAcc = new Map();
  let cliffTurns = 0;
  const cliffSum = { sum: 0, overflow: false };

  for (const turns of byTimeline.values()) {
    turns.sort((a, b) => {
      if (a.timestampMs !== null && b.timestampMs !== null && a.timestampMs !== b.timestampMs) {
        return a.timestampMs - b.timestampMs;
      }
      return a.orderKey - b.orderKey;
    });

    let prevTurnTotalInput = 0;

    for (let i = 0; i < turns.length; i++) {
      const turn = turns[i];
      const isWarm = i > 0;
      const econ = calculateTurnEconomics({ ...turn, customPricing: options.customPricing });

      const bleed = isWarm
        ? computeWarmTurnBleed(turn, econ, prevTurnTotalInput, minCacheableTokens)
        : { bleedTokens: 0, bleedUsd: 0, isBleedEvent: false };

      if (econ.cliff) {
        const c = econ.cliff;
        cliffTurns += 1;
        addCliffCost(cliffSum, c.extraCostUsd);
        if (cliffSum.overflow) warnings.add('cliff_cost_overflow');
        let ce = cliffAcc.get(c.code);
        if (!ce) cliffAcc.set(c.code, ce = { code: c.code, severity: c.severity, threshold: c.threshold, turns: 0, sum: 0, overflow: false, message: c.message });
        ce.turns += 1;
        addCliffCost(ce, c.extraCostUsd);
      }

      addTurnToAccumulator(overallAcc, turn, econ, bleed, isWarm);
      addTurnToAccumulator(sourceAccs[turn.source], turn, econ, bleed, isWarm);

      const modelKey = `${turn.provider}:${turn.model}`;
      let modelEntry = modelAccs.get(modelKey);
      if (!modelEntry) {
        modelEntry = {
          model: turn.model,
          provider: turn.provider,
          pricingFamily: econ.pricing.family,
          pricingEstimated: Boolean(econ.pricing.estimated),
          acc: createEmptyAccumulator(),
        };
        modelAccs.set(modelKey, modelEntry);
      }
      addTurnToAccumulator(modelEntry.acc, turn, econ, bleed, isWarm);

      prevTurnTotalInput = turn.totalInputTokens;
    }
  }

  const { sessions: sessionsAnalyzed, turns: turnsAnalyzed, warmTurns: warmTurnsAnalyzed, ...restBase } = finalizeAccumulator(overallAcc);
  if (restBase.costOverflow) warnings.add('cost_overflow');
  const summary = {
    filesScanned: sourceMeta.claude.filesScanned + sourceMeta.codex.filesScanned,
    sessionsAnalyzed, turnsAnalyzed, warmTurnsAnalyzed,
    malformedLines: totalMalformedLines, unreadableFiles: totalUnreadableFiles,
    corruptUsageCount: totalCorruptUsage, corruptUsageReasons, warnings: [...warnings],
    cliffTurns, cliffExtraCostUsd: cliffSum.overflow ? null : round4(cliffSum.sum),
    cliffs: [...cliffAcc.values()].map(({ sum, overflow, ...c }) => ({ ...c, extraCostUsd: overflow ? null : round4(sum), ...(overflow ? { costOverflow: true } : {}) })),
    ...restBase,
    healthStatus: classifyHealthStatus({ ...restBase, sessions: sessionsAnalyzed, turns: turnsAnalyzed, warmTurns: warmTurnsAnalyzed }),
  };

  const byModel = [...modelAccs.values()]
    .map(({ acc, ...m }) => finalizeAccumulator(acc, m))
    .sort((a, b) => b.tokens.totalInput - a.tokens.totalInput);
  return {
    mode: 'analyze', schemaVersion: '1.0', timestamp: new Date(nowMs).toISOString(),
    filters: {
      source,
      days: days && Number.isFinite(days) ? round2(days) : null,
      since: sinceMs !== null ? new Date(sinceMs).toISOString() : null,
      until: untilMs !== null ? new Date(untilMs).toISOString() : null,
    },
    summary,
    bySource: Object.fromEntries(['claude', 'codex'].map((k) => [k, finalizeAccumulator(sourceAccs[k], { enabled: sourceMeta[k].enabled, directoryExists: sourceMeta[k].directoryExists, filesScanned: sourceMeta[k].filesScanned })])),
    byModel,
  };
}
