import { isVerifiedReceiptResult } from './receipt.mjs';
import { compileSecretSanitizer, sanitizeText } from './redact.mjs';

export const TRUST_GRADES = Object.freeze(['A+', 'A', 'B', 'C', 'D', 'F']);

export const GRADE_RANK = Object.freeze({
  'A+': 0,
  A: 1,
  B: 2,
  C: 3,
  D: 4,
  F: 5,
});

const GRADE_MAX_SCORE = Object.freeze({
  'A+': 100,
  A: 94,
  B: 87,
  C: 74,
  D: 59,
  F: 39,
});

export const GRADE_COLORS = Object.freeze({
  'A+': '#059669',
  A: '#10b981',
  B: '#0284c7',
  C: '#d97706',
  D: '#ea580c',
  F: '#e11d48',
  unknown: '#64748b',
});

export const ARCHETYPES = Object.freeze([
  'honest-official',
  'prefix-injector',
  'cache-swallower',
  'model-downgrader',
  'latency-throttled',
  'streaming-truncator',
]);

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function finiteOrNull(v) {
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  if (typeof v === 'string') {
    const t = v.trim();
    if (!t) return null;
    const n = Number(t);
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function clamp01(v) {
  const n = finiteOrNull(v);
  if (n === null) return 0;
  return Math.max(0, Math.min(1, n));
}

function roundWithFactor(n, factor) {
  if (!Number.isFinite(n)) return null;
  const rounded = Math.round(n * factor) / factor;
  return Number.isFinite(rounded) ? rounded : n;
}

function round2(n) {
  return roundWithFactor(n, 100);
}

function round4(n) {
  return roundWithFactor(n, 10000);
}

function safeStr(v) {
  if (typeof v === 'string') return v;
  if (v === null || v === undefined || typeof v === 'symbol') return '';
  try {
    return String(v);
  } catch {
    return '';
  }
}

export function normalizeGrade(raw) {
  const upper = safeStr(raw).trim().toUpperCase();
  return Object.hasOwn(GRADE_RANK, upper) ? upper : null;
}

export function gradeFromScore(score) {
  const s = finiteOrNull(score);
  if (s === null) return 'F';
  if (s >= 95) return 'A+';
  if (s >= 88) return 'A';
  if (s >= 75) return 'B';
  if (s >= 60) return 'C';
  if (s >= 40) return 'D';
  return 'F';
}

export function capGrade(grade, maxAllowed) {
  const g = normalizeGrade(grade) || 'F';
  const m = normalizeGrade(maxAllowed) || 'F';
  return GRADE_RANK[g] < GRADE_RANK[m] ? m : g;
}

function percentileFromSorted(sorted, pctNum) {
  const len = sorted.length;
  if (len === 0) return null;
  if (len === 1) return round2(sorted[0]);
  const p = Math.max(0, Math.min(100, pctNum)) / 100;
  const idx = p * (len - 1);
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  const frac = idx - lo;
  return round2(sorted[lo] + (sorted[hi] - sorted[lo]) * frac);
}

export function computePercentile(values, percentile) {
  if (!Array.isArray(values) || values.length === 0) return null;
  let pctNum = 50;
  if (percentile !== undefined) {
    pctNum = finiteOrNull(percentile);
    if (pctNum === null) return null;
  }
  const clean = [];
  for (let i = 0; i < values.length; i++) {
    const n = finiteOrNull(values[i]);
    if (n !== null && n >= 0) clean.push(n);
  }
  if (clean.length === 0) return null;
  if (clean.length > 1) clean.sort((a, b) => a - b);
  return percentileFromSorted(clean, pctNum);
}

const MODEL_VENDOR_PREFIX_RE = /^(?:anthropic|openai|google|meta|deepseek|xai)[/:]/;
const MODEL_DATE_SUFFIX_RE = /[-_@](?:20\d{6}|v\d{8})(?:[-_]latest)?$/;
const MODEL_LATEST_SUFFIX_RE = /[-_]latest$/;
const MODEL_VERSION_RE = /(\d+)(?:[-._](\d+))?/;
const OPENAI_O_RE = /^o[1-9](?:[-._]|$)/;
const OPENAI_O3_RE = /^o3(?=$|[-._])/;

function parseModelIdentity(raw) {
  const cleaned = safeStr(raw)
    .trim()
    .toLowerCase()
    .replace(MODEL_VENDOR_PREFIX_RE, '')
    .replace(MODEL_DATE_SUFFIX_RE, '')
    .replace(MODEL_LATEST_SUFFIX_RE, '');

  if (!cleaned || cleaned === 'unknown' || cleaned === 'n/a') {
    return null;
  }

  let vendor = 'other';
  let tier = 0;
  let version = 0;
  let familyKey = cleaned;

  const verMatch = cleaned.match(MODEL_VERSION_RE);
  if (verMatch) {
    version = Number(verMatch[1]) + (verMatch[2] ? Number(verMatch[2]) / 100 : 0);
  }

  if (cleaned.includes('claude')) {
    vendor = 'anthropic';
    if (cleaned.includes('fable')) {
      tier = 4;
      familyKey = 'claude-fable';
    } else if (cleaned.includes('opus')) {
      tier = 3;
      familyKey = 'claude-opus';
    } else if (cleaned.includes('sonnet')) {
      tier = 2;
      familyKey = 'claude-sonnet';
    } else if (cleaned.includes('haiku')) {
      tier = 1;
      familyKey = 'claude-haiku';
    } else {
      familyKey = 'claude-other';
    }
  } else if (
    cleaned.startsWith('gpt-') ||
    OPENAI_O_RE.test(cleaned) ||
    cleaned.includes('codex')
  ) {
    vendor = 'openai';
    if (cleaned.includes('nano')) {
      tier = 0;
      familyKey = 'openai-nano';
    } else if (cleaned.includes('mini') || cleaned.includes('luna')) {
      tier = 1;
      familyKey = 'openai-mini';
    } else if (cleaned.includes('astra') || cleaned.includes('pro')) {
      tier = 4;
      familyKey = 'openai-pro';
    } else if (cleaned.includes('sol') || OPENAI_O3_RE.test(cleaned) || version >= 5) {
      tier = 3;
      familyKey = 'openai-flagship';
    } else if (cleaned.includes('terra') || cleaned.includes('gpt-4')) {
      tier = 2;
      familyKey = 'openai-mid';
    } else {
      tier = 2;
      familyKey = 'openai-other';
    }
  }

  return { raw: cleaned, vendor, tier, version, familyKey };
}

export function detectSilentDowngrade(requestedModel, resolvedModel) {
  const reqStr = safeStr(requestedModel).trim();
  const resStr = safeStr(resolvedModel).trim();
  if (reqStr === resStr) {
    return {
      risk: 'none',
      flagged: false,
      requested: reqStr || 'unknown',
      resolved: resStr || 'unknown',
      reason: null,
    };
  }
  const req = parseModelIdentity(reqStr);
  const res = parseModelIdentity(resStr);

  if (req && !res) {
    return {
      risk: 'medium',
      flagged: true,
      requested: reqStr || 'unknown',
      resolved: resStr || 'unknown',
      reason: 'unresolved_model_identity',
    };
  }

  if (!req || !res) {
    return {
      risk: 'none',
      flagged: false,
      requested: reqStr || 'unknown',
      resolved: resStr || reqStr || 'unknown',
      reason: null,
    };
  }

  if (req.raw === res.raw) {
    return {
      risk: 'none',
      flagged: false,
      requested: reqStr,
      resolved: resStr,
      reason: null,
    };
  }

  if (req.vendor !== res.vendor) {
    return {
      risk: 'high',
      flagged: true,
      requested: reqStr,
      resolved: resStr,
      reason: 'cross_vendor_substitution',
    };
  }

  if (req.vendor !== 'other') {
    if (res.tier < req.tier) {
      return {
        risk: 'high',
        flagged: true,
        requested: reqStr,
        resolved: resStr,
        reason: 'model_tier_downgrade',
      };
    }
    if (res.tier === req.tier && req.version > 0 && res.version > 0 && res.version < req.version) {
      const majorDrop = Math.floor(req.version) - Math.floor(res.version) >= 1;
      return {
        risk: majorDrop ? 'high' : 'medium',
        flagged: true,
        requested: reqStr,
        resolved: resStr,
        reason: majorDrop ? 'major_version_downgrade' : 'minor_version_downgrade',
      };
    }
    if (res.tier === req.tier && req.version === res.version) {
      return {
        risk: 'none',
        flagged: false,
        requested: reqStr,
        resolved: resStr,
        reason: null,
      };
    }
  }

  return {
    risk: 'medium',
    flagged: true,
    requested: reqStr,
    resolved: resStr,
    reason: 'model_id_mismatch',
  };
}

function extractRunTokens(run, fallbackMetrics = {}) {
  const t1Usage = run?.turns?.turn1?.usage;
  const t2Usage = run?.turns?.turn2?.usage;
  const t1Total = finiteOrNull(t1Usage?.totalInputTokens ?? fallbackMetrics.turn1TotalInputTokens) ?? 0;
  const t2Total = finiteOrNull(t2Usage?.totalInputTokens ?? fallbackMetrics.turn2TotalInputTokens) ?? 0;
  const t1Write =
    t1Usage && (t1Usage.cacheWrite5mTokens !== undefined || t1Usage.cacheWrite1hTokens !== undefined)
      ? finiteOrNull((t1Usage.cacheWrite5mTokens ?? 0) + (t1Usage.cacheWrite1hTokens ?? 0)) ?? 0
      : finiteOrNull(fallbackMetrics.turn1CacheWriteTokens) ?? 0;
  const t2Write =
    t2Usage && (t2Usage.cacheWrite5mTokens !== undefined || t2Usage.cacheWrite1hTokens !== undefined)
      ? finiteOrNull((t2Usage.cacheWrite5mTokens ?? 0) + (t2Usage.cacheWrite1hTokens ?? 0)) ?? 0
      : finiteOrNull(fallbackMetrics.turn2CacheWriteTokens) ?? 0;
  const rawT2Read = finiteOrNull(t2Usage?.cacheReadTokens ?? fallbackMetrics.turn2CacheReadTokens);
  const expectedPrefixChars = finiteOrNull(
    run?.expectedPrefixChars ?? fallbackMetrics.expectedPrefixChars
  );
  const expectedMaxTokens = expectedPrefixChars !== null && expectedPrefixChars > 0
    ? Math.ceil(expectedPrefixChars / 2.2) + 256
    : null;
  const injectedTokens = expectedMaxTokens !== null && t1Total > expectedMaxTokens
    ? Math.round(t1Total - expectedMaxTokens)
    : t1Total >= 256 && t2Total > t1Total + Math.max(64, t1Total * 0.08)
      ? Math.round(t2Total - t1Total)
      : 0;
  const hasTurn2Rewrite = t2Total >= 1024 && t2Write > t2Total * 0.25;
  const hasInputGrowth = t1Total >= 256 && t2Total > t1Total + Math.max(64, t1Total * 0.08);
  const hasPrefixSignal = hasTurn2Rewrite || injectedTokens > 0 || hasInputGrowth;
  const runTruncated =
    run?.turns?.turn1?.streamTruncated === true ||
    run?.turns?.turn2?.streamTruncated === true ||
    run?.turns?.turn1?.stopReason === 'truncated' ||
    run?.turns?.turn2?.stopReason === 'truncated' ||
    run?.streamTruncated === true;
  const zeroReadSignal =
    rawT2Read !== null &&
    t2Total >= 1024 &&
    (t1Write > 0 ? rawT2Read < t1Write * 0.15 : rawT2Read < t2Total * 0.15);
  return {
    t1Total,
    t2Total,
    t1Write,
    t2Write,
    rawT2Read,
    t2Read: rawT2Read ?? 0,
    injectedTokens,
    hasTurn2Rewrite,
    hasInputGrowth,
    hasPrefixSignal,
    runTruncated,
    zeroReadSignal,
  };
}

const DOWNGRADE_RISK_RANK = Object.freeze({
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
});

function addReasons(outSet, seenRaw, list) {
  if (!Array.isArray(list) || list.length === 0) return;
  for (let i = 0; i < list.length; i++) {
    const raw = list[i];
    if (typeof raw === 'string') {
      if (raw.length === 0 || seenRaw.has(raw)) continue;
      seenRaw.add(raw);
      outSet.add(raw.toLowerCase());
    } else {
      const lower = safeStr(raw).toLowerCase();
      if (lower) outSet.add(lower);
    }
  }
}

function cmpNumAsc(a, b) {
  return a - b;
}

export function computeTrustAssessment(input, options = {}) {
  const src = isPlainObject(input) ? input : {};
  const m = isPlainObject(src.metrics) ? src.metrics : {};
  let rawRuns = null;
  if (Array.isArray(options.runs) && options.runs.length > 0) {
    rawRuns = options.runs;
  } else if (Array.isArray(src._rawRuns) && src._rawRuns.length > 0) {
    rawRuns = src._rawRuns;
  } else if (src.mode === 'probe') {
    rawRuns = [src];
  }
  let validRuns = [];
  if (rawRuns !== null) {
    for (let i = 0; i < rawRuns.length; i++) {
      if (isPlainObject(rawRuns[i])) validRuns.push(rawRuns[i]);
    }
  }
  const primary = validRuns.length > 0 ? validRuns[0] : src;
  const rawSecrets = options.secrets;
  const secrets = rawSecrets && typeof rawSecrets === 'object' && rawSecrets.__secretPlan === true
    ? rawSecrets
    : compileSecretSanitizer(Array.isArray(rawSecrets) ? rawSecrets : []);
  const throttledLatencyMs = finiteOrNull(options.thresholds?.throttledLatencyMs) ?? 1200;

  const verdict = safeStr(src.verdict || primary.verdict || 'warn').toLowerCase();
  const reasons = new Set();
  const seenRawReasons = new Set();
  addReasons(reasons, seenRawReasons, src.reasons);

  const runCount = validRuns.length;
  const primaryMetrics = isPlainObject(primary.metrics) ? primary.metrics : {};
  const rawHitRates = [];
  const samples = [];
  let primaryCtx = null;
  let injectedTokens = 0;
  let anyRunTruncated = false;
  let anyTurn2Rewrite = false;
  let anyInputGrowth = false;
  let anyZeroReadSignal = false;
  let anyRunTtftDivergence = false;
  let billedShortfall = null;

  const tokenImpliedDiscount = finiteOrNull(
    m.tokenImpliedDiscountRatio ?? primaryMetrics.tokenImpliedDiscountRatio
  );
  const billedDiscount = finiteOrNull(
    m.billedDiscountRatio ?? primaryMetrics.billedDiscountRatio
  );
  if (tokenImpliedDiscount !== null && billedDiscount !== null) {
    billedShortfall = round4(Math.max(0, tokenImpliedDiscount - billedDiscount));
  }

  let silentDowngrade = null;
  let worstDgRank = -1;
  let lastReq = null;
  let lastRes = null;
  let lastDg = null;
  let dgCache = null;

  const evalCount = runCount > 0 ? runCount : 1;
  const singleRunFallback = runCount === 1;
  for (let i = 0; i < evalCount; i++) {
    const r = runCount > 0 ? validRuns[i] : src;
    const rm = runCount > 0 ? (isPlainObject(r.metrics) ? r.metrics : {}) : m;
    if (runCount > 0) {
      addReasons(reasons, seenRawReasons, r.reasons);
      const t2Sample = finiteOrNull(rm.ttftTurn2Ms ?? r.turns?.turn2?.ttftMs);
      if (t2Sample !== null && t2Sample >= 0) samples.push(t2Sample);
      const rImp = finiteOrNull(rm.tokenImpliedDiscountRatio);
      const rBill = finiteOrNull(rm.billedDiscountRatio);
      if (rImp !== null && rBill !== null) {
        const gap = round4(Math.max(0, rImp - rBill));
        if (billedShortfall === null || gap > billedShortfall) {
          billedShortfall = gap;
        }
      }
    }

    const ctx = extractRunTokens(r, singleRunFallback ? m : rm);
    if (i === 0) primaryCtx = ctx;
    if (ctx.rawT2Read !== null && ctx.t2Total > 0) {
      rawHitRates.push(round4(clamp01(ctx.rawT2Read / ctx.t2Total)));
    }
    if (ctx.injectedTokens > injectedTokens) injectedTokens = ctx.injectedTokens;
    if (ctx.runTruncated) anyRunTruncated = true;
    if (ctx.hasTurn2Rewrite) anyTurn2Rewrite = true;
    if (ctx.hasInputGrowth) anyInputGrowth = true;
    if (!ctx.hasPrefixSignal && !ctx.runTruncated && ctx.zeroReadSignal) anyZeroReadSignal = true;

    if (runCount > 0 && !anyRunTtftDivergence) {
      const rt1 = finiteOrNull(rm.ttftTurn1Ms ?? r.turns?.turn1?.ttftMs);
      const rt2 = finiteOrNull(rm.ttftTurn2Ms ?? r.turns?.turn2?.ttftMs);
      const rSpeed = rt1 !== null && rt1 > 0 && rt2 !== null && rt2 > 0
        ? rt1 / rt2
        : finiteOrNull(rm.ttftSpeedupRatio);
      const rHit = ctx.rawT2Read !== null && ctx.t2Total > 0
        ? Math.min(clamp01(rm.cachePassThroughRatio ?? 1), clamp01(ctx.rawT2Read / ctx.t2Total))
        : clamp01(rm.cachePassThroughRatio);
      if (rHit < 0.15 && rSpeed !== null && rSpeed >= 1.5) {
        anyRunTtftDivergence = true;
      }
    }

    const reqModel = safeStr(
      r.requestedModel ?? src.requestedModel ?? r.resolvedModel ?? src.resolvedModel ?? src.model ?? 'unknown'
    );
    const resModel = safeStr(
      r.resolvedModel ?? (r.requestedModel ? 'unknown' : (src.resolvedModel ?? src.model ?? 'unknown'))
    );
    let candidate;
    if (reqModel === lastReq && resModel === lastRes) {
      candidate = lastDg;
    } else {
      const canKey = reqModel.indexOf('\0') === -1 && resModel.indexOf('\0') === -1;
      const key = canKey ? `${reqModel}\0${resModel}` : null;
      if (key !== null && dgCache !== null && dgCache.has(key)) {
        candidate = dgCache.get(key);
      } else {
        candidate = detectSilentDowngrade(reqModel, resModel);
        if (lastDg !== null && key !== null) {
          if (dgCache === null) dgCache = new Map();
          if (dgCache.size < 256) dgCache.set(key, candidate);
        }
      }
      lastReq = reqModel;
      lastRes = resModel;
      lastDg = candidate;
    }
    const dgRank = DOWNGRADE_RISK_RANK[candidate.risk] ?? 0;
    if (!silentDowngrade || dgRank > worstDgRank) {
      silentDowngrade = candidate;
      worstDgRank = dgRank;
    }
  }

  const t1Write = primaryCtx.t1Write;
  const t2Total = primaryCtx.t2Total;
  const t2Read = primaryCtx.t2Read;

  const reportedHitRate = round4(clamp01(m.cachePassThroughRatio ?? primaryMetrics.cachePassThroughRatio));
  let rawTokenHitRate = null;
  if (rawHitRates.length === 1) {
    rawTokenHitRate = rawHitRates[0];
  } else if (rawHitRates.length > 1) {
    rawHitRates.sort(cmpNumAsc);
    rawTokenHitRate = round4(percentileFromSorted(rawHitRates, 50));
  }
  const effectiveCacheHitRate =
    rawTokenHitRate !== null ? Math.min(reportedHitRate, rawTokenHitRate) : reportedHitRate;
  const prefixCoverageRatio = round4(
    clamp01(m.prefixCoverageRatio ?? primaryMetrics.prefixCoverageRatio ?? effectiveCacheHitRate)
  );

  const ownFlags = Object.hasOwn(src, 'flags') && isPlainObject(src.flags) ? src.flags : null;

  const explicitTruncated =
    anyRunTruncated ||
    src.streamTruncated === true ||
    ownFlags?.streamingTruncation === true ||
    reasons.has('stream_truncated') ||
    reasons.has('incomplete_stream');
  const streamingTruncation = {
    flagged: Boolean(explicitTruncated),
    reason: explicitTruncated ? 'missing_terminal_stream_event' : null,
  };

  if (!silentDowngrade) {
    silentDowngrade = detectSilentDowngrade('unknown', 'unknown');
  }

  const hasTurn2Rewrite =
    reasons.has('unexpected_turn2_cache_rewrite') ||
    reasons.has('prefix_mutation') ||
    reasons.has('prefix_tampering') ||
    anyTurn2Rewrite;
  const hasPrefixInflation = injectedTokens > 0;
  const hasInputGrowth = anyInputGrowth;
  const prefixFlagged =
    ownFlags?.prefixTampering === true ||
    hasTurn2Rewrite ||
    hasPrefixInflation ||
    hasInputGrowth;
  const prefixReason = prefixFlagged
    ? hasTurn2Rewrite
      ? 'unexpected_turn2_cache_rewrite'
      : hasPrefixInflation
        ? 'injected_prefix_tokens'
        : hasInputGrowth
          ? 'turn2_input_token_growth'
          : 'prefix_tampering_flagged'
    : null;
  const prefixTampering = {
    flagged: Boolean(prefixFlagged),
    reason: prefixReason,
    injectedTokens: Math.max(0, injectedTokens),
    prefixCoverageRatio,
  };

  const ttft1 = finiteOrNull(m.ttftTurn1Ms ?? primary.turns?.turn1?.ttftMs);
  const ttft2 = finiteOrNull(m.ttftTurn2Ms ?? primary.turns?.turn2?.ttftMs);
  const speedup =
    ttft1 !== null && ttft1 > 0 && ttft2 !== null && ttft2 > 0
      ? round2(ttft1 / ttft2)
      : finiteOrNull(m.ttftSpeedupRatio);
  const ttftDivergence =
    reasons.has('ttft_speedup_without_reported_cache_read') ||
    (effectiveCacheHitRate < 0.15 && speedup !== null && speedup >= 1.5) ||
    anyRunTtftDivergence;
  const billingMismatch =
    reasons.has('billed_cost_discount_mismatch') ||
    reasons.has('partial_billed_discount_shortfall') ||
    (billedShortfall !== null && billedShortfall >= 0.1);
  const zeroReadSignal =
    (verdict === 'skimming' &&
      (reasons.has('zero_cache_read_on_identical_prefix') ||
        reasons.has('negligible_cache_pass_through') ||
        (t1Write > 0 && t2Total >= 1024 && t2Read < t1Write * 0.15))) ||
    anyZeroReadSignal;
  const zeroReadWithoutRewrite =
    !prefixFlagged &&
    !streamingTruncation.flagged &&
    zeroReadSignal;
  const swallowFlagged =
    ownFlags?.cacheSwallowing === true ||
    billingMismatch ||
    ttftDivergence ||
    zeroReadWithoutRewrite;
  const swallowDelta = billingMismatch
    ? (billedShortfall ??
      (tokenImpliedDiscount !== null
        ? round4(Math.max(0, tokenImpliedDiscount))
        : round4(Math.max(0, 1 - effectiveCacheHitRate))))
    : swallowFlagged
      ? Math.max(billedShortfall ?? 0, round4(Math.max(0, 1 - effectiveCacheHitRate)))
      : 0;
  const swallowReason = swallowFlagged
    ? billingMismatch
      ? 'billed_cost_discount_mismatch'
      : ttftDivergence
        ? 'ttft_speedup_without_reported_cache_read'
        : zeroReadWithoutRewrite
          ? 'unreported_cache_read_skimming'
          : 'cache_swallowing_flagged'
    : null;
  const cacheSwallowing = {
    flagged: Boolean(swallowFlagged),
    delta: round4(Math.max(0, swallowDelta)) ?? 0,
    billedShortfall,
    ttftDivergence: Boolean(ttftDivergence),
    reason: swallowReason,
  };

  if (samples.length === 0) {
    const fallbackT2 = finiteOrNull(m.ttftTurn2Ms ?? src?.turns?.turn2?.ttftMs);
    if (fallbackT2 !== null && fallbackT2 >= 0) samples.push(fallbackT2);
    const fallbackT1 = finiteOrNull(m.ttftTurn1Ms ?? src?.turns?.turn1?.ttftMs);
    if (samples.length === 0 && fallbackT1 !== null && fallbackT1 >= 0) samples.push(fallbackT1);
  }
  const hasRawRuns = runCount > 0 && samples.length > 0;
  const explicitP50 = hasRawRuns ? null : finiteOrNull(m.p50LatencyMs);
  const explicitP95 = hasRawRuns ? null : finiteOrNull(m.p95LatencyMs);
  const needP50 = !(explicitP50 !== null && explicitP50 >= 0);
  const needP95 = !(explicitP95 !== null && explicitP95 >= 0);
  if ((needP50 || needP95) && samples.length > 1) {
    samples.sort(cmpNumAsc);
  }
  const p50Ms = needP50
    ? percentileFromSorted(samples, 50)
    : round2(explicitP50);
  let p95Ms = needP95
    ? percentileFromSorted(samples, 95)
    : round2(explicitP95);
  if (p95Ms !== null && p50Ms !== null && p95Ms < p50Ms) {
    p95Ms = p50Ms;
  }
  if (!hasRawRuns && p95Ms !== null && ttft2 !== null && ttft2 >= 0 && p95Ms < ttft2) {
    p95Ms = round2(ttft2);
  }
  const throttled = Boolean(
    (p95Ms !== null && p95Ms >= throttledLatencyMs) ||
      (ttft2 !== null && ttft2 >= throttledLatencyMs)
  );
  const latency = {
    p50Ms,
    p95Ms,
    turn1Ms: ttft1 !== null ? round2(ttft1) : null,
    turn2Ms: ttft2 !== null ? round2(ttft2) : null,
    speedupRatio: speedup,
    throttled,
    sampleCount: samples.length,
  };

  const ownRv = Object.hasOwn(src, 'receiptVerification') ? src.receiptVerification : null;
  const rvStatus = safeStr(ownRv?.status || 'none').toLowerCase();
  const receiptInvalid = rvStatus === 'invalid';
  const receiptVerified =
    rvStatus === 'verified' &&
    (options.trustedReceiptVerification === true || isVerifiedReceiptResult(ownRv));

  let score = 100;
  const deductions = [];
  const deduct = (code, points, detail) => {
    const pts = Math.max(0, Math.round(points));
    if (pts <= 0) return;
    score -= pts;
    deductions.push({ code, points: pts, detail: sanitizeText(detail, secrets) });
  };

  if (effectiveCacheHitRate < 0.95) {
    const gap = 0.95 - effectiveCacheHitRate;
    const hitPenalty = Math.min(45, Math.round((gap / 0.95) * 45));
    deduct(
      'cache_hit_shortfall',
      hitPenalty,
      `Cache pass-through ${(effectiveCacheHitRate * 100).toFixed(1)}% below 95% baseline`
    );
  }
  if (prefixTampering.flagged) {
    deduct('prefix_tampering', 28, `Prefix tampering signal: ${prefixTampering.reason}`);
  }
  if (cacheSwallowing.flagged) {
    deduct(
      'cache_swallowing',
      billingMismatch ? 35 : 28,
      `Cache swallowing signal: ${cacheSwallowing.reason} (delta ${(cacheSwallowing.delta * 100).toFixed(1)}%)`
    );
  }
  if (silentDowngrade.flagged) {
    deduct(
      'silent_downgrade',
      silentDowngrade.risk === 'high' ? 35 : 15,
      `Model mismatch: requested ${silentDowngrade.requested}, resolved ${silentDowngrade.resolved}`
    );
  }
  if (streamingTruncation.flagged) {
    deduct('streaming_truncation', 26, 'SSE stream ended without terminal completion event');
  }
  if (latency.throttled) {
    const latPenalty = (p95Ms ?? ttft2 ?? 0) >= throttledLatencyMs * 2 ? 22 : 16;
    deduct(
      'latency_throttling',
      latPenalty,
      `High warm latency: p95=${p95Ms ?? ttft2 ?? 'n/a'} ms (threshold ${throttledLatencyMs} ms)`
    );
  }
  if (receiptInvalid) {
    deduct('invalid_receipt', 25, 'Ed25519 signed receipt verification failed');
  }
  if (receiptVerified && !receiptInvalid) {
    score = Math.min(100, score + 3);
  }

  score = Math.max(0, Math.min(100, Math.round(score)));
  let grade = gradeFromScore(score);

  if (streamingTruncation.flagged || silentDowngrade.risk === 'high') {
    grade = capGrade(grade, 'D');
  }
  if (prefixTampering.flagged && effectiveCacheHitRate < 0.7) {
    grade = capGrade(grade, 'D');
  }
  if (cacheSwallowing.flagged) {
    grade = capGrade(grade, 'F');
  }
  if (verdict === 'skimming') {
    grade = capGrade(grade, 'D');
  } else if (verdict === 'warn') {
    grade = capGrade(grade, 'B');
  }
  if (receiptInvalid) {
    grade = capGrade(grade, 'D');
  }
  if (
    grade === 'A+' &&
    (verdict !== 'pass' ||
      prefixTampering.flagged ||
      cacheSwallowing.flagged ||
      silentDowngrade.flagged ||
      streamingTruncation.flagged ||
      latency.throttled ||
      receiptInvalid)
  ) {
    grade = 'A';
  }

  const gradeCeiling = Object.hasOwn(GRADE_MAX_SCORE, grade) ? GRADE_MAX_SCORE[grade] : 39;
  if (score > gradeCeiling) {
    const capDelta = score - gradeCeiling;
    score = gradeCeiling;
    deductions.push({
      code: 'grade_cap',
      points: capDelta,
      detail: `Trust score capped at ${gradeCeiling} by ${grade} policy ceiling`,
    });
  }

  const tamperDetected = Boolean(
    prefixTampering.flagged ||
      cacheSwallowing.flagged ||
      silentDowngrade.flagged ||
      streamingTruncation.flagged ||
      receiptInvalid
  );

  const archetype = classifyGatewayArchetype({
    prefixTampering,
    cacheSwallowing,
    silentDowngrade,
    streamingTruncation,
    latency,
  });

  return {
    score,
    grade,
    color: GRADE_COLORS[grade] || GRADE_COLORS.unknown,
    archetype,
    effectiveCacheHitRate,
    prefixTampering,
    cacheSwallowing,
    silentDowngrade,
    streamingTruncation,
    latency,
    tamperDetected,
    deductions,
  };
}

export function classifyGatewayArchetype(input) {
  const t =
    isPlainObject(input) && Object.hasOwn(input, 'trust') && isPlainObject(input.trust)
      ? input.trust
      : isPlainObject(input)
        ? input
        : {};
  if (t.streamingTruncation?.flagged) return 'streaming-truncator';
  if (t.silentDowngrade?.flagged) return 'model-downgrader';
  if (t.cacheSwallowing?.flagged) return 'cache-swallower';
  if (t.prefixTampering?.flagged) return 'prefix-injector';
  if (t.latency?.throttled) return 'latency-throttled';
  return 'honest-official';
}

export function summarizeTrust(entries, options = {}) {
  const list = Array.isArray(entries) ? entries.filter(isPlainObject) : [];
  const gradeDistribution = { 'A+': 0, A: 0, B: 0, C: 0, D: 0, F: 0 };
  if (list.length === 0) {
    return {
      worstGrade: null,
      bestGrade: null,
      averageScore: null,
      tamperCount: 0,
      gradeDistribution,
    };
  }
  const trusted = options?.trusted === true;
  let worstIdx = -1;
  let bestIdx = Infinity;
  let sumScore = 0;
  let tamperCount = 0;
  for (const e of list) {
    const t = trusted && Object.hasOwn(e, 'trust') && isPlainObject(e.trust)
      ? e.trust
      : computeTrustAssessment(e, options);
    const g = normalizeGrade(t.grade) || 'F';
    gradeDistribution[g] += 1;
    const rank = GRADE_RANK[g];
    if (rank > worstIdx) worstIdx = rank;
    if (rank < bestIdx) bestIdx = rank;
    sumScore += finiteOrNull(t.score) ?? 0;
    if (t.tamperDetected) tamperCount += 1;
  }
  return {
    worstGrade: worstIdx >= 0 ? TRUST_GRADES[worstIdx] : null,
    bestGrade: bestIdx < TRUST_GRADES.length ? TRUST_GRADES[bestIdx] : null,
    averageScore: Math.round(sumScore / list.length),
    tamperCount,
    gradeDistribution,
  };
}

export function evaluateCompareGates(report, { minGrade, failOnTamper = false, thresholds } = {}) {
  const entries = Array.isArray(report?.entries)
    ? report.entries.filter(isPlainObject)
    : [];
  const parsedMin = minGrade !== undefined && minGrade !== null && String(minGrade).trim() !== ''
    ? normalizeGrade(minGrade)
    : null;
  if (minGrade !== undefined && minGrade !== null && String(minGrade).trim() !== '' && !parsedMin) {
    throw new Error(`Invalid --min-grade "${safeStr(minGrade)}"; expected A+, A, B, C, D, or F`);
  }

  const assessments = entries.map((e) => ({
    label: safeStr(e.label || 'gateway'),
    trust: computeTrustAssessment(e, { thresholds }),
  }));
  const tamperItems = assessments.filter((a) => a.trust.tamperDetected);
  const summary = summarizeTrust(assessments.map((a) => ({ trust: a.trust })), { trusted: true });
  const failures = [];
  let exitCode = 0;

  if (parsedMin) {
    if (assessments.length === 0) {
      failures.push(`No gateway reports present to satisfy min-grade ${parsedMin}`);
      exitCode = Math.max(exitCode, 1);
    } else if (summary.worstGrade && GRADE_RANK[summary.worstGrade] > GRADE_RANK[parsedMin]) {
      const below = assessments
        .filter((a) => GRADE_RANK[a.trust.grade] > GRADE_RANK[parsedMin])
        .map((a) => `${a.label}=${a.trust.grade}`);
      failures.push(`Grade below ${parsedMin}: ${below.join(', ')}`);
      exitCode = Math.max(exitCode, 1);
    }
  }

  if (failOnTamper && tamperItems.length > 0) {
    const names = tamperItems.map((a) => `${a.label}(${a.trust.archetype})`);
    failures.push(`Tampering/integrity fault detected: ${names.join(', ')}`);
    exitCode = 2;
  }

  return {
    passed: exitCode === 0,
    exitCode,
    minGrade: parsedMin,
    worstGrade: summary.worstGrade,
    tamperCount: tamperItems.length,
    failures,
  };
}
