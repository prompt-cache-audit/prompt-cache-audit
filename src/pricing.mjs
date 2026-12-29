// List pricing (USD/1M) & cliff checks.

const B = (p) => new RegExp(`^${p}(?=$|[-._@:])`, 'i');
const A = (p, f, i, o, c, k) => [B(p), 'anthropic', f, i, o, c, 1.25, 2.0, k];
const O = (p, f, i, o, c, k) => [B(p), 'openai', f, i, o, c, 1.0, 1.0, k];
const G = (p, f, i, o, c = 0.05, k = 'g4') => [B(p), 'gemini', f, i, o, c, 1.0, 1.0, k];
const MODEL_PRICING_RULES = [
  A('claude-fable-5[-._][2-9]', 'claude-fable-5.2', 8, 40, 0.025),
  A('claude-fable-5[-._]1', 'claude-fable-5.1', 10, 50, 0.025),
  A('claude-fable(?:-5)?', 'claude-fable-5', 10, 50, 0.1),
  A('claude-opus-5[-._][5-9]', 'claude-opus-5.5', 4, 20, 0.05),
  A('claude-opus-5', 'claude-opus-5', 5, 25, 0.1),
  A('claude-opus-4[-._][5-9]', 'claude-opus-4.5+', 5, 25, 0.1),
  A('claude-opus-4', 'claude-opus-4', 15, 75, 0.1),
  A('claude-(?:3[-._])?opus.*', 'claude-3-opus', 15, 75, 0.1),
  A('claude-sonnet-5[-._][5-9]', 'claude-sonnet-5.5', 2, 10, 0.05),
  A('claude-sonnet-5', 'claude-sonnet-5', 2, 10, 0.1),
  A('claude-sonnet-4[-._][6-9]', 'claude-sonnet-4.6+', 3, 15, 0.1),
  A('claude-sonnet-4', 'claude-sonnet-4', 3, 15, 0.1, 'c200'),
  A('claude-3[-._][57]-sonnet', 'claude-sonnet', 3, 15, 0.1),
  A('claude-haiku-5', 'claude-haiku-5.5', 0.1, 0.5, 0.1, 'h55'),
  A('claude-haiku-4(?:[-._]\\d+)?.*', 'claude-haiku-4.5', 1, 5, 0.1),
  A('claude-3[-._]5-haiku.*', 'claude-3.5-haiku', 0.8, 4, 0.1),
  A('claude-3-haiku.*', 'claude-3-haiku', 0.25, 1.25, 0.1),
  O('gpt-6[-._][23][-._]astra', 'gpt-6.2-astra', 8, 40, 0.05, 'g6'),
  O('gpt-6(?:[-._][01])?[-._]astra', 'gpt-6-astra', 10, 50, 0.1, 'g6'),
  O('gpt-6(?:[-._][0-3])?[-._]luna', 'gpt-6-luna', 0.1, 0.5, 0.1, 'g6'),
  O('gpt-6(?:[-._][0-3])?[-._]terra', 'gpt-6.1-terra', 1, 5, 0.05, 'g6'),
  O('gpt-6[-._][1-3](?!.*[-._]astra(?=$|[-._@:]))', 'gpt-6.1-sol', 2, 10, 0.05, 'g6'),
  O('gpt-6(?!.*[-._]astra(?=$|[-._@:]))(?=$|[@:]|[-._][a-z]|(?:[-._]0|-20\\d{6})(?=$|[-._@:]))', 'gpt-6-sol', 2, 10, 0.1, 'g6'),
  O('gpt-5[-._]6[-._]terra', 'gpt-5.6-terra', 2, 12, 0.1),
  O('gpt-5[-._]6[-._]luna', 'gpt-5.6-luna', 0.2, 1.2, 0.1),
  O('gpt-5[-._][56]', 'gpt-5.6-sol', 5, 30, 0.1),
  O('gpt-5[-._]4[-._]nano', 'gpt-5.4-nano', 0.2, 1.25, 0.1),
  O('gpt-5[-._]4[-._]mini', 'gpt-5.4-mini', 0.75, 4.5, 0.1),
  O('gpt-5[-._]4', 'gpt-5.4', 2.5, 15, 0.1),
  O('gpt-5[-._][23]', 'gpt-5.2+', 1.75, 14, 0.1),
  O('gpt-5(?:[-._][01])?[-._]nano', 'gpt-5-nano', 0.05, 0.4, 0.1),
  O('gpt-5(?:[-._][01])?[-._](?:codex[-._])?mini', 'gpt-5-mini', 0.25, 2, 0.1),
  [/^gpt-5(?=$|[-._@:])|^codex/i, 'openai', 'gpt-5', 1.25, 10, 0.1, 1.0, 1.0],
  O('gpt-4[-._]1[-._]nano', 'gpt-4.1-nano', 0.1, 0.4, 0.25),
  O('gpt-4[-._]1[-._]mini', 'gpt-4.1-mini', 0.4, 1.6, 0.25),
  O('gpt-4[-._]1', 'gpt-4.1', 2, 8, 0.25),
  O('gpt-4o-mini.*', 'gpt-4o-mini', 0.15, 0.6, 0.5),
  O('gpt-4o.*', 'gpt-4o', 2.5, 10, 0.5),
  O('o[34]-mini.*', 'o-mini', 1.1, 4.4, 0.25),
  O('o3', 'o3', 2, 8, 0.25),
  G('gemini-4[-._]carbon', 'gemini-4-carbon', 4, 20),
  G('gemini-4[-._]neon', 'gemini-4-neon', 3, 15),
  G('gemini-4[-._]helium', 'gemini-4-helium', 1.5, 7.5),
  G('gemini-4[-._]hydrogen', 'gemini-4-hydrogen', 1.5, 7.5),
  G('gemini-4', 'gemini-4', 1, 5),
  G('gemini-3[-._]1[-._]pro', 'gemini-3.1-pro', 2, 12, 0.1, 'g31'),
];

const mkP = (provider, family, inputPerMTok, outputPerMTok, cacheReadMultiplier, cacheWrite5mMultiplier = 1, cacheWrite1hMultiplier = 1, estimated = false) =>
  ({ provider, family, inputPerMTok, outputPerMTok, cacheReadMultiplier, cacheWrite5mMultiplier, cacheWrite1hMultiplier, estimated });
const PROVIDER_FALLBACKS = {
  anthropic: mkP('anthropic', 'anthropic-default', 3, 15, 0.1, 1.25, 2, true),
  openai: mkP('openai', 'openai-default', 1.75, 14, 0.1, 1, 1, true),
  gemini: mkP('gemini', 'gemini-default', 2, 12, 0.1, 1, 1, true),
};

export const VERTEX_PRIORITY_MULTIPLIER = 1.8;
const VERTEX_MODEL_RE = /^(?:vertex(?:[-_]?ai)?|google[-_]?vertex)\/|publishers\/(?:anthropic|google)\/models\/|(?:^|[/.])vertex(?:[-_]?ai)?[/.]/i;
const isVertexTag = (v) => /^(?:vertex(?:[-_]?ai)?|google[-_]?vertex)$/i.test(String(v ?? '').trim());
const isVertexEndpoint = (v) => {
  if (typeof v !== 'string' || !v.trim()) return false;
  try { return /(?:^|[.-])aiplatform\.googleapis\.com$/i.test(new URL(v.trim()).hostname); } catch { return false; }
};

function stripProviderPrefix(model) {
  if (typeof model !== 'string') return '';
  const trimmed = model.trim();
  const slashIdx = trimmed.lastIndexOf('/');
  const afterSlash = slashIdx >= 0 ? trimmed.slice(slashIdx + 1) : trimmed;
  return afterSlash.replace(/^(?:[a-z0-9-]+\.)*(?:anthropic|openai|google|gemini|vertex(?:[-_]?ai)?)\./i, '');
}

export function inferProviderFromModel(model, fallback = 'openai') {
  const raw = typeof model === 'string' ? model.trim().toLowerCase() : '';
  const clean = stripProviderPrefix(raw);
  if (clean.startsWith('claude') || /(?:^|[/.])anthropic[/.]/.test(raw)) return 'anthropic';
  if (clean.startsWith('gemini') || /(?:^|[/.])(?:google|gemini)[/.]/.test(raw)) return 'gemini';
  if (/^(gpt-|chatgpt-|o[1345](?=$|[-._@:])|codex)/.test(clean) || /(?:^|[/.])openai[/.]/.test(raw)) {
    return 'openai';
  }
  return fallback;
}

function isVertexPriority(model, opts = {}) {
  if (opts.vertexPriority === true) return true;
  const pt = String(opts.pricingTier ?? '').trim().toLowerCase();
  const tier = String(opts.serviceTier ?? opts.tier ?? '').trim().toLowerCase();
  if (pt === 'vertex_priority' || pt === 'vertex-priority' || tier === 'vertex_priority' || tier === 'vertex-priority') return true;
  if (tier !== 'priority' && opts.priority !== true) return false;
  const raw = typeof model === 'string' ? model.trim() : '';
  return isVertexTag(opts.platform) || isVertexTag(opts.provider) || VERTEX_MODEL_RE.test(raw) || isVertexEndpoint(opts.endpoint) || isVertexEndpoint(opts.baseUrl);
}

const MAX_SAFE_TOKENS = 1e15;
const MAX_SAFE_USD = Math.floor(Number.MAX_SAFE_INTEGER / 1e4);
const nonNegFinite = (v, fb) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : fb);
const parseSafeToken = (v) =>
  v == null ? 0 : typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= MAX_SAFE_TOKENS ? (v === 0 ? 0 : v) : null;

function sanitizeTurnTokens({
  uncachedInputTokens = 0, cacheReadTokens = 0,
  cacheWrite5mTokens = 0, cacheWrite1hTokens = 0, outputTokens = 0,
} = {}) {
  const vals = [uncachedInputTokens, cacheReadTokens, cacheWrite5mTokens, cacheWrite1hTokens, outputTokens].map(parseSafeToken);
  if (vals.includes(null)) return { ok: false, reason: 'invalid_token_input' };
  const [u, r, w5, w1, o] = vals;
  const tot = u + r + w5 + w1;
  if (!Number.isSafeInteger(tot) || tot > MAX_SAFE_TOKENS || !Number.isSafeInteger(tot + o) || tot + o > MAX_SAFE_TOKENS) {
    return { ok: false, reason: 'token_count_overflow' };
  }
  return { ok: true, u, r, w5, w1, o, tot };
}

function resolvePricing(model, { provider, customPricing } = {}) {
  const raw = typeof model === 'string' ? model.trim() : '';
  const afterSlash = raw.slice(raw.lastIndexOf('/') + 1);
  const clean = stripProviderPrefix(raw);
  const rawProv = typeof provider === 'string' ? provider.trim().toLowerCase() : '';
  const vertexProv = isVertexTag(rawProv);
  const prov = !rawProv || vertexProv ? inferProviderFromModel(raw, vertexProv ? 'gemini' : 'openai') : rawProv;
  const fb = (Object.hasOwn(PROVIDER_FALLBACKS, prov) && PROVIDER_FALLBACKS[prov]) || PROVIDER_FALLBACKS.openai;
  if (isObj(customPricing)) {
    const ov = [raw, afterSlash, clean].map((k) => (Object.hasOwn(customPricing, k) ? customPricing[k] : undefined)).find(Boolean);
    if (isObj(ov) && typeof ov.inputPerMTok === 'number' && Number.isFinite(ov.inputPerMTok) && ov.inputPerMTok >= 0) {
      const s = (v, d) => (typeof v === 'string' && v.trim() ? v.trim() : d);
      return {
        cliffKey: null,
        pricing: mkP(s(ov.provider, prov), s(ov.family, clean || 'custom'), ov.inputPerMTok,
          nonNegFinite(ov.outputPerMTok, fb.outputPerMTok), nonNegFinite(ov.cacheReadMultiplier, fb.cacheReadMultiplier),
          nonNegFinite(ov.cacheWrite5mMultiplier, fb.cacheWrite5mMultiplier), nonNegFinite(ov.cacheWrite1hMultiplier, fb.cacheWrite1hMultiplier)),
      };
    }
  }
  for (const [m, p, f, i, o, r, w5 = 1, w1 = 1, k = null] of MODEL_PRICING_RULES) {
    if (m.test(clean)) return { cliffKey: k, pricing: mkP(p, f, i, o, r, w5, w1) };
  }
  return { cliffKey: null, pricing: { ...fb } };
}

export const lookupModelPricing = (model, opts) => resolvePricing(model, opts).pricing;

export const isGpt62OrNewer = (model) =>
  /^gpt-(?:6[-._](?:[2-9]|\d{2,})|[7-9])(?=$|[-._@:])/i.test(stripProviderPrefix(model));

export function parseStrictTokenField(obj, key) {
  if (!obj || !Object.hasOwn(obj, key) || obj[key] === undefined) return { present: false, ok: true, value: 0 };
  const v = obj[key];
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > MAX_SAFE_TOKENS) {
    return { present: true, ok: false, value: 0, field: key };
  }
  return { present: true, ok: true, value: v === 0 ? 0 : v };
}

const isObj = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const makeUsage = (u, r, w5, w1, o, tot, status = 'ok', corruptReason) => ({
  uncachedInputTokens: u, cacheReadTokens: r, cacheWrite5mTokens: w5, cacheWrite1hTokens: w1,
  outputTokens: o, totalInputTokens: tot, status, billable: status === 'ok',
  ...(corruptReason ? { corruptReason } : {}),
});
const failUsage = (status, reason) => makeUsage(0, 0, 0, 0, 0, 0, status, reason);
const checkedUsage = (u, r, w5, w1, o, tot) => {
  const sum = tot + o;
  const partsSum = u + r + w5 + w1 + o;
  if (
    !Number.isSafeInteger(tot) || !Number.isSafeInteger(o) ||
    !Number.isSafeInteger(sum) || !Number.isSafeInteger(partsSum) ||
    sum > MAX_SAFE_TOKENS || partsSum > MAX_SAFE_TOKENS
  ) {
    return failUsage('corrupt_usage', 'token_count_overflow');
  }
  return makeUsage(u, r, w5, w1, o, tot);
};
const pickAlias = (fields) => {
  let present = false, value = 0;
  for (const f of fields) {
    if (!f.present) continue;
    if (present && f.value !== value) return { conflict: true };
    present = true;
    value = f.value;
  }
  return { conflict: false, present, value };
};

export function normalizeProviderUsage(provider, rawUsage) {
  if (rawUsage === undefined) return makeUsage(0, 0, 0, 0, 0, 0);
  if (!isObj(rawUsage)) return failUsage('corrupt_usage', 'invalid_usage_object');
  const p = String(provider || '').toLowerCase();
  const pf = (o, k) => parseStrictTokenField(o, k);

  if (p === 'anthropic' || p === 'claude') {
    const [u, r, w, o] = ['input_tokens', 'cache_read_input_tokens', 'cache_creation_input_tokens', 'output_tokens'].map((k) => pf(rawUsage, k));
    for (const f of [u, r, w, o]) if (!f.ok) return failUsage('corrupt_usage', `invalid_token_${f.field}`);
    let w5 = w.value;
    let w1 = 0;
    const cc = rawUsage.cache_creation;
    if (cc != null) {
      if (!isObj(cc)) return failUsage('corrupt_usage', 'invalid_cache_creation_object');
      const e5 = pf(cc, 'ephemeral_5m_input_tokens');
      const e1 = pf(cc, 'ephemeral_1h_input_tokens');
      if (!e5.ok || !e1.ok) return failUsage('corrupt_usage', `invalid_token_${(!e5.ok ? e5 : e1).field}`);
      if (e5.present || e1.present) {
        if (w.present && e5.value + e1.value !== w.value) return failUsage('corrupt_cache_write_split', 'cache_write_split_mismatch');
        w5 = e5.value;
        w1 = e1.value;
      }
    }
    return checkedUsage(u.value, r.value, w5, w1, o.value, u.value + r.value + w5 + w1);
  }

  if (p === 'gemini') {
    const iF = ['promptTokenCount', 'prompt_token_count', 'total_input_tokens'].map((k) => pf(rawUsage, k));
    const rF = ['cachedContentTokenCount', 'cached_content_token_count', 'total_cached_tokens'].map((k) => pf(rawUsage, k));
    const oF = ['candidatesTokenCount', 'candidates_token_count', 'total_output_tokens'].map((k) => pf(rawUsage, k));
    const cw = pf(rawUsage, 'cacheCreationTokenCount');
    for (const f of [...iF, ...rF, ...oF, cw]) if (!f.ok) return failUsage('corrupt_usage', `invalid_token_${f.field}`);
    const iA = pickAlias(iF), rA = pickAlias(rF), oA = pickAlias(oF);
    if (iA.conflict || rA.conflict || oA.conflict) return failUsage('corrupt_usage', 'corrupt_usage_alias_conflict');
    if (rA.value > iA.value) return failUsage('corrupt_usage', 'cached_tokens_exceeds_input_tokens');
    return checkedUsage(iA.value - rA.value, rA.value, cw.value, 0, oA.value, iA.value);
  }

  // OpenAI usage
  const inF = ['input_tokens', 'prompt_tokens'].map((k) => pf(rawUsage, k));
  const outF = ['output_tokens', 'completion_tokens'].map((k) => pf(rawUsage, k));
  const dcF = ['cached_input_tokens', 'cached_tokens'].map((k) => pf(rawUsage, k));
  for (const f of [...inF, ...outF, ...dcF]) if (!f.ok) return failUsage('corrupt_usage', `invalid_token_${f.field}`);
  const inA = pickAlias(inF), outA = pickAlias(outF), dcA = pickAlias(dcF);
  if (inA.conflict || outA.conflict || dcA.conflict) {
    return failUsage('corrupt_usage', 'corrupt_usage_alias_conflict');
  }
  let nCached = null, cwTot = null, w5 = 0, w1 = 0, seenSplit = false;
  for (const dk of ['input_tokens_details', 'input_token_details', 'prompt_tokens_details']) {
    const d = Object.hasOwn(rawUsage, dk) ? rawUsage[dk] : undefined;
    if (d == null) continue;
    if (!isObj(d)) return failUsage('corrupt_usage', 'invalid_token_details');
    const c = pf(d, 'cached_tokens');
    const cw = pf(d, 'cache_write_tokens');
    if (!c.ok || !cw.ok) return failUsage('corrupt_usage', `invalid_token_${(!c.ok ? c : cw).field}`);
    if (c.present) {
      if (nCached !== null && c.value !== nCached) return failUsage('corrupt_usage', 'corrupt_usage_alias_conflict');
      nCached = c.value;
    }
    if (cw.present) {
      if (cwTot !== null && cw.value !== cwTot) return failUsage('corrupt_usage', 'corrupt_usage_alias_conflict');
      if (cwTot === null) { cwTot = cw.value; w5 = cw.value; }
    }
    const cwd = d.cache_write_tokens_details;
    if (cwd != null) {
      if (!isObj(cwd)) return failUsage('corrupt_usage', 'invalid_cache_write_details');
      const t30 = pf(cwd, 'ttl_30m_tokens');
      const t12 = pf(cwd, 'ttl_12h_tokens');
      if (!t30.ok || !t12.ok) return failUsage('corrupt_usage', `invalid_token_${(!t30.ok ? t30 : t12).field}`);
      if (t30.present || t12.present) {
        if (cwTot !== null && t30.value + t12.value !== cwTot) return failUsage('corrupt_cache_write_split', 'cache_write_split_mismatch');
        if (seenSplit && (t30.value !== w5 || t12.value !== w1)) return failUsage('corrupt_usage', 'corrupt_usage_alias_conflict');
        w5 = t30.value; w1 = t12.value; cwTot = w5 + w1; seenSplit = true;
      }
    }
  }
  if (dcA.present && nCached !== null && dcA.value !== nCached) {
    return failUsage('corrupt_usage', 'corrupt_usage_alias_conflict');
  }
  const inp = inA.value;
  const rd = dcA.present ? dcA.value : (nCached ?? 0);
  const cw = cwTot ?? 0;
  const out = outA.value;
  if (rd + cw > inp) return failUsage('corrupt_usage', 'cached_tokens_exceeds_input_tokens');
  return checkedUsage(inp - rd - cw, rd, w5, w1, out, inp);
}

const CLIFF_SPECS = {
  c200: ['CLAUDE_200K_2X_CLIFF', 200_000, 2, 2, 2, 1.5, 'claude_sonnet_4_over_200k', '2x input/cached/writes, 1.5x output (>200k)'],
  h55: ['HAIKU_100K_5X_CLIFF', 100_000, 5, 5, 5, 5, 'haiku_5_5_over_100k', '5x all tokens (>100k incl. cached reads/writes)'],
  g6: ['GPT6_272K_2X_CLIFF', 272_000, 2, 2, 2, 1.5, 'gpt_6_over_272k', '2x input/cached/writes, 1.5x output (>272k)'],
  g31: ['GEMINI_31_200K_CLIFF', 200_000, 2, 2, 1, 1.5, 'gemini_3_1_pro_over_200k', '2x input/cache-read, 1.5x output (>200k)'],
};
const mkCliff = (code, severity, threshold, totalInputTokens, im, rm, wm, om, extraCostUsd, message) =>
  Number.isFinite(extraCostUsd) && extraCostUsd >= 0 && extraCostUsd <= MAX_SAFE_USD
    ? { code, severity, threshold, totalInputTokens, inputMultiplier: im, cacheReadMultiplier: rm, cacheWriteMultiplier: wm, outputMultiplier: om, extraCostUsd, message }
    : null;

function evalCliff(p, cliffKey, tok, batch = false, tierM = 1) {
  if (p.estimated || !cliffKey || !tok.ok) return null;
  const { u, r, w5, w1, o, tot } = tok;
  const inR = (p.inputPerMTok / 1e6) * tierM;
  const s = CLIFF_SPECS[cliffKey];
  if (s && tot > s[1]) {
    const [code, threshold, im, rm, wm, om, , message] = s;
    const extra =
      (u * (im - 1) + r * p.cacheReadMultiplier * (rm - 1) +
        (w5 * p.cacheWrite5mMultiplier + w1 * p.cacheWrite1hMultiplier) * (wm - 1)) * inR +
      o * (p.outputPerMTok / 1e6) * tierM * (om - 1);
    return mkCliff(code, 'cliff', threshold, tot, im, rm, wm, om, extra, message);
  }
  if (cliffKey === 'g4' && batch !== true && u > 2_050) {
    return mkCliff('GEMINI4_JAN12_IMPLICIT_WRITE_ADVISORY', 'advisory', 2_050, tot, 1, 1, 1.25, 1, u * inR * 0.25, 'Jan 12 2027: 1.25x implicit write; 2050-tok non-discount tail; opt out cache_control:{"mode":"off"}');
  }
  return null;
}

export function detectContextCliff(opts = {}) {
  const tok = sanitizeTurnTokens(opts);
  if (!tok.ok) return null;
  const { pricing, cliffKey } = resolvePricing(opts.model, opts);
  const tierM = isVertexPriority(opts.model, opts) ? VERTEX_PRIORITY_MULTIPLIER : 1;
  return evalCliff(pricing, cliffKey, tok, opts.batch, tierM);
}

const failEcon = (pricing, pricingTier, serviceTierMultiplier, invalidReason) => ({
  pricing, valid: false, invalidReason, pricingTier, serviceTierMultiplier,
  inputCliffMultiplier: 1, outputCliffMultiplier: 1,
  effectiveCacheWrite5mMultiplier: pricing.cacheWrite5mMultiplier,
  cliffApplied: null, totalInputTokens: 0,
  actualInputCostUsd: 0, noCacheInputCostUsd: 0, outputCostUsd: 0,
  totalActualCostUsd: 0, totalNoCacheCostUsd: 0,
  grossCacheReadSavingsUsd: 0, cacheWriteSurchargeUsd: 0, netSavingsUsd: 0,
  effectiveInputMultiplier: 1, tokenImpliedDiscountRatio: 0,
  maxTheoreticalCacheDiscount: 1 - pricing.cacheReadMultiplier, cliff: null,
});

export function calculateTurnEconomics(opts = {}) {
  const { observedAt, batch = false } = opts;
  const { pricing, cliffKey } = resolvePricing(opts.model, opts);
  const vp = isVertexPriority(opts.model, opts);
  const tierM = vp ? VERTEX_PRIORITY_MULTIPLIER : 1;
  const pricingTier = vp ? 'vertex_priority' : 'standard';
  const tok = sanitizeTurnTokens(opts);
  if (!tok.ok) return failEcon(pricing, pricingTier, tierM, tok.reason);
  const { u: su, r: sr, w5: sw5, w1: sw1, o: so, tot: totalInputTokens } = tok;
  const cliff = evalCliff(pricing, cliffKey, tok, batch, tierM);
  let iM = 1, rM = 1, wM = 1, oM = 1, cliffApplied = null, effW5 = pricing.cacheWrite5mMultiplier;
  if (cliff?.severity === 'cliff') {
    ({ inputMultiplier: iM, cacheReadMultiplier: rM, cacheWriteMultiplier: wM, outputMultiplier: oM } = cliff);
    cliffApplied = cliffKey === 'g6' && pricing.family === 'gpt-6.2-astra' ? 'gpt_6_2_astra_over_272k' : CLIFF_SPECS[cliffKey][6];
  } else if (cliff && cliffKey === 'g4' && typeof observedAt === 'string' && observedAt.slice(0, 10) >= '2027-01-12') {
    effW5 = 1.25; cliffApplied = 'gemini_4_write_1_25x_2027_01_12';
  }
  const bIn = (pricing.inputPerMTok / 1e6) * tierM;
  const inR = bIn * iM, outR = (pricing.outputPerMTok / 1e6) * tierM * oM;
  const rdR = bIn * pricing.cacheReadMultiplier * rM, w5R = bIn * effW5 * wM, w1R = bIn * pricing.cacheWrite1hMultiplier * wM;
  const actualInputCostUsd = su * inR + sr * rdR + sw5 * w5R + sw1 * w1R;
  const noCacheInputCostUsd = totalInputTokens * inR;
  const outputCostUsd = so * outR;
  const totalActualCostUsd = actualInputCostUsd + outputCostUsd;
  const totalNoCacheCostUsd = noCacheInputCostUsd + outputCostUsd;
  const grossCacheReadSavingsUsd = sr * (inR - rdR);
  const cacheWriteSurchargeUsd = sw5 * (w5R - inR) + sw1 * (w1R - inR);
  const netSavingsUsd = noCacheInputCostUsd - actualInputCostUsd;
  const ok = noCacheInputCostUsd > 0 && Number.isFinite(actualInputCostUsd) && Number.isFinite(noCacheInputCostUsd);
  const effectiveInputMultiplier = ok ? actualInputCostUsd / noCacheInputCostUsd : 1;
  const tokenImpliedDiscountRatio = ok && Number.isFinite(netSavingsUsd) ? netSavingsUsd / noCacheInputCostUsd : 0;
  const usdVals = [
    actualInputCostUsd, noCacheInputCostUsd, outputCostUsd, totalActualCostUsd,
    totalNoCacheCostUsd, grossCacheReadSavingsUsd, cacheWriteSurchargeUsd, netSavingsUsd,
  ];
  if (
    usdVals.some((v) => !Number.isFinite(v) || Math.abs(v) > MAX_SAFE_USD) ||
    !Number.isFinite(effectiveInputMultiplier) || !Number.isFinite(tokenImpliedDiscountRatio) ||
    (cliff && (!Number.isFinite(cliff.extraCostUsd) || Math.abs(cliff.extraCostUsd) > MAX_SAFE_USD))
  ) {
    return failEcon(pricing, pricingTier, tierM, 'cost_overflow');
  }
  return {
    pricing, valid: true, pricingTier, serviceTierMultiplier: tierM,
    inputCliffMultiplier: iM, outputCliffMultiplier: oM,
    effectiveCacheWrite5mMultiplier: effW5, cliffApplied, totalInputTokens,
    actualInputCostUsd, noCacheInputCostUsd, outputCostUsd,
    totalActualCostUsd, totalNoCacheCostUsd, grossCacheReadSavingsUsd, cacheWriteSurchargeUsd,
    netSavingsUsd, effectiveInputMultiplier, tokenImpliedDiscountRatio,
    maxTheoreticalCacheDiscount: 1 - pricing.cacheReadMultiplier, cliff,
  };
}
