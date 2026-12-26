import { existsSync, readFileSync, statSync } from 'node:fs';
import { basename } from 'node:path';
import { verifyReceipt } from './receipt.mjs';
import {
  compileSecretSanitizer,
  extendSecretSanitizer,
  sanitizeText,
  sanitizeUrl,
} from './redact.mjs';
import {
  CARD_THEMES,
  cleanSingleLine,
  escapeXml,
  extractHostOnly,
  fmtAuditTimestamp,
  normalizeCardTheme,
} from './share-card.mjs';

const MAX_COMPARE_FILE_BYTES = 32 * 1024 * 1024;
const MAX_COMPARE_ENTRIES = 10_000;

function arrayMin(numbers) {
  let min = Infinity;
  for (let i = 0; i < numbers.length; i++) {
    if (numbers[i] < min) min = numbers[i];
  }
  return min;
}

function arrayMax(numbers) {
  let max = -Infinity;
  for (let i = 0; i < numbers.length; i++) {
    if (numbers[i] > max) max = numbers[i];
  }
  return max;
}

function toSafeNonNegInt(value, fallback = 0) {
  const n = finiteOrNull(value);
  if (n === null || n < 0) return fallback;
  return Math.round(n);
}

function toSafePositiveInt(value, fallback = 1) {
  const n = finiteOrNull(value);
  if (n === null || n < 1) return fallback;
  return Math.round(n);
}

const FONT_SANS =
  "ui-sans-serif, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif";
const FONT_MONO =
  "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', 'Courier New', monospace";

const CARD_WIDTH = 1280;
const CARD_HEIGHT = 720;

export const VERDICT_RANK = Object.freeze({
  pass: 0,
  warn: 1,
  skimming: 2,
});

export const RECEIPT_RANK = Object.freeze({
  verified: 0,
  unverified: 1,
  none: 2,
  invalid: 3,
});

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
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

function round6(n) {
  return roundWithFactor(n, 1_000_000);
}

function finiteOrNull(value) {
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : null;
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) return null;
    const n = Number(trimmed);
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function finiteOr(value, fallback = 0) {
  const n = finiteOrNull(value);
  return n !== null ? n : fallback;
}

function clamp01(value) {
  const n = finiteOr(value, 0);
  return Math.max(0, Math.min(1, n));
}

function safeStr(value) {
  if (typeof value === 'string') return value;
  if (value === null || value === undefined) return '';
  if (typeof value === 'symbol') return '';
  try {
    return String(value);
  } catch {
    return '';
  }
}

function compareCodeUnits(a, b) {
  const sa = safeStr(a);
  const sb = safeStr(b);
  if (sa < sb) return -1;
  if (sa > sb) return 1;
  return 0;
}

function median(numbers) {
  const valid = numbers.filter((n) => typeof n === 'number' && Number.isFinite(n)).sort((a, b) => a - b);
  if (valid.length === 0) return null;
  const mid = Math.floor(valid.length / 2);
  if (valid.length % 2 === 1) return valid[mid];
  return (valid[mid - 1] + valid[mid]) / 2;
}

function addSecretIfValid(outSet, val) {
  if (typeof val !== 'string') return;
  const trimmed = val.trim();
  if (trimmed.length >= 4) {
    outSet.add(trimmed);
  }
  try {
    const decoded = decodeURIComponent(trimmed);
    if (decoded !== trimmed && decoded.length >= 4) {
      outSet.add(decoded);
    }
  } catch {
    // Ignore malformed percent-encoding.
  }
}

function collectUrlSecrets(rawUrl, outSet) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return;
  if (!rawUrl.includes('@') && !rawUrl.includes('?') && !rawUrl.includes('#')) return;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username) addSecretIfValid(outSet, parsed.username);
    if (parsed.password) addSecretIfValid(outSet, parsed.password);
    for (const [k, v] of parsed.searchParams.entries()) {
      if (/key|token|secret|auth|sig/i.test(k)) {
        addSecretIfValid(outSet, v);
      }
    }
    if (parsed.hash && parsed.hash.length > 1) {
      const frag = parsed.hash.slice(1);
      if (/key|token|secret|auth|sig/i.test(frag)) {
        const fragParams = new URLSearchParams(frag);
        for (const [k, v] of fragParams.entries()) {
          if (/key|token|secret|auth|sig/i.test(k)) {
            addSecretIfValid(outSet, v);
          }
        }
      }
    }
  } catch {
    // Not a parseable URL.
  }
}

function collectEmbeddedSecrets(obj, outSet) {
  if (!isPlainObject(obj)) return;
  for (const key of ['apiKey', 'api_key', 'token', 'secret', 'authToken', 'auth_token']) {
    addSecretIfValid(outSet, obj[key]);
  }
  collectUrlSecrets(obj.endpoint, outSet);
}

function resolveErrorSecrets(secrets) {
  return typeof secrets === 'function' ? secrets() : secrets;
}

function assertValidProbeReport(report, indexLabel, secrets = []) {
  if (!isPlainObject(report)) {
    throw new Error(`Invalid probe report at ${indexLabel}: expected a JSON object`);
  }
  if (report.mode !== 'probe') {
    throw new Error(
      `Invalid probe report at ${indexLabel}: expected mode "probe", got "${sanitizeText(String(report.mode ?? ''), resolveErrorSecrets(secrets))}"`
    );
  }
  const verdict = typeof report.verdict === 'string' ? report.verdict.toLowerCase() : '';
  if (!Object.hasOwn(VERDICT_RANK, verdict)) {
    throw new Error(
      `Invalid probe report at ${indexLabel}: unsupported verdict "${sanitizeText(String(report.verdict ?? ''), resolveErrorSecrets(secrets))}"`
    );
  }
  if (!isPlainObject(report.metrics)) {
    throw new Error(`Invalid probe report at ${indexLabel}: missing metrics object`);
  }
}

function stripUntrustedVerification(obj) {
  if (!isPlainObject(obj)) return obj;
  const { receiptVerification: _ignored, ...rest } = obj;
  return rest;
}

function inferFileLabel(filePath) {
  if (typeof filePath !== 'string' || !filePath.trim()) return null;
  const base = basename(filePath.trim()).replace(/\.json$/i, '').trim();
  if (!base) return null;
  return base;
}

function unpackLoadedContainer(parsed, filePath, secrets) {
  const sourceFile = inferFileLabel(filePath);
  const attachSource = (item) => {
    if (!isPlainObject(item)) return item;
    if (sourceFile && item.__sourceFile === undefined) {
      return { ...item, __sourceFile: sourceFile };
    }
    return item;
  };

  if (Array.isArray(parsed)) {
    return parsed.map((item, idx) => {
      if (!isPlainObject(item)) {
        throw new Error(`Invalid probe entry at ${filePath || 'input'}[${idx}]: expected an object`);
      }
      return attachSource(stripUntrustedVerification(item));
    });
  }

  if (!isPlainObject(parsed)) {
    throw new Error(`Compare input ${filePath || 'JSON'} must be a probe object or JSON array`);
  }

  for (const arrayKey of ['entries', 'results', 'reports', 'gateways']) {
    if (Array.isArray(parsed[arrayKey])) {
      return parsed[arrayKey].map((item, idx) => {
        if (!isPlainObject(item)) {
          throw new Error(
            `Invalid probe entry in ${filePath || 'input'}.${arrayKey}[${idx}]: expected an object`
          );
        }
        return attachSource(stripUntrustedVerification(item));
      });
    }
  }

  // Single probe report or single wrapper object
  if (parsed.mode === 'probe' || isPlainObject(parsed.report) || Array.isArray(parsed.runs)) {
    return [attachSource(stripUntrustedVerification(parsed))];
  }

  throw new Error(
    `Unrecognized compare input in ${sanitizeText(filePath || 'JSON', secrets)}: expected a --probe --json object or array of probe reports`
  );
}

/**
 * Load one or more `--probe --json` files (each containing a single report,
 * an entry wrapper, or a JSON array of reports) safely from disk.
 */
export function loadCompareInputs(inputPaths, options = {}) {
  const secrets = Array.isArray(options.secrets) ? options.secrets : [];
  if (!Array.isArray(inputPaths) || inputPaths.length === 0) {
    throw new Error('--compare requires at least one --input <probe.json> file or positional JSON path');
  }

  const loaded = [];
  for (const rawPath of inputPaths) {
    const filePath = String(rawPath ?? '').trim();
    if (!filePath) {
      throw new Error('Compare input path cannot be empty');
    }
    if (!existsSync(filePath)) {
      throw new Error(`Compare input file not found: ${sanitizeText(filePath, secrets)}`);
    }
    try {
      const st = statSync(filePath);
      if (!st.isFile()) {
        throw new Error(`Compare input path must point to a regular file: ${sanitizeText(filePath, secrets)}`);
      }
      if (st.size > MAX_COMPARE_FILE_BYTES) {
        throw new Error(
          `Compare input file exceeds maximum allowed size (${MAX_COMPARE_FILE_BYTES} bytes): ${sanitizeText(filePath, secrets)}`
        );
      }
    } catch (err) {
      if (
        err instanceof Error &&
        (err.message.includes('maximum allowed size') || err.message.includes('regular file'))
      ) {
        throw err;
      }
      throw new Error(
        `Failed to inspect compare file ${sanitizeText(filePath, secrets)}: ${sanitizeText(err?.message || String(err), secrets)}`
      );
    }
    let text;
    try {
      text = readFileSync(filePath, 'utf8');
    } catch (err) {
      throw new Error(
        `Failed to read compare file ${sanitizeText(filePath, secrets)}: ${sanitizeText(err?.message || String(err), secrets)}`
      );
    }
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error(`Compare input is not valid JSON: ${sanitizeText(filePath, secrets)}`);
    }
    loaded.push(...unpackLoadedContainer(parsed, filePath, secrets));
  }

  return loaded;
}

function resolveTrustedPublicKey(label, host, receipt, options) {
  // Never trust a publicKey embedded inside an untrusted JSON compare entry.
  const keyMap = isPlainObject(options.publicKeys) ? options.publicKeys : null;
  if (keyMap) {
    const keyId =
      typeof receipt?.keyId === 'string' && receipt.keyId.trim()
        ? receipt.keyId.trim()
        : typeof receipt?.payload?.keyId === 'string' && receipt.payload.keyId.trim()
          ? receipt.payload.keyId.trim()
          : null;
    if (label && Object.hasOwn(keyMap, label) && keyMap[label] !== undefined) return keyMap[label];
    if (host && Object.hasOwn(keyMap, host) && keyMap[host] !== undefined) return keyMap[host];
    if (keyId && Object.hasOwn(keyMap, keyId) && keyMap[keyId] !== undefined) return keyMap[keyId];
  }
  return options.publicKey ?? null;
}

function verifyEntryReceipts(runs, item, label, host, options, secrets) {
  const invalidFormatTarget =
    runs.some((r) => r.receipt !== undefined && r.receipt !== null && !isPlainObject(r.receipt)) ||
    (item?.receipt !== undefined && item?.receipt !== null && !isPlainObject(item.receipt));
  const extraReceipts = Array.isArray(item?.__extraReceipts) ? item.__extraReceipts : [];
  const invalidExtra = extraReceipts.some((r) => r !== undefined && r !== null && !isPlainObject(r));

  if (invalidFormatTarget || invalidExtra) {
    return {
      status: 'invalid',
      verified: false,
      keyId: null,
      publicKeyFingerprint: null,
      receiptId: null,
      issuer: null,
      reason: 'invalid_receipt_format',
      summary: 'Receipt must be a JSON object.',
    };
  }

  const runsWithReceipt = runs.filter((r) => isPlainObject(r.receipt));
  const explicitReceipts = [];
  if (isPlainObject(item?.receipt)) {
    explicitReceipts.push(item.receipt);
  }
  for (const er of extraReceipts) {
    if (isPlainObject(er)) explicitReceipts.push(er);
  }

  if (runsWithReceipt.length === 0 && explicitReceipts.length === 0) {
    return {
      status: 'none',
      verified: false,
      keyId: null,
      publicKeyFingerprint: null,
      receiptId: null,
      issuer: null,
      reason: null,
      summary: 'No signed receipt present.',
    };
  }

  const targets = [
    ...runsWithReceipt.map((r) => ({ receipt: r.receipt, report: r })),
    ...explicitReceipts.flatMap((rcpt) => runs.map((r) => ({ receipt: rcpt, report: r }))),
  ];

  let lastVerified = null;
  let anyUnverified = false;
  let unverifiedSample = null;

  for (const target of targets) {
    const trustedKey = resolveTrustedPublicKey(label, host, target.receipt, options);
    if (trustedKey === null || trustedKey === undefined || trustedKey === '') {
      anyUnverified = true;
      if (!unverifiedSample) {
        const kid =
          typeof target.receipt.keyId === 'string'
            ? cleanSingleLine(target.receipt.keyId, 24, secrets)
            : typeof target.receipt.payload?.keyId === 'string'
              ? cleanSingleLine(target.receipt.payload.keyId, 24, secrets)
              : null;
        unverifiedSample = {
          keyId: kid,
          receiptId: target.receipt.payload?.id
            ? cleanSingleLine(String(target.receipt.payload.id), 32, secrets)
            : null,
          issuer: target.receipt.payload?.issuer
            ? cleanSingleLine(String(target.receipt.payload.issuer), 40, secrets)
            : null,
        };
      }
      continue;
    }

    const res = verifyReceipt(target.receipt, trustedKey, {
      report: target.report,
      secrets,
      _parsedKeyCache: options._parsedKeyCache,
      _verifiedSigCache: options._verifiedSigCache,
    });
    if (!res.verified) {
      return {
        status: 'invalid',
        verified: false,
        keyId: res.keyId ? cleanSingleLine(res.keyId, 24, secrets) : null,
        publicKeyFingerprint: res.publicKeyFingerprint
          ? cleanSingleLine(res.publicKeyFingerprint, 32, secrets)
          : null,
        receiptId: res.receiptId ? cleanSingleLine(res.receiptId, 32, secrets) : null,
        issuer: res.issuer ? cleanSingleLine(res.issuer, 40, secrets) : null,
        reason: res.reason || 'signature_mismatch',
        summary: sanitizeText(res.summary || 'Ed25519 receipt verification failed.', secrets),
      };
    }
    lastVerified = res;
  }

  if (anyUnverified) {
    return {
      status: 'unverified',
      verified: false,
      keyId: unverifiedSample?.keyId || null,
      publicKeyFingerprint: unverifiedSample?.keyId ? `ed25519:${unverifiedSample.keyId}` : null,
      receiptId: unverifiedSample?.receiptId || null,
      issuer: unverifiedSample?.issuer || null,
      reason: 'no_trusted_pubkey',
      summary: 'Receipt present, but no trusted --pubkey was provided for offline verification.',
    };
  }

  // If aggregated across multiple runs and only some runs carried a receipt,
  // refuse to present the entire multi-run entry as fully verified.
  if (runs.length > 1 && runsWithReceipt.length < runs.length) {
    return {
      status: 'unverified',
      verified: false,
      keyId: lastVerified ? cleanSingleLine(lastVerified.keyId, 24, secrets) : null,
      publicKeyFingerprint: lastVerified
        ? cleanSingleLine(lastVerified.publicKeyFingerprint, 32, secrets)
        : null,
      receiptId: lastVerified?.receiptId ? cleanSingleLine(lastVerified.receiptId, 32, secrets) : null,
      issuer: lastVerified?.issuer ? cleanSingleLine(lastVerified.issuer, 40, secrets) : null,
      reason: 'partial_receipt_coverage',
      summary: `Only ${runsWithReceipt.length}/${runs.length} aggregated runs included a verified Ed25519 receipt.`,
    };
  }

  return {
    status: 'verified',
    verified: true,
    keyId: cleanSingleLine(lastVerified.keyId, 24, secrets),
    publicKeyFingerprint: cleanSingleLine(lastVerified.publicKeyFingerprint, 32, secrets),
    receiptId: lastVerified.receiptId ? cleanSingleLine(lastVerified.receiptId, 32, secrets) : null,
    issuer: lastVerified.issuer ? cleanSingleLine(lastVerified.issuer, 40, secrets) : null,
    reason: null,
    summary: sanitizeText(lastVerified.summary, secrets),
  };
}

function normalizeSingleInput(rawItem, idx, options, globalSecretPlan, { skipAggregateDiscarded = false } = {}) {
  if (!isPlainObject(rawItem)) {
    throw new Error(`Invalid compare input at index ${idx}: expected a JSON object`);
  }

  const itemSecretSet = new Set();
  collectEmbeddedSecrets(rawItem, itemSecretSet);

  let runs;
  let explicitLabel = null;
  let sourceFile = typeof rawItem.__sourceFile === 'string' ? rawItem.__sourceFile : null;
  let customGatewayInputPerMTok = null;

  const lazyErrSecrets = () =>
    itemSecretSet.size > 0
      ? extendSecretSanitizer(globalSecretPlan, [...itemSecretSet])
      : globalSecretPlan;

  if (Array.isArray(rawItem.runs)) {
    if (rawItem.runs.length === 0) {
      throw new Error(`Invalid compare entry at index ${idx}: "runs" array must not be empty`);
    }
    runs = rawItem.runs.map((r, rIdx) => {
      const cleaned = stripUntrustedVerification(r);
      collectEmbeddedSecrets(cleaned, itemSecretSet);
      assertValidProbeReport(cleaned, `${idx}.runs[${rIdx}]`, lazyErrSecrets);
      return cleaned;
    });
    explicitLabel = rawItem.label ?? rawItem.name ?? rawItem.gateway ?? null;
    customGatewayInputPerMTok = finiteOrNull(
      rawItem.gatewayInputPerMTok ?? rawItem.effectiveInputPerMTokUsd
    );
  } else if (isPlainObject(rawItem.report)) {
    const cleaned = stripUntrustedVerification(rawItem.report);
    collectEmbeddedSecrets(cleaned, itemSecretSet);
    assertValidProbeReport(cleaned, `${idx}.report`, lazyErrSecrets);
    runs = [cleaned];
    explicitLabel = rawItem.label ?? rawItem.name ?? rawItem.gateway ?? null;
    customGatewayInputPerMTok = finiteOrNull(
      rawItem.gatewayInputPerMTok ?? rawItem.effectiveInputPerMTokUsd
    );
  } else {
    const cleaned = stripUntrustedVerification(rawItem);
    assertValidProbeReport(cleaned, `index ${idx}`, lazyErrSecrets);
    runs = [cleaned];
    explicitLabel = rawItem.label ?? rawItem.name ?? rawItem.gateway ?? null;
    customGatewayInputPerMTok = finiteOrNull(
      rawItem.gatewayInputPerMTok ?? rawItem.effectiveInputPerMTokUsd
    );
  }

  const secrets =
    itemSecretSet.size > 0
      ? extendSecretSanitizer(globalSecretPlan, [...itemSecretSet])
      : globalSecretPlan;
  const primary = runs[0];
  const sanitizedEndpoint = sanitizeUrl(primary.endpoint || 'https://unknown.invalid', secrets);
  const host = extractHostOnly(sanitizedEndpoint, secrets);

  const rawLabel =
    typeof explicitLabel === 'string' && explicitLabel.trim()
      ? explicitLabel.trim()
      : host !== 'custom endpoint' && host !== 'unknown.invalid'
        ? host
        : sourceFile || `gateway-${idx + 1}`;
  const label = cleanSingleLine(rawLabel, 48, secrets) || `gateway-${idx + 1}`;

  const rawBaseInputPerMTok =
    customGatewayInputPerMTok !== null && customGatewayInputPerMTok >= 0
      ? customGatewayInputPerMTok
      : finiteOrNull(primary.pricing?.inputPerMTok);
  const baseInputPerMTok =
    rawBaseInputPerMTok !== null && Number.isFinite(rawBaseInputPerMTok) && rawBaseInputPerMTok >= 0
      ? rawBaseInputPerMTok
      : null;

  const model = cleanSingleLine(
    primary.resolvedModel || primary.requestedModel || 'unknown',
    48,
    secrets
  );

  if (skipAggregateDiscarded) {
    return {
      inputIndex: idx,
      label,
      explicitLabel: Boolean(explicitLabel),
      sourceFile: sourceFile ? cleanSingleLine(sourceFile, 48, secrets) : null,
      model,
      host,
      metrics: {
        baseInputPerMTokUsd: baseInputPerMTok,
      },
      _rawRuns: runs,
      _extraReceipts: [
        ...(rawItem.receipt !== undefined && (Array.isArray(rawItem.runs) || isPlainObject(rawItem.report))
          ? [rawItem.receipt]
          : []),
        ...(Array.isArray(rawItem.__extraReceipts) ? rawItem.__extraReceipts : []),
      ],
    };
  }

  const provider = cleanSingleLine(primary.provider || 'unknown', 24, secrets);

  // Aggregate verdicts across runs (worst verdict governs)
  let worstVerdict = 'pass';
  for (const r of runs) {
    const v = String(r.verdict || '').toLowerCase();
    if (VERDICT_RANK[v] > VERDICT_RANK[worstVerdict]) {
      worstVerdict = v;
    }
  }

  const hitRatios = runs.map((r) => clamp01(r.metrics.cachePassThroughRatio));
  const prefixRatios = runs.map((r) =>
    clamp01(r.metrics.prefixCoverageRatio ?? r.metrics.cachePassThroughRatio)
  );
  const discountRatios = runs.map((r) => finiteOr(r.metrics.effectiveDiscountRatio, 0));
  const multipliers = runs.map((r) => {
    const m = finiteOrNull(r.metrics.effectiveInputMultiplier);
    if (m !== null && m >= 0) return m;
    return Math.max(0, 1 - finiteOr(r.metrics.effectiveDiscountRatio, 0));
  });
  const billedRatios = runs
    .map((r) => finiteOrNull(r.metrics.billedDiscountRatio))
    .filter((v) => v !== null);
  const ttft1List = runs
    .map((r) => finiteOrNull(r.metrics.ttftTurn1Ms ?? r.turns?.turn1?.ttftMs))
    .filter((v) => v !== null && v >= 0);
  const ttft2List = runs
    .map((r) => finiteOrNull(r.metrics.ttftTurn2Ms ?? r.turns?.turn2?.ttftMs))
    .filter((v) => v !== null && v >= 0);
  const probeCostList = runs
    .map((r) => finiteOrNull(r.metrics.estimatedProbeCostUsd))
    .filter((v) => v !== null && v >= 0);

  const cachePassThroughRatio = round4(median(hitRatios) ?? 0);
  const prefixCoverageRatio = round4(median(prefixRatios) ?? cachePassThroughRatio);
  const effectiveDiscountRatio = round4(median(discountRatios) ?? 0);
  const effectiveInputMultiplier = round4(median(multipliers) ?? 1);
  const billedDiscountRatio = billedRatios.length > 0 ? round4(median(billedRatios)) : null;

  const ttftTurn1Ms = ttft1List.length > 0 ? round2(median(ttft1List)) : null;
  const ttftTurn2Ms = ttft2List.length > 0 ? round2(median(ttft2List)) : null;
  const rawSpeedup =
    ttftTurn1Ms !== null && ttftTurn1Ms > 0 && ttftTurn2Ms !== null && ttftTurn2Ms > 0
      ? ttftTurn1Ms / ttftTurn2Ms
      : finiteOrNull(primary.metrics.ttftSpeedupRatio);
  const ttftSpeedupRatio =
    rawSpeedup !== null && Number.isFinite(rawSpeedup) && rawSpeedup >= 0 ? rawSpeedup : null;
  const rawDelta =
    ttftTurn1Ms !== null && ttftTurn2Ms !== null ? ttftTurn2Ms - ttftTurn1Ms : null;
  const ttftDeltaMs = rawDelta !== null && Number.isFinite(rawDelta) ? round2(rawDelta) : null;

  let latencyDriftMs = null;
  let driftSource = 'unavailable';
  const explicitDrift =
    runs.length === 1 ? finiteOrNull(primary.metrics.latencyDriftMs ?? primary.metrics.ttftDriftMs) : null;
  if (explicitDrift !== null && explicitDrift >= 0) {
    latencyDriftMs = round2(explicitDrift);
    driftSource = 'explicit';
  } else if (runs.length > 1 && ttft2List.length >= 2) {
    const spread = arrayMax(ttft2List) - arrayMin(ttft2List);
    latencyDriftMs = Number.isFinite(spread) ? round2(spread) : null;
    driftSource = latencyDriftMs !== null ? 'cross_run_spread' : 'unavailable';
  } else if (ttftDeltaMs !== null) {
    latencyDriftMs = round2(Math.max(0, ttftDeltaMs));
    driftSource = 'turn_regression';
  }

  const rawEffectiveCost =
    baseInputPerMTok !== null ? baseInputPerMTok * effectiveInputMultiplier : null;
  const effectiveCostPerMTokUsd =
    rawEffectiveCost !== null && Number.isFinite(rawEffectiveCost)
      ? round4(rawEffectiveCost)
      : null;

  const estimatedProbeCostUsd =
    probeCostList.length > 0 ? round6(median(probeCostList)) : null;

  const reasons = [
    ...new Set(
      runs
        .flatMap((r) => (Array.isArray(r.reasons) ? r.reasons : []))
        .map((reason) => cleanSingleLine(String(reason), 64, secrets))
        .filter(Boolean)
    ),
  ];

  const receiptVerification = verifyEntryReceipts(
    runs,
    rawItem,
    label,
    host,
    options,
    secrets
  );

  const verdictSummary = cleanSingleLine(primary.verdictSummary || '', 220, secrets);

  return {
    inputIndex: idx,
    label,
    explicitLabel: Boolean(explicitLabel),
    sourceFile: sourceFile ? cleanSingleLine(sourceFile, 48, secrets) : null,
    provider,
    model,
    endpoint: sanitizedEndpoint,
    host,
    runCount: runs.length,
    verdict: worstVerdict,
    verdictSummary,
    reasons,
    metrics: {
      cachePassThroughRatio,
      prefixCoverageRatio,
      effectiveDiscountRatio,
      effectiveInputMultiplier,
      billedDiscountRatio,
      effectiveCostPerMTokUsd,
      baseInputPerMTokUsd: baseInputPerMTok,
      estimatedProbeCostUsd,
      ttftTurn1Ms,
      ttftTurn2Ms,
      ttftSpeedupRatio: ttftSpeedupRatio !== null ? round2(ttftSpeedupRatio) : null,
      ttftDeltaMs,
      latencyDriftMs,
      cohortLatencyDriftMs: null,
      driftSource,
    },
    receiptVerification,
    timestamp: primary.timestamp || null,
    _rawRuns: runs,
    _extraReceipts: [
      ...(rawItem.receipt !== undefined && (Array.isArray(rawItem.runs) || isPlainObject(rawItem.report))
        ? [rawItem.receipt]
        : []),
      ...(Array.isArray(rawItem.__extraReceipts) ? rawItem.__extraReceipts : []),
    ],
  };
}

function disambiguateLabels(entries) {
  const counts = new Map();
  for (const e of entries) {
    counts.set(e.label, (counts.get(e.label) || 0) + 1);
  }
  const seen = new Map();
  for (const e of entries) {
    if ((counts.get(e.label) || 0) <= 1) continue;
    if (!e.explicitLabel && e.sourceFile && e.sourceFile !== e.label) {
      e.label = e.sourceFile;
    } else {
      const n = (seen.get(e.label) || 0) + 1;
      seen.set(e.label, n);
      if (n > 1) {
        e.label = `${e.label} #${n}`;
      }
    }
  }
}

function aggregateByGateway(entries, options, secrets) {
  const groups = new Map();
  for (const e of entries) {
    const key = JSON.stringify([e.label, e.host, e.model]);
    let group = groups.get(key);
    if (!group) {
      group = {
        label: e.label,
        sourceFile: e.sourceFile,
        customGatewayInputPerMTok: e.metrics.baseInputPerMTokUsd,
        runs: [],
        extraReceipts: [],
      };
      groups.set(key, group);
    } else if (
      group.customGatewayInputPerMTok === null &&
      e.metrics.baseInputPerMTokUsd !== null
    ) {
      group.customGatewayInputPerMTok = e.metrics.baseInputPerMTokUsd;
    }
    group.runs.push(...e._rawRuns);
    if (Array.isArray(e._extraReceipts) && e._extraReceipts.length > 0) {
      group.extraReceipts.push(...e._extraReceipts);
    }
  }

  return [...groups.values()].map((g, idx) =>
    normalizeSingleInput(
      {
        label: g.label,
        __sourceFile: g.sourceFile,
        __extraReceipts: g.extraReceipts,
        gatewayInputPerMTok: g.customGatewayInputPerMTok,
        runs: g.runs,
      },
      idx,
      options,
      secrets
    )
  );
}

function compareNullableAsc(a, b) {
  const aNull = a === null || a === undefined || !Number.isFinite(a);
  const bNull = b === null || b === undefined || !Number.isFinite(b);
  if (aNull && bNull) return 0;
  if (aNull) return 1;
  if (bNull) return -1;
  return a - b;
}

/**
 * Compare and rank multiple `--probe --json` reports across gateways.
 * Sort priority:
 *   1. Verdict tier (pass < warn < skimming)
 *   2. Realized cache hit rate (DESC)
 *   3. Real effective cost multiplier / USD per MTok (ASC)
 *   4. Warm Turn 2 TTFT (ASC)
 *   5. Latency drift (ASC)
 *   6. Ed25519 receipt verification status (verified < unverified < none < invalid)
 */
export function compareProbes(inputs, options = {}) {
  if (!Array.isArray(inputs)) {
    throw new Error('compareProbes expects an array of probe reports');
  }
  if (inputs.length > MAX_COMPARE_ENTRIES) {
    throw new Error(`compareProbes input exceeds maximum allowed entries (${MAX_COMPARE_ENTRIES})`);
  }

  const secrets = compileSecretSanitizer(
    Array.isArray(options.secrets) ? options.secrets : []
  );
  const ts = fmtAuditTimestamp(options.timestamp);

  if (inputs.length === 0) {
    return {
      mode: 'compare',
      schemaVersion: '1.0',
      timestamp: ts.iso,
      sortOrder: [
        'verdict',
        'cachePassThroughRatio_desc',
        'effectiveInputMultiplier_asc',
        'ttftTurn2Ms_asc',
        'latencyDriftMs_asc',
        'ed25519Verification_asc',
      ],
      summary: {
        totalGateways: 0,
        passCount: 0,
        warnCount: 0,
        skimmingCount: 0,
        verifiedCount: 0,
        invalidReceiptCount: 0,
        status: 'no_data',
        bestGateway: null,
        bestCacheHitRatio: null,
        bestEffectiveMultiplier: null,
        minTtftTurn2Ms: null,
      },
      entries: [],
    };
  }

  const internalOptions = {
    ...options,
    _parsedKeyCache: new Map(),
    _verifiedSigCache: new Map(),
  };
  let normalized = inputs.map((item, idx) =>
    normalizeSingleInput(item, idx, internalOptions, secrets, {
      skipAggregateDiscarded: Boolean(options.aggregate),
    })
  );

  if (options.aggregate) {
    normalized = aggregateByGateway(normalized, internalOptions, secrets);
  } else {
    disambiguateLabels(normalized);
  }

  // Strip internal raw run buffers before returning
  const entries = normalized.map(({ _rawRuns: _drop, _extraReceipts: _dropExtra, ...rest }) => rest);

  // Cohort fastest Turn 2 TTFT (prefer passing gateways as baseline if any exist)
  const passingTtft2 = entries
    .filter((e) => e.verdict === 'pass' && e.metrics.ttftTurn2Ms !== null)
    .map((e) => e.metrics.ttftTurn2Ms);
  const allTtft2 = entries
    .filter((e) => e.metrics.ttftTurn2Ms !== null)
    .map((e) => e.metrics.ttftTurn2Ms);
  const minTtftTurn2Ms =
    passingTtft2.length > 0
      ? arrayMin(passingTtft2)
      : allTtft2.length > 0
        ? arrayMin(allTtft2)
        : null;

  for (const e of entries) {
    if (e.metrics.ttftTurn2Ms !== null && minTtftTurn2Ms !== null) {
      e.metrics.cohortLatencyDriftMs = round2(Math.max(0, e.metrics.ttftTurn2Ms - minTtftTurn2Ms));
    }
  }

  entries.sort((a, b) => {
    const verdictCmp = VERDICT_RANK[a.verdict] - VERDICT_RANK[b.verdict];
    if (verdictCmp !== 0) return verdictCmp;

    const hitDiff = b.metrics.cachePassThroughRatio - a.metrics.cachePassThroughRatio;
    if (Math.abs(hitDiff) > 1e-6) return hitDiff;

    const multDiff = a.metrics.effectiveInputMultiplier - b.metrics.effectiveInputMultiplier;
    if (Math.abs(multDiff) > 1e-6) return multDiff;

    const costCmp = compareNullableAsc(
      a.metrics.effectiveCostPerMTokUsd,
      b.metrics.effectiveCostPerMTokUsd
    );
    if (costCmp !== 0) return costCmp;

    const ttftCmp = compareNullableAsc(a.metrics.ttftTurn2Ms, b.metrics.ttftTurn2Ms);
    if (ttftCmp !== 0) return ttftCmp;

    const driftCmp = compareNullableAsc(a.metrics.latencyDriftMs, b.metrics.latencyDriftMs);
    if (driftCmp !== 0) return driftCmp;

    const deltaCmp = compareNullableAsc(a.metrics.ttftDeltaMs, b.metrics.ttftDeltaMs);
    if (deltaCmp !== 0) return deltaCmp;

    const receiptCmp =
      RECEIPT_RANK[a.receiptVerification.status] - RECEIPT_RANK[b.receiptVerification.status];
    if (receiptCmp !== 0) return receiptCmp;

    const labelCmp = compareCodeUnits(a.label, b.label);
    if (labelCmp !== 0) return labelCmp;

    const hostCmp = compareCodeUnits(a.host, b.host);
    if (hostCmp !== 0) return hostCmp;

    const modelCmp = compareCodeUnits(a.model, b.model);
    if (modelCmp !== 0) return modelCmp;

    return a.inputIndex - b.inputIndex;
  });

  let passCount = 0;
  let warnCount = 0;
  let skimmingCount = 0;
  let verifiedCount = 0;
  let invalidReceiptCount = 0;

  entries.forEach((entry, idx) => {
    entry.rank = idx + 1;
    if (entry.verdict === 'pass') passCount += 1;
    else if (entry.verdict === 'warn') warnCount += 1;
    else if (entry.verdict === 'skimming') skimmingCount += 1;

    if (entry.receiptVerification.status === 'verified') verifiedCount += 1;
    else if (entry.receiptVerification.status === 'invalid') invalidReceiptCount += 1;
  });

  const status =
    skimmingCount > 0 || invalidReceiptCount > 0
      ? 'skimming'
      : warnCount > 0
        ? 'warn'
        : 'pass';

  const best = entries[0] || null;
  const bestCacheHitRatio = entries.reduce(
    (max, e) => Math.max(max, e.metrics.cachePassThroughRatio),
    0
  );
  const bestEffectiveMultiplier = entries.reduce(
    (min, e) => Math.min(min, e.metrics.effectiveInputMultiplier),
    Infinity
  );

  return {
    mode: 'compare',
    schemaVersion: '1.0',
    timestamp: ts.iso,
    sortOrder: [
      'verdict',
      'cachePassThroughRatio_desc',
      'effectiveInputMultiplier_asc',
      'ttftTurn2Ms_asc',
      'latencyDriftMs_asc',
      'ed25519Verification_asc',
    ],
    summary: {
      totalGateways: entries.length,
      passCount,
      warnCount,
      skimmingCount,
      verifiedCount,
      invalidReceiptCount,
      status,
      bestGateway: best ? best.label : null,
      bestCacheHitRatio: round4(bestCacheHitRatio),
      bestEffectiveMultiplier: Number.isFinite(bestEffectiveMultiplier)
        ? round4(bestEffectiveMultiplier)
        : null,
      minTtftTurn2Ms: minTtftTurn2Ms !== null ? round2(minTtftTurn2Ms) : null,
    },
    entries,
  };
}

const MD_CELL_ESCAPES = Object.freeze({
  '<': '&lt;',
  '>': '&gt;',
  '|': '\\|',
  '[': '\\[',
  ']': '\\]',
});
// eslint-disable-next-line no-control-regex
const MD_CELL_DIRTY_RE = /[\u0000-\u001F\u007F\u0085\u061C\u200E\u200F\u2028-\u202E\u2066-\u2069\uFFFE\uFFFF<>|[\]]|[^\S ]| {2,}|^ | $/;
// eslint-disable-next-line no-control-regex
const MD_CTRL_RE = /[\u0000-\u001F\u007F\u0085\u2028\u2029]+/g;
const MD_BIDI_RE = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069\uFFFE\uFFFF]/g;
const MD_META_RE = /[<>|[\]]/g;

function escapeMdCell(value, secrets = []) {
  const sanitized = sanitizeText(safeStr(value), secrets);
  if (!MD_CELL_DIRTY_RE.test(sanitized)) {
    return sanitized;
  }
  return sanitized
    .replace(MD_CTRL_RE, ' ')
    .replace(MD_BIDI_RE, '')
    .replace(MD_META_RE, (ch) => MD_CELL_ESCAPES[ch])
    .replace(/\s+/g, ' ')
    .trim();
}

function escapeMdInlineCode(value, secrets = []) {
  return escapeMdCell(value, secrets).replace(/`/g, "'");
}

// eslint-disable-next-line no-control-regex
const SHELL_STRIP_RE = /[\u0000-\u001F\u007F\u0085\u061C\u200E\u200F\u2028-\u202E\u2066-\u2069\uFFFE\uFFFF]+|`{3,}/g;

function shellQuote(value, secrets = []) {
  const cleaned = sanitizeText(safeStr(value), secrets)
    .replace(SHELL_STRIP_RE, '')
    .trim();
  return `'${cleaned.replace(/'/g, "'\\''")}'`;
}

function safeReproBaseUrl(endpoint, secrets = []) {
  const sanitized = sanitizeUrl(endpoint || '', secrets).replace(
    /\/v1\/(?:messages|responses)\/?$/,
    ''
  );
  try {
    const parsed = new URL(sanitized);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return 'https://api.example.com';
    }
    parsed.hash = '';
    return sanitizeUrl(parsed.toString(), secrets).replace(/\/$/, '');
  } catch {
    return 'https://api.example.com';
  }
}

function fmtMultiplierCompact(mult) {
  const n = finiteOr(mult, 1);
  if (!Number.isFinite(n) || n < 0) return 'n/a';
  if (n >= 1000) return `${n.toExponential(1)}x`;
  return `${n.toFixed(2)}x`;
}

function fmtSpeedupCompact(ratio) {
  if (ratio === null || ratio === undefined || !Number.isFinite(ratio) || ratio < 0) return null;
  if (ratio >= 1000) return `${ratio.toExponential(1)}x`;
  return `${ratio.toFixed(2)}x`;
}

function cleanSvgText(value, maxChars, secrets = []) {
  return cleanSingleLine(safeStr(value).replace(/https?:\/\//gi, ''), maxChars, secrets);
}

function fmtPct(ratio) {
  if (ratio === null || ratio === undefined || !Number.isFinite(ratio)) return 'n/a';
  return `${(ratio * 100).toFixed(1)}%`;
}

function fmtUsdShort(amount) {
  if (amount === null || amount === undefined || !Number.isFinite(amount)) return 'n/a';
  if (amount === 0) return '$0.00';
  if (Math.abs(amount) >= 1e9) return `$${amount.toExponential(1)}`;
  if (Math.abs(amount) < 0.01) return `$${amount.toFixed(4)}`;
  return `$${amount.toFixed(2)}`;
}

function fmtMs(ms) {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return 'n/a';
  if (Math.abs(ms) >= 1e9) return `${ms.toExponential(1)} ms`;
  return `${Math.round(ms)} ms`;
}

function fmtSignedMs(ms) {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return 'n/a';
  if (Math.abs(ms) >= 1e9) return `${ms > 0 ? '+' : ''}${ms.toExponential(1)} ms`;
  const rounded = Math.round(ms);
  return `${rounded > 0 ? '+' : ''}${rounded} ms`;
}

function fmtDriftLabel(metrics, runCount) {
  if (metrics.latencyDriftMs === null && metrics.ttftDeltaMs === null) return 'n/a';
  if (runCount > 1 && metrics.driftSource === 'cross_run_spread') {
    return `spread ${fmtMs(metrics.latencyDriftMs)}`;
  }
  if (metrics.ttftDeltaMs !== null) {
    if (metrics.latencyDriftMs > 0) {
      return `+${Math.round(metrics.latencyDriftMs)} ms (T2 slower)`;
    }
    return `${fmtMs(metrics.latencyDriftMs)} (${fmtSignedMs(metrics.ttftDeltaMs)})`;
  }
  return fmtMs(metrics.latencyDriftMs);
}

function fmtVerdictMd(verdict) {
  if (verdict === 'pass') return '**PASS**';
  if (verdict === 'warn') return 'WARN';
  return '**SKIMMING**';
}

function fmtReceiptMd(rv, secrets = []) {
  if (!rv || rv.status === 'none') return 'none';
  if (rv.status === 'verified') return `VERIFIED (\`${escapeMdInlineCode(rv.keyId, secrets)}\`)`;
  if (rv.status === 'invalid') {
    return `INVALID (${escapeMdCell(rv.reason || 'mismatch', secrets)})`;
  }
  return `unverified${rv.keyId ? ` (\`${escapeMdInlineCode(rv.keyId, secrets)}\`)` : ''}`;
}

/**
 * Format a multi-gateway compare report as reproducible GitHub-Flavored Markdown.
 */
export function formatCompareMarkdown(report, options = {}) {
  if (!report || report.mode !== 'compare') {
    throw new Error('formatCompareMarkdown requires a valid compare report');
  }
  const secrets = compileSecretSanitizer(
    Array.isArray(options.secrets) ? options.secrets : []
  );
  const title = escapeMdCell(
    options.title || 'Prompt-Cache Gateway Honesty Leaderboard',
    secrets
  );
  const ts = fmtAuditTimestamp(report.timestamp);
  const s = report.summary || {};
  const totalGateways = toSafeNonNegInt(s.totalGateways, 0);
  const passCount = toSafeNonNegInt(s.passCount, 0);
  const warnCount = toSafeNonNegInt(s.warnCount, 0);
  const skimmingCount = toSafeNonNegInt(s.skimmingCount, 0);
  const verifiedCount = toSafeNonNegInt(s.verifiedCount, 0);

  const lines = [];
  lines.push(`# ${title}`);
  lines.push('');
  lines.push(
    `Audited: \`${ts.display}\` | Gateways: **${totalGateways}** (**${passCount} PASS** \u00B7 **${warnCount} WARN** \u00B7 **${skimmingCount} SKIMMING** \u00B7 ${verifiedCount} Ed25519 verified)`
  );
  lines.push('');

  const rawEntries = Array.isArray(report.entries)
    ? report.entries.filter((item) => isPlainObject(item))
    : [];
  if (rawEntries.length === 0) {
    lines.push('No gateway probe results provided.');
    lines.push('');
    return `${lines.join('\n')}\n`;
  }

  lines.push(
    'Ranking order: Verdict (`PASS` > `WARN` > `SKIMMING`) -> Cache Hit Rate (desc) -> Real Effective Cost Multiplier (asc) -> Warm Turn 2 TTFT (asc) -> Latency Drift (asc) -> Ed25519 Receipt Status.'
  );
  lines.push('');
  lines.push(
    '| Rank | Gateway | Verdict | Model | Cache Hit | Real Cost | TTFT (T1 -> T2) | Latency Drift | Ed25519 Receipt |'
  );
  lines.push('| ---: | --- | --- | --- | ---: | --- | --- | --- | --- |');

  for (let i = 0; i < rawEntries.length; i++) {
    const e = rawEntries[i];
    const safeRank = toSafePositiveInt(e.rank, i + 1);
    const m = isPlainObject(e.metrics) ? e.metrics : {};
    const multStr = fmtMultiplierCompact(m.effectiveInputMultiplier);
    const costParts = [multStr];
    if (m.effectiveCostPerMTokUsd !== null && m.effectiveCostPerMTokUsd !== undefined) {
      costParts.push(`${fmtUsdShort(m.effectiveCostPerMTokUsd)}/1M`);
    } else {
      costParts.push(`${fmtPct(m.effectiveDiscountRatio)} off`);
    }
    const speedupStr = fmtSpeedupCompact(m.ttftSpeedupRatio);
    const ttftStr =
      m.ttftTurn1Ms !== null && m.ttftTurn1Ms !== undefined && m.ttftTurn2Ms !== null && m.ttftTurn2Ms !== undefined
        ? `${fmtMs(m.ttftTurn1Ms)} -> ${fmtMs(m.ttftTurn2Ms)}${speedupStr ? ` (${speedupStr})` : ''}`
        : fmtMs(m.ttftTurn2Ms);
    const driftStr = fmtDriftLabel(m, toSafePositiveInt(e.runCount, 1));

    lines.push(
      `| #${safeRank} | ${escapeMdCell(e.label, secrets)} | ${fmtVerdictMd(e.verdict)} | \`${escapeMdInlineCode(e.model, secrets)}\` | ${fmtPct(m.cachePassThroughRatio)} | ${escapeMdCell(costParts.join(' \u00B7 '), secrets)} | ${escapeMdCell(ttftStr, secrets)} | ${escapeMdCell(driftStr, secrets)} | ${fmtReceiptMd(e.receiptVerification, secrets)} |`
    );
  }

  const flagged = rawEntries.filter(
    (e) => e.verdict !== 'pass' || e.receiptVerification?.status === 'invalid'
  );
  if (flagged.length > 0) {
    lines.push('');
    lines.push('## Flagged Findings (`WARN` / `SKIMMING` / Invalid Receipts)');
    lines.push('');
    for (let i = 0; i < flagged.length; i++) {
      const e = flagged[i];
      const safeRank = toSafePositiveInt(e.rank, i + 1);
      const safeVerdict = escapeMdCell(String(e.verdict || 'unknown').toUpperCase(), secrets);
      const reasonList = Array.isArray(e.reasons) && e.reasons.length ? e.reasons.join(', ') : 'n/a';
      const receiptNote =
        e.receiptVerification?.status === 'invalid'
          ? ` | receipt: INVALID (${e.receiptVerification.reason || 'mismatch'})`
          : '';
      lines.push(
        `- **#${safeRank} ${escapeMdCell(e.label, secrets)} [${safeVerdict}]**: ${escapeMdCell(e.verdictSummary || reasonList, secrets)} (signals: \`${escapeMdInlineCode(reasonList, secrets)}\`${escapeMdCell(receiptNote, secrets)})`
      );
    }
  }

  lines.push('');
  lines.push('## Reproduce Locally');
  lines.push('');
  lines.push('```bash');
  for (const e of rawEntries) {
    const baseUrl = safeReproBaseUrl(e.endpoint, secrets);
    const rawProvider = safeStr(e.provider);
    const providerArg = /^(?:anthropic|openai)$/i.test(rawProvider)
      ? rawProvider.toLowerCase()
      : shellQuote(rawProvider || 'anthropic', secrets);
    lines.push(
      `npx prompt-cache-audit --probe --provider ${providerArg} --base-url ${shellQuote(baseUrl, secrets)} --model ${shellQuote(e.model, secrets)} --strict --json`
    );
  }
  lines.push('```');

  return `${lines.join('\n')}\n`;
}

function fmtUsdSvg(amount) {
  if (amount === null || amount === undefined || !Number.isFinite(amount)) return 'n/a';
  if (amount === 0) return '$0.00/M';
  if (Math.abs(amount) >= 1e9) return `$${amount.toExponential(1)}/M`;
  if (Math.abs(amount) < 0.01) return `$${amount.toFixed(4)}/M`;
  if (Math.abs(amount) < 100) return `$${amount.toFixed(2)}/M`;
  return `$${amount.toFixed(0)}/M`;
}

function renderSmallShield(x, y, color) {
  return [
    `<path d="M ${x + 5} ${y} L ${x + 10} ${y + 2} L ${x + 10} ${y + 6.2} C ${x + 10} ${y + 9} ${x + 7.8} ${y + 11.1} ${x + 5} ${y + 12} C ${x + 2.2} ${y + 11.1} ${x} ${y + 9} ${x} ${y + 6.2} L ${x} ${y + 2} Z" fill="none" stroke="${color}" stroke-width="1.35" stroke-linejoin="round"/>`,
    `<path d="M ${x + 2.8} ${y + 6} L ${x + 4.4} ${y + 7.6} L ${x + 7.4} ${y + 4.3}" fill="none" stroke="${color}" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/>`,
  ].join('');
}

/**
 * Render a high-contrast 16:9 (1280x720) dark/light SVG leaderboard share card
 * with strict XML escaping, secret redaction, and zero external resources.
 */
export function renderCompareCard(report, options = {}) {
  if (!report || report.mode !== 'compare') {
    throw new Error('renderCompareCard requires a valid compare report');
  }

  const themeName = normalizeCardTheme(options.theme);
  const palette = CARD_THEMES[themeName];
  const secrets = compileSecretSanitizer(
    Array.isArray(options.secrets) ? options.secrets : []
  );
  const idPrefix = `ca-cmp-${themeName}`;

  const s = isPlainObject(report.summary) ? report.summary : {};
  const entries = Array.isArray(report.entries)
    ? report.entries.filter((item) => isPlainObject(item))
    : [];
  const ts = fmtAuditTimestamp(report.timestamp);
  const passCount = toSafeNonNegInt(s.passCount, 0);
  const warnCount = toSafeNonNegInt(s.warnCount, 0);
  const skimmingCount = toSafeNonNegInt(s.skimmingCount, 0);
  const verifiedCount = toSafeNonNegInt(s.verifiedCount, 0);

  const title = cleanSvgText(
    options.title || 'CACHEAUDIT · GATEWAY LEADERBOARD',
    42,
    secrets
  );
  const defaultSubtitle =
    entries.length > 0
      ? `${entries.length} gateway${entries.length === 1 ? '' : 's'} · ranked by cache hit, real cost, TTFT, drift & Ed25519`
      : '0 gateways · pass --probe --json files to generate leaderboard';
  const subtitle = cleanSvgText(options.label || defaultSubtitle, 76, secrets);

  const skimRowBg = themeName === 'dark' ? '#310B1B' : '#FFE8EC';
  const skimRowBorder = themeName === 'dark' ? '#F43F5E' : '#E11D48';
  const warnRowBg = themeName === 'dark' ? '#251B0B' : '#FFF7E0';
  const warnRowBorder = themeName === 'dark' ? '#D97706' : '#F59E0B';
  const passRowBgEven = themeName === 'dark' ? '#101B30' : '#FFFFFF';
  const passRowBgOdd = themeName === 'dark' ? '#0C1526' : '#F8FAFC';

  const summaryPills = [
    {
      text: `${passCount} PASS`,
      tone: passCount > 0 ? palette.tones.good : palette.tones.neutral,
    },
    {
      text: `${warnCount} WARN`,
      tone: warnCount > 0 ? palette.tones.warn : palette.tones.neutral,
    },
    {
      text: `${skimmingCount} SKIM`,
      tone: skimmingCount > 0 ? palette.tones.bad : palette.tones.neutral,
    },
  ];

  // Position top-right verdict summary pills right-to-left
  let cursorX = 1244;
  const headerPillsSvg = [...summaryPills]
    .reverse()
    .map((pill) => {
      const w = Math.max(82, Math.round(32 + pill.text.length * 7.6));
      cursorX -= w;
      const x = cursorX;
      cursorX -= 10;
      return [
        `    <g>`,
        `      <rect x="${x}" y="38" width="${w}" height="28" rx="14" fill="${pill.tone.bg}" stroke="${pill.tone.border}" stroke-width="1.2"/>`,
        `      <circle cx="${x + 14}" cy="52" r="3.4" fill="${pill.tone.dot}"/>`,
        `      <text x="${x + 24}" y="56" fill="${pill.tone.text}" font-family="${FONT_MONO}" font-size="11" font-weight="700" letter-spacing="0.05em">${escapeXml(pill.text)}</text>`,
        `    </g>`,
      ].join('\n');
    })
    .reverse()
    .join('\n');

  const bestEntry = entries[0] || null;
  const topHitEntry =
    entries.find((e) => e.metrics?.cachePassThroughRatio === s.bestCacheHitRatio) || bestEntry;
  const bestHitText =
    topHitEntry !== null ? fmtPct(s.bestCacheHitRatio) : 'n/a';
  const bestHitSub =
    topHitEntry !== null ? cleanSvgText(topHitEntry.label, 28, secrets) : 'no data';

  const bestMult = s.bestEffectiveMultiplier;
  const bestMultText =
    bestMult !== null && Number.isFinite(bestMult) ? fmtMultiplierCompact(bestMult) : 'n/a';
  const bestMultSub =
    bestMult !== null && Number.isFinite(bestMult) && bestMult <= 1000
      ? `${((1 - bestMult) * 100).toFixed(1)}% max input cut`
      : 'no data';

  const fastestTtftText =
    s.minTtftTurn2Ms !== null && Number.isFinite(s.minTtftTurn2Ms)
      ? fmtMs(s.minTtftTurn2Ms)
      : 'n/a';
  const fastestEntry = entries.find(
    (e) => e.metrics?.ttftTurn2Ms !== null && e.metrics?.ttftTurn2Ms === s.minTtftTurn2Ms
  );
  const fastestSpeedup = fmtSpeedupCompact(fastestEntry?.metrics?.ttftSpeedupRatio);
  const fastestSub = fastestEntry
    ? `${cleanSvgText(fastestEntry.label, Math.max(12, 26 - (fastestSpeedup ? fastestSpeedup.length + 3 : 0)), secrets)}${fastestSpeedup ? ` · ${fastestSpeedup}` : ''}`
    : 'awaiting timing';

  const breakdownText = `${passCount}P / ${warnCount}W / ${skimmingCount}S`;
  const breakdownSub = `${verifiedCount} verified`;

  const kpiCards = [
    {
      x: 36,
      label: 'TOP CACHE PASS-THROUGH',
      val: bestHitText,
      sub: bestHitSub,
      color: bestEntry ? palette.tones.good.text : palette.textMuted,
    },
    {
      x: 342,
      label: 'BEST COST MULTIPLIER',
      val: bestMultText,
      sub: bestMultSub,
      color: palette.segRead,
    },
    {
      x: 648,
      label: 'FASTEST WARM TTFT',
      val: fastestTtftText,
      sub: fastestSub,
      color: palette.textPrimary,
    },
    {
      x: 954,
      label: 'GATEWAY AUDIT SUMMARY',
      val: breakdownText,
      sub: breakdownSub,
      color: skimmingCount > 0 ? palette.tones.bad.text : palette.textPrimary,
    },
  ];

  const kpiSvg = kpiCards
    .map((k) =>
      [
        `    <rect x="${k.x}" y="108" width="290" height="58" rx="10" fill="${palette.panelBg}" stroke="${palette.panelBorder}" stroke-width="1.2"/>`,
        `    <text x="${k.x + 16}" y="126" fill="${palette.textMuted}" font-family="${FONT_MONO}" font-size="9.8" font-weight="600" letter-spacing="0.08em">${escapeXml(k.label)}</text>`,
        `    <text x="${k.x + 16}" y="151" fill="${k.color}" font-family="${FONT_MONO}" font-size="18.5" font-weight="700">${escapeXml(k.val)}</text>`,
        `    <text x="${k.x + 274}" y="151" fill="${palette.textSecondary}" font-family="${FONT_MONO}" font-size="10.5" text-anchor="end">${escapeXml(k.sub)}</text>`,
      ].join('\n')
    )
    .join('\n');

  const maxVisibleRows = entries.length <= 8 ? entries.length : 7;
  const visibleEntries = entries.slice(0, maxVisibleRows);
  const hiddenCount = Math.max(0, entries.length - maxVisibleRows);
  const rowAreaTop = 224;
  const rowAreaHeight = hiddenCount > 0 ? 404 : 426;
  const gap = visibleEntries.length <= 6 ? 5 : 4;
  const rowH =
    visibleEntries.length > 0
      ? Math.min(
          67,
          Math.floor((rowAreaHeight - gap * Math.max(0, visibleEntries.length - 1)) / visibleEntries.length)
        )
      : 66;
  const compact = rowH < 56;

  const rowsSvg =
    visibleEntries.length === 0
      ? [
          `    <rect x="52" y="256" width="1176" height="110" rx="10" fill="${passRowBgOdd}" stroke="${palette.panelBorder}" stroke-dasharray="4 4"/>`,
          `    <text x="640" y="304" fill="${palette.textPrimary}" font-family="${FONT_MONO}" font-size="15" font-weight="700" text-anchor="middle">NO DATA · 0 GATEWAYS COMPARED</text>`,
          `    <text x="640" y="328" fill="${palette.textSecondary}" font-family="${FONT_MONO}" font-size="11.5" text-anchor="middle">Pass --probe --json files with --compare to render the 16:9 honesty leaderboard.</text>`,
        ].join('\n')
      : visibleEntries
          .map((entry, idx) => {
            const safeRank = toSafePositiveInt(entry.rank, idx + 1);
            const safeRunCount = toSafePositiveInt(entry.runCount, 1);
            const ry = rowAreaTop + idx * (rowH + gap);
            const midY = ry + rowH / 2;
            const mainY = compact ? midY + 4 : midY - 2;
            const subY = midY + 15;
            const m = isPlainObject(entry.metrics) ? entry.metrics : {};

            let rowBg = idx % 2 === 0 ? passRowBgEven : passRowBgOdd;
            let rowBorder = palette.panelBorder;
            let accentStrip = safeRank === 1 ? palette.tones.good.dot : null;
            let verdictTone = palette.tones.good;
            let verdictText = 'PASS';
            let barFill = `url(#${idPrefix}-accent)`;

            if (entry.verdict === 'skimming') {
              rowBg = skimRowBg;
              rowBorder = skimRowBorder;
              accentStrip = skimRowBorder;
              verdictTone = palette.tones.bad;
              verdictText = 'SKIMMING';
              barFill = palette.tones.bad.dot;
            } else if (entry.verdict === 'warn') {
              rowBg = warnRowBg;
              rowBorder = warnRowBorder;
              accentStrip = warnRowBorder;
              verdictTone = palette.tones.warn;
              verdictText = 'WARN';
              barFill = palette.tones.warn.dot;
            }

            const barW = 92;
            const hitFillW = Number((clamp01(m.cachePassThroughRatio) * barW).toFixed(2));
            const barY = compact ? midY - 3 : midY - 6;

            const safeLabel = safeStr(entry.label) || `gateway-${safeRank}`;
            const safeModel = safeStr(entry.model) || 'unknown';
            const safeHost = safeStr(entry.host);
            const gwText = cleanSvgText(safeLabel, 26, secrets);
            const gwSub = cleanSvgText(
              `${safeModel}${safeHost && safeHost !== safeLabel ? ` \u00B7 ${safeHost}` : ''}`,
              39,
              secrets
            );

            const multText = fmtMultiplierCompact(m.effectiveInputMultiplier);
            const costSub =
              m.effectiveCostPerMTokUsd !== null && m.effectiveCostPerMTokUsd !== undefined
                ? fmtUsdSvg(m.effectiveCostPerMTokUsd)
                : `${fmtPct(m.effectiveDiscountRatio)} off`;

            const ttftText = fmtMs(m.ttftTurn2Ms);
            const rowSpeedup = fmtSpeedupCompact(m.ttftSpeedupRatio);
            const ttftSub =
              rowSpeedup !== null
                ? `${rowSpeedup} vs T1`
                : m.ttftTurn1Ms !== null && m.ttftTurn1Ms !== undefined
                  ? `T1 ${fmtMs(m.ttftTurn1Ms)}`
                  : 'latency';

            const driftText =
              m.latencyDriftMs !== null && m.latencyDriftMs !== undefined ? fmtMs(m.latencyDriftMs) : 'n/a';
            const driftSub =
              safeRunCount > 1 && m.driftSource === 'cross_run_spread'
                ? `${safeRunCount} runs`
                : m.ttftDeltaMs !== null && m.ttftDeltaMs !== undefined
                  ? `T2-T1 ${fmtSignedMs(m.ttftDeltaMs)}`
                  : 'single run';

            const rv = isPlainObject(entry.receiptVerification)
              ? entry.receiptVerification
              : { status: 'none' };
            let rvTone = palette.tones.neutral;
            let rvText = 'NO RECEIPT';
            let rvSub = '';
            if (rv.status === 'verified') {
              rvTone = palette.tones.good;
              rvText = 'VERIFIED';
              rvSub = rv.keyId ? `kid:${cleanSvgText(rv.keyId, 8, secrets)}` : 'Ed25519';
            } else if (rv.status === 'invalid') {
              rvTone = palette.tones.bad;
              rvText = 'SIG INVALID';
              rvSub = cleanSvgText(rv.reason || 'invalid', 14, secrets);
            } else if (rv.status === 'unverified') {
              rvTone = palette.tones.warn;
              rvText = 'UNVERIFIED';
              rvSub = rv.keyId ? `kid:${cleanSvgText(rv.keyId, 8, secrets)}` : 'no pubkey';
            }

            const rankColor =
              entry.verdict === 'skimming'
                ? palette.tones.bad.text
                : safeRank === 1
                  ? palette.tones.good.text
                  : palette.textPrimary;

            const pillY = midY - 12;

            return [
              `    <g data-verdict="${escapeXml(entry.verdict)}">`,
              `      <rect x="52" y="${ry}" width="1176" height="${rowH}" rx="8" fill="${rowBg}" stroke="${rowBorder}" stroke-width="${entry.verdict === 'skimming' ? '1.3' : '1'}"/>`,
              accentStrip
                ? `      <rect x="52" y="${ry + 6}" width="4" height="${rowH - 12}" rx="2" fill="${accentStrip}"/>`
                : '',
              `      <text x="76" y="${midY + 5}" fill="${rankColor}" font-family="${FONT_MONO}" font-size="14" font-weight="700" text-anchor="middle">#${escapeXml(String(safeRank))}</text>`,
              `      <text x="114" y="${mainY}" fill="${entry.verdict === 'skimming' ? palette.tones.bad.text : palette.textPrimary}" font-family="${FONT_SANS}" font-size="13.5" font-weight="700">${escapeXml(gwText)}</text>`,
              !compact
                ? `      <text x="114" y="${subY}" fill="${palette.textSecondary}" font-family="${FONT_MONO}" font-size="10.5">${escapeXml(gwSub)}</text>`
                : '',
              `      <rect x="384" y="${pillY}" width="96" height="24" rx="12" fill="${verdictTone.bg}" stroke="${verdictTone.border}" stroke-width="1.1"/>`,
              `      <circle cx="397" cy="${midY}" r="3" fill="${verdictTone.dot}"/>`,
              `      <text x="406" y="${midY + 3.8}" fill="${verdictTone.text}" font-family="${FONT_MONO}" font-size="10.5" font-weight="700" letter-spacing="0.04em">${verdictText}</text>`,
              `      <rect x="504" y="${barY}" width="${barW}" height="6" rx="3" fill="${palette.trackBg}"/>`,
              hitFillW > 0
                ? `      <rect x="504" y="${barY}" width="${hitFillW}" height="6" rx="3" fill="${barFill}"/>`
                : '',
              `      <text x="606" y="${midY + 4}" fill="${entry.verdict === 'skimming' ? palette.tones.bad.text : palette.textPrimary}" font-family="${FONT_MONO}" font-size="13" font-weight="700">${escapeXml(fmtPct(m.cachePassThroughRatio))}</text>`,
              `      <text x="698" y="${mainY}" fill="${entry.verdict === 'skimming' ? palette.tones.bad.text : palette.textPrimary}" font-family="${FONT_MONO}" font-size="13" font-weight="700">${escapeXml(multText)}</text>`,
              !compact
                ? `      <text x="698" y="${subY}" fill="${palette.textSecondary}" font-family="${FONT_MONO}" font-size="10.5">${escapeXml(costSub)}</text>`
                : '',
              `      <text x="826" y="${mainY}" fill="${palette.textPrimary}" font-family="${FONT_MONO}" font-size="13" font-weight="700">${escapeXml(ttftText)}</text>`,
              !compact
                ? `      <text x="826" y="${subY}" fill="${palette.textSecondary}" font-family="${FONT_MONO}" font-size="10.5">${escapeXml(ttftSub)}</text>`
                : '',
              `      <text x="946" y="${mainY}" fill="${m.latencyDriftMs > 0 ? palette.tones.warn.text : palette.textPrimary}" font-family="${FONT_MONO}" font-size="13" font-weight="700">${escapeXml(driftText)}</text>`,
              !compact
                ? `      <text x="946" y="${subY}" fill="${palette.textSecondary}" font-family="${FONT_MONO}" font-size="10.5">${escapeXml(driftSub)}</text>`
                : '',
              `      <rect x="1076" y="${pillY}" width="136" height="24" rx="12" fill="${rvTone.bg}" stroke="${rvTone.border}" stroke-width="1.1"/>`,
              rv.status === 'verified'
                ? `      ${renderSmallShield(1088, midY - 6, rvTone.text)}`
                : `      <circle cx="1091" cy="${midY}" r="3" fill="${rvTone.dot}"/>`,
              `      <text x="1104" y="${midY + 3.8}" fill="${rvTone.text}" font-family="${FONT_MONO}" font-size="10.2" font-weight="700" letter-spacing="0.03em">${escapeXml(rvText)}</text>`,
              !compact && rvSub
                ? `      <text x="1144" y="${midY + 22}" fill="${palette.textMuted}" font-family="${FONT_MONO}" font-size="9.5" text-anchor="middle">${escapeXml(rvSub)}</text>`
                : '',
              `    </g>`,
            ]
              .filter(Boolean)
              .join('\n');
          })
          .join('\n');

  const overflowNoteSvg =
    hiddenCount > 0
      ? `    <text x="1228" y="652" fill="${palette.textMuted}" font-family="${FONT_MONO}" font-size="10.5" text-anchor="end">+${hiddenCount} more gateway${hiddenCount === 1 ? '' : 's'} in --json / Markdown output</text>`
      : '';

  const ariaLabel = cleanSvgText(
    `${title}: ${entries.length} gateways (${passCount} PASS, ${warnCount} WARN, ${skimmingCount} SKIMMING), top ${bestHitText}, Audited ${ts.display}`,
    240,
    secrets
  );
  const descText = cleanSvgText(
    `Generated by prompt-cache-audit compare mode at ${ts.iso}. Zero runtime dependencies, secrets redacted.`,
    240,
    secrets
  );

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="${CARD_WIDTH}" height="${CARD_HEIGHT}" viewBox="0 0 ${CARD_WIDTH} ${CARD_HEIGHT}" role="img" aria-label="${escapeXml(ariaLabel)}" data-theme="${themeName}" data-mode="compare" data-count="${entries.length}">
  <title>${escapeXml(title)}</title>
  <desc>${escapeXml(descText)}</desc>
  <defs>
    <linearGradient id="${idPrefix}-bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="${palette.bgStart}"/>
      <stop offset="100%" stop-color="${palette.bgEnd}"/>
    </linearGradient>
    <linearGradient id="${idPrefix}-accent" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="${palette.accentStart}"/>
      <stop offset="100%" stop-color="${palette.accentEnd}"/>
    </linearGradient>
    <pattern id="${idPrefix}-grid" width="28" height="28" patternUnits="userSpaceOnUse">
      <path d="M 28 0 L 0 0 0 28" fill="none" stroke="${palette.gridStroke}" stroke-opacity="${palette.gridOpacity}" stroke-width="0.75"/>
    </pattern>
    <clipPath id="${idPrefix}-card-clip">
      <rect x="0" y="0" width="${CARD_WIDTH}" height="${CARD_HEIGHT}" rx="20"/>
    </clipPath>
  </defs>

  <!-- Card Background & Cyber Grid -->
  <g clip-path="url(#${idPrefix}-card-clip)">
    <rect x="0" y="0" width="${CARD_WIDTH}" height="${CARD_HEIGHT}" fill="url(#${idPrefix}-bg)"/>
    <rect x="0" y="0" width="${CARD_WIDTH}" height="${CARD_HEIGHT}" fill="url(#${idPrefix}-grid)"/>
    <rect x="0" y="0" width="${CARD_WIDTH}" height="4" fill="url(#${idPrefix}-accent)"/>
  </g>
  <rect x="0.75" y="0.75" width="${CARD_WIDTH - 1.5}" height="${CARD_HEIGHT - 1.5}" rx="19.25" fill="none" stroke="${palette.border}" stroke-width="1.5"/>

  <!-- Corner Cyber-Audit Reticles -->
  <g stroke="${palette.reticle}" stroke-opacity="0.45" stroke-width="1.25" fill="none">
    <path d="M 16 28 L 16 16 L 28 16"/>
    <path d="M ${CARD_WIDTH - 28} 16 L ${CARD_WIDTH - 16} 16 L ${CARD_WIDTH - 16} 28"/>
    <path d="M 16 ${CARD_HEIGHT - 28} L 16 ${CARD_HEIGHT - 16} L 28 ${CARD_HEIGHT - 16}"/>
    <path d="M ${CARD_WIDTH - 28} ${CARD_HEIGHT - 16} L ${CARD_WIDTH - 16} ${CARD_HEIGHT - 16} L ${CARD_WIDTH - 16} ${CARD_HEIGHT - 28}"/>
  </g>

  <!-- Header -->
  <g>
    <rect x="36" y="34" width="34" height="34" rx="9" fill="${palette.emblemBg}" stroke="${palette.emblemBorder}" stroke-width="1.2"/>
    <path d="M 53 41.8 L 61 45 L 61 51.4 C 61 56 57.6 59.3 53 61 C 48.4 59.3 45 56 45 51.4 L 45 45 Z" fill="none" stroke="${palette.emblemStroke}" stroke-width="1.6" stroke-linejoin="round"/>
    <path d="M 49.5 51.2 L 52 53.7 L 56.8 48.5" fill="none" stroke="${palette.accentEnd}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>

    <text x="84" y="50" fill="${palette.textPrimary}" font-family="${FONT_SANS}" font-size="18" font-weight="700" letter-spacing="0.03em">${escapeXml(title)}</text>
    <text x="84" y="70" fill="${palette.textSecondary}" font-family="${FONT_MONO}" font-size="11.5">${escapeXml(subtitle)}</text>

${headerPillsSvg}
  </g>

  <line x1="36" y1="92" x2="1244" y2="92" stroke="${palette.divider}" stroke-width="1"/>

  <!-- Summary KPI Row -->
  <g>
${kpiSvg}
  </g>

  <!-- Leaderboard Table Panel -->
  <g>
    <rect x="36" y="178" width="1208" height="486" rx="12" fill="${palette.panelBg}" stroke="${palette.panelBorder}" stroke-width="1.2"/>
    <text x="76" y="204" fill="${palette.textMuted}" font-family="${FONT_MONO}" font-size="10" font-weight="600" letter-spacing="0.08em" text-anchor="middle">RANK</text>
    <text x="114" y="204" fill="${palette.textMuted}" font-family="${FONT_MONO}" font-size="10" font-weight="600" letter-spacing="0.08em">GATEWAY / MODEL</text>
    <text x="384" y="204" fill="${palette.textMuted}" font-family="${FONT_MONO}" font-size="10" font-weight="600" letter-spacing="0.08em">VERDICT</text>
    <text x="504" y="204" fill="${palette.textMuted}" font-family="${FONT_MONO}" font-size="10" font-weight="600" letter-spacing="0.08em">CACHE HIT</text>
    <text x="698" y="204" fill="${palette.textMuted}" font-family="${FONT_MONO}" font-size="10" font-weight="600" letter-spacing="0.08em">REAL COST</text>
    <text x="826" y="204" fill="${palette.textMuted}" font-family="${FONT_MONO}" font-size="10" font-weight="600" letter-spacing="0.08em">TTFT (T2)</text>
    <text x="946" y="204" fill="${palette.textMuted}" font-family="${FONT_MONO}" font-size="10" font-weight="600" letter-spacing="0.08em">DRIFT</text>
    <text x="1076" y="204" fill="${palette.textMuted}" font-family="${FONT_MONO}" font-size="10" font-weight="600" letter-spacing="0.08em">ED25519 RECEIPT</text>
    <line x1="52" y1="215" x2="1228" y2="215" stroke="${palette.divider}" stroke-width="1"/>

${rowsSvg}
${overflowNoteSvg}
  </g>

  <!-- Footer -->
  <line x1="36" y1="678" x2="1244" y2="678" stroke="${palette.divider}" stroke-width="1"/>
  <text x="36" y="701" fill="${palette.textMuted}" font-family="${FONT_MONO}" font-size="11">npx prompt-cache-audit --compare · zero runtime deps · secrets redacted</text>
  <text x="1244" y="701" fill="${palette.textMuted}" font-family="${FONT_MONO}" font-size="11" text-anchor="end">AUDITED ${escapeXml(ts.display)}</text>
</svg>
`;
}
