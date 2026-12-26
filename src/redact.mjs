import { createHash } from 'node:crypto';

const GENERIC_KEY_TRIGGER_RE =
  /authorization|api[_-]?key|sk-|bearer|basic|gh[pousr]_|AKIA|eyJ|PRIVATE KEY/i;

const PEM_PRIVATE_KEY_RE = new RegExp(
  '-{5}BEGIN [A-Z0-9 ]*PRIVATE KEY-{5}[\\s\\S]*?-{5}END [A-Z0-9 ]*PRIVATE KEY-{5}',
  'gi'
);

const GENERIC_KEY_RULES = [
  {
    re: PEM_PRIVATE_KEY_RE,
    replace: '[REDACTED]',
  },
  {
    re: /(authorization["']?\s*[:=]\s*["']?\s*(?:bearer|basic)\s+)[^\s"',;&}]+/gi,
    replace: '$1[REDACTED]',
  },
  {
    re: /(x-api-key["']?\s*[:=]\s*["']?)[^\s"',;&}]+/gi,
    replace: '$1[REDACTED]',
  },
  {
    re: /(api[_-]?key["']?\s*[:=]\s*["']?)[^\s"',;&}]+/gi,
    replace: '$1[REDACTED]',
  },
  {
    re: /(?<![A-Za-z0-9-])sk-[A-Za-z0-9_-]{8,}\b/g,
    replace: '[REDACTED]',
  },
  {
    re: /(?<![A-Za-z0-9-])gh[pousr]_[A-Za-z0-9]{20,}\b/g,
    replace: '[REDACTED]',
  },
  {
    re: /(?<![A-Za-z0-9-])AKIA[0-9A-Z]{16}\b/g,
    replace: '[REDACTED]',
  },
  {
    re: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    replace: '[REDACTED]',
  },
  {
    re: /\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=-]{12,}/gi,
    replace: '$1$2[REDACTED]',
  },
];

const EMPTY_SECRET_PLAN = Object.freeze({
  __secretPlan: true,
  variants: Object.freeze([]),
  quickRe: null,
});

const HTML_SAFE_JSON_MAP = Object.freeze({
  '<': '\\u003c',
  '>': '\\u003e',
  '&': '\\u0026',
});

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function encodeRfc3986(value) {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

function buildSecretVariants(secret) {
  const variants = new Set([secret]);
  const add = (candidate) => {
    if (typeof candidate === 'string' && candidate.length >= 4) {
      variants.add(candidate);
    }
  };

  // URL percent-encoding variants (standard, RFC 3986, lowercase hex, form-urlencoded)
  const uriEnc = encodeURIComponent(secret);
  add(uriEnc);
  add(uriEnc.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()));
  const rfcEnc = encodeRfc3986(secret);
  add(rfcEnc);
  add(rfcEnc.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()));
  const formEnc = new URLSearchParams({ k: secret }).toString().slice(2);
  add(formEnc);

  // JSON string escaping variants (standard, escaped forward slash, Go/HTML-safe \u00xx)
  const jsonEsc = JSON.stringify(secret).slice(1, -1);
  add(jsonEsc);
  const jsonSlashEsc = jsonEsc.replace(/\//g, '\\/');
  add(jsonSlashEsc);
  const htmlSafeEsc = jsonEsc.replace(/[<>&]/g, (ch) => HTML_SAFE_JSON_MAP[ch]);
  add(htmlSafeEsc);
  add(htmlSafeEsc.replace(/\//g, '\\/'));

  // Base64 / Base64url encodings for secrets long enough to avoid false positives
  if (secret.length >= 6) {
    const buf = Buffer.from(secret, 'utf8');
    const b64 = buf.toString('base64');
    add(b64);
    add(b64.replace(/=+$/, ''));
    add(buf.toString('base64url'));
  }

  return [...variants].sort((a, b) => b.length - a.length);
}

function hasOverlapWithHigherPriority(variants) {
  for (let i = 0; i < variants.length; i++) {
    const v = variants[i];
    if (v.includes('[') || v.includes(']') || '[REDACTED]'.includes(v)) {
      return true;
    }
  }
  for (let j = 1; j < variants.length; j++) {
    const lower = variants[j];
    const lowerLen = lower.length;
    for (let i = 0; i < j; i++) {
      const higher = variants[i];
      if (lower.includes(higher)) {
        return true;
      }
      const firstCode = higher.charCodeAt(0);
      const maxOverlap = Math.min(lowerLen, higher.length) - 1;
      for (let k = 1; k <= maxOverlap; k++) {
        const start = lowerLen - k;
        if (lower.charCodeAt(start) !== firstCode) continue;
        let match = true;
        for (let m = 1; m < k; m++) {
          if (lower.charCodeAt(start + m) !== higher.charCodeAt(m)) {
            match = false;
            break;
          }
        }
        if (match) {
          return true;
        }
      }
    }
  }
  return false;
}

function buildPlanRegexes(orderedVariants, buildRegex) {
  let quickRe = null;
  let singlePassRe = null;
  if (buildRegex && orderedVariants.length >= 1) {
    let totalLen = 0;
    for (let i = 0; i < orderedVariants.length; i++) {
      totalLen += orderedVariants[i].length;
    }
    if (totalLen <= 16384) {
      const pattern = orderedVariants.map(escapeRegExp).join('|');
      if (orderedVariants.length <= 64 && !hasOverlapWithHigherPriority(orderedVariants)) {
        singlePassRe = new RegExp(pattern, 'g');
      } else if (orderedVariants.length >= 2) {
        quickRe = new RegExp(pattern);
      }
    }
  }
  return { quickRe, singlePassRe };
}

function isSecretPlan(value) {
  return Boolean(
    value &&
      typeof value === 'object' &&
      value.__secretPlan === true &&
      Array.isArray(value.variants)
  );
}

/**
 * Pre-compile a per-operation secret redaction plan without retaining secrets globally.
 * Preserves exact longest-secret-first, longest-variant-first replacement order.
 */
export function compileSecretSanitizer(secrets = [], { buildQuickRe = true } = {}) {
  if (isSecretPlan(secrets)) {
    return secrets;
  }
  if (!Array.isArray(secrets) || secrets.length === 0) {
    return EMPTY_SECRET_PLAN;
  }
  const uniqueSet = new Set();
  for (let i = 0; i < secrets.length; i++) {
    const s = secrets[i];
    if (typeof s === 'string' && s.length >= 4) {
      uniqueSet.add(s);
    }
  }
  if (uniqueSet.size === 0) {
    return EMPTY_SECRET_PLAN;
  }
  const uniqueSecrets = [...uniqueSet].sort((a, b) => b.length - a.length);
  const variantMap = new Map();
  const orderedVariants = [];
  const seen = new Set();
  for (let i = 0; i < uniqueSecrets.length; i++) {
    const sec = uniqueSecrets[i];
    const list = buildSecretVariants(sec);
    variantMap.set(sec, list);
    for (let j = 0; j < list.length; j++) {
      const v = list[j];
      if (!seen.has(v)) {
        seen.add(v);
        orderedVariants.push(v);
      }
    }
  }
  const { quickRe, singlePassRe } = buildPlanRegexes(orderedVariants, buildQuickRe);
  return {
    __secretPlan: true,
    uniqueSecrets,
    variantMap,
    variants: orderedVariants,
    quickRe,
    singlePassRe,
  };
}

/**
 * Extend an existing secret plan with additional per-item secrets without recomputing
 * variants for secrets already present in basePlan.
 */
export function extendSecretSanitizer(basePlan, extraSecrets) {
  const base = isSecretPlan(basePlan) ? basePlan : compileSecretSanitizer(basePlan);
  if (!extraSecrets || extraSecrets.length === 0) {
    return base;
  }
  const baseMap = base.variantMap || new Map();
  const additions = [];
  const addedSet = new Set();
  for (let i = 0; i < extraSecrets.length; i++) {
    const s = extraSecrets[i];
    if (typeof s === 'string' && s.length >= 4 && !baseMap.has(s) && !addedSet.has(s)) {
      addedSet.add(s);
      additions.push(s);
    }
  }
  if (additions.length === 0) {
    return base;
  }
  const mergedSecrets = [...(base.uniqueSecrets || []), ...additions].sort(
    (a, b) => b.length - a.length
  );
  const variantMap = new Map(baseMap);
  for (let i = 0; i < additions.length; i++) {
    variantMap.set(additions[i], buildSecretVariants(additions[i]));
  }
  const orderedVariants = [];
  const seen = new Set();
  for (let i = 0; i < mergedSecrets.length; i++) {
    const list = variantMap.get(mergedSecrets[i]);
    for (let j = 0; j < list.length; j++) {
      const v = list[j];
      if (!seen.has(v)) {
        seen.add(v);
        orderedVariants.push(v);
      }
    }
  }
  return {
    __secretPlan: true,
    uniqueSecrets: mergedSecrets,
    variantMap,
    variants: orderedVariants,
    quickRe: null,
    singlePassRe: null,
  };
}

/**
 * Produce a non-reversible short fingerprint of an API key for audit logs.
 * Never reveals any substring of the original secret.
 */
export function fingerprintSecret(secret) {
  if (typeof secret !== 'string' || secret.length === 0) {
    return null;
  }
  const digest = createHash('sha256').update(secret).digest('hex').slice(0, 12);
  return `sha256:${digest}`;
}

/**
 * Mask a secret without echoing any raw portion of it.
 */
export function redactSecret(secret) {
  if (typeof secret !== 'string' || secret.length === 0) {
    return '[EMPTY]';
  }
  return `[REDACTED len=${secret.length} ${fingerprintSecret(secret)}]`;
}

/**
 * Remove known secrets and common auth token patterns from arbitrary text.
 */
export function sanitizeText(input, secrets = []) {
  if (typeof input !== 'string') {
    return '';
  }
  if (input.length === 0) {
    return '';
  }
  let output = input;
  const plan = isSecretPlan(secrets)
    ? secrets
    : Array.isArray(secrets) && secrets.length > 0
      ? compileSecretSanitizer(secrets, { buildQuickRe: input.length >= 16384 })
      : EMPTY_SECRET_PLAN;

  const variants = plan.variants;
  if (variants.length > 0) {
    if (plan.singlePassRe) {
      output = output.replace(plan.singlePassRe, '[REDACTED]');
    } else if (plan.quickRe === null || plan.quickRe.test(output)) {
      for (let i = 0; i < variants.length; i++) {
        const variant = variants[i];
        if (output.includes(variant)) {
          output = output.replaceAll(variant, '[REDACTED]');
        }
      }
    }
  }

  if (GENERIC_KEY_TRIGGER_RE.test(output)) {
    for (let i = 0; i < GENERIC_KEY_RULES.length; i++) {
      const rule = GENERIC_KEY_RULES[i];
      output = output.replace(rule.re, rule.replace);
    }
  }

  return output;
}

/**
 * Strip embedded URL credentials and sensitive query/fragment parameters before logging.
 */
export function sanitizeUrl(rawUrl, secrets = []) {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username) parsed.username = '';
    if (parsed.password) parsed.password = '';
    for (const key of [...parsed.searchParams.keys()]) {
      if (/key|token|secret|auth|sig|pass/i.test(key)) {
        parsed.searchParams.set(key, 'REDACTED');
      }
    }
    if (parsed.hash && parsed.hash.length > 1) {
      const rawFrag = parsed.hash.slice(1);
      if (rawFrag.includes('=') && /key|token|secret|auth|sig|pass/i.test(rawFrag)) {
        const fragParams = new URLSearchParams(rawFrag);
        for (const key of [...fragParams.keys()]) {
          if (/key|token|secret|auth|sig|pass/i.test(key)) {
            fragParams.set(key, 'REDACTED');
          }
        }
        parsed.hash = `#${fragParams.toString()}`;
      }
    }
    return sanitizeText(parsed.toString(), secrets);
  } catch {
    let raw;
    try {
      raw = typeof rawUrl === 'string' ? rawUrl : String(rawUrl ?? '');
    } catch {
      raw = '';
    }
    const scrubbedCreds = raw.replace(
      /([a-z][a-z0-9+.-]*:\/\/)([^/@\s]+)@|([?&#][^=&#\s]*(?:key|token|secret|auth|sig|pass)[^=&#\s]*=)([^&#\s]+)/gi,
      (_m, scheme, _creds, paramPrefix) =>
        scheme ? `${scheme}[REDACTED]@` : `${paramPrefix}REDACTED`
    );
    return sanitizeText(scrubbedCreds, secrets);
  }
}

/**
 * Validate that a target URL uses http(s) and does not embed credentials.
 */
export function validateEndpointUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new Error('Invalid endpoint URL: expected a non-empty http(s) URL');
  }
  // Reject control characters and backslashes before WHATWG URL silently strips/rewrites them.
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001F\u007F\\]/.test(rawUrl)) {
    throw new Error(`Invalid endpoint URL: ${sanitizeUrl(rawUrl)}`);
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid endpoint URL: ${sanitizeUrl(rawUrl)}`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported endpoint protocol "${parsed.protocol}"; expected http: or https:`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Endpoint URL must not embed credentials');
  }
  if (parsed.port === '0') {
    throw new Error('Endpoint URL must not use port 0');
  }
  return parsed;
}
