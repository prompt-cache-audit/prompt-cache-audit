import { compileSecretSanitizer } from './redact.mjs';
import { cleanSingleLine, escapeXml, stripHttpProtocols } from './share-card.mjs';
import {
  computeTrustAssessment,
  GRADE_COLORS,
  normalizeGrade,
  summarizeTrust,
} from './trust.mjs';

const FONT_STACK =
  "Verdana, Geneva, DejaVu Sans, ui-sans-serif, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif";

function safeStr(v) {
  if (typeof v === 'string') return v;
  if (v === null || v === undefined || typeof v === 'symbol') return '';
  try {
    return String(v);
  } catch {
    return '';
  }
}

const HTTP_PROTO_TEST_RE = /https?:\/\//i;

const CHAR_WIDTH_LUT = new Float64Array(128);
for (let c = 0; c < 128; c++) {
  if (c === 105 || c === 108 || c === 73 || c === 46 || c === 58 || c === 33 || c === 124) {
    CHAR_WIDTH_LUT[c] = 4.2;
  } else if (c === 32 || c === 45 || c === 40 || c === 41 || c === 47) {
    CHAR_WIDTH_LUT[c] = 4.6;
  } else if (c === 109 || c === 119 || c === 77 || c === 87) {
    CHAR_WIDTH_LUT[c] = 9.2;
  } else if (c === 43 || c === 37) {
    CHAR_WIDTH_LUT[c] = 8.2;
  } else if (c >= 65 && c <= 90) {
    CHAR_WIDTH_LUT[c] = 7.6;
  } else if (c >= 48 && c <= 57) {
    CHAR_WIDTH_LUT[c] = 7.0;
  } else {
    CHAR_WIDTH_LUT[c] = 6.6;
  }
}

function measureTextPx(text) {
  const str = safeStr(text);
  const len = str.length;
  let w = 0;
  for (let i = 0; i < len; i++) {
    const code = str.charCodeAt(i);
    if (code < 128) {
      w += CHAR_WIDTH_LUT[code];
    } else {
      if (code >= 0xD800 && code <= 0xDBFF && i + 1 < len && (str.charCodeAt(i + 1) & 0xFC00) === 0xDC00) {
        i += 1;
      }
      w += 6.6;
    }
  }
  return Math.ceil(w);
}

function cleanBadgeText(value, maxChars, secrets) {
  const first = cleanSingleLine(value, 0, secrets);
  if (HTTP_PROTO_TEST_RE.test(first)) {
    return cleanSingleLine(stripHttpProtocols(first), maxChars, secrets);
  }
  if (!maxChars || first.length <= maxChars) return first;
  const codePoints = Array.from(first);
  if (codePoints.length <= maxChars) return first;
  return `${codePoints.slice(0, Math.max(1, maxChars - 1)).join('').trimEnd()}\u2026`;
}

function resolveBadgeInput(input, options, secrets) {
  let grade = normalizeGrade(options.grade);
  let score = typeof options.score === 'number' && Number.isFinite(options.score)
    ? Math.max(0, Math.min(100, Math.round(options.score)))
    : null;
  let defaultLabel = 'cache trust';
  let defaultMessage = null;

  if (typeof input === 'string') {
    const g = normalizeGrade(input);
    if (g) grade = grade || g;
  } else if (input && typeof input === 'object' && !Array.isArray(input)) {
    if (input.mode === 'probe') {
      const trust = computeTrustAssessment(input, { secrets });
      grade = grade || trust.grade;
      score = score !== null ? score : trust.score;
      defaultMessage = `${grade} · ${score}/100`;
    } else if (input.mode === 'compare') {
      const entries = Array.isArray(input.entries) ? input.entries : [];
      const trustSummary = summarizeTrust(entries);
      grade = grade || trustSummary.worstGrade || null;
      score = score !== null ? score : trustSummary.averageScore;
      defaultLabel = 'gateway trust';
      defaultMessage = grade
        ? `${grade}${entries.length > 0 ? ` · ${entries.length} gw` : ''}`
        : 'N/A';
    } else if (input.mode === 'analyze') {
      const status = safeStr(input.summary?.healthStatus || 'no_data').toLowerCase();
      const hit = Number(input.summary?.cacheHitRate);
      if (status === 'healthy') {
        grade = grade || (Number.isFinite(hit) && hit >= 0.9 ? 'A+' : 'A');
      } else if (status === 'degraded') {
        grade = grade || 'C';
      } else if (status === 'bleeding') {
        grade = grade || 'F';
      }
      defaultLabel = 'cache health';
      defaultMessage = grade
        ? Number.isFinite(hit)
          ? `${grade} · ${(Math.max(0, Math.min(1, hit)) * 100).toFixed(0)}%`
          : grade
        : 'N/A';
    } else if (input.grade !== undefined) {
      grade = grade || normalizeGrade(input.grade);
      if (score === null && typeof input.score === 'number' && Number.isFinite(input.score)) {
        score = Math.max(0, Math.min(100, Math.round(input.score)));
      }
    }
  }

  const labelText = cleanBadgeText(options.label ?? defaultLabel, 40, secrets) || 'cache trust';
  const rawMessage =
    options.message ??
    defaultMessage ??
    (grade ? (score !== null ? `${grade} · ${score}/100` : grade) : 'N/A');
  const messageText = cleanBadgeText(rawMessage, 40, secrets) || 'N/A';
  const color = grade ? GRADE_COLORS[grade] : GRADE_COLORS.unknown;

  return { grade: grade || 'N/A', score, labelText, messageText, color };
}

export function renderTrustBadge(input, options = {}) {
  const secrets = compileSecretSanitizer(
    Array.isArray(options.secrets) ? options.secrets : []
  );
  const styleRaw = safeStr(options.style || 'flat').trim().toLowerCase();
  if (styleRaw !== 'flat' && styleRaw !== 'flat-square') {
    throw new Error(`Invalid badge style "${styleRaw}"; expected "flat" or "flat-square"`);
  }

  const { grade, labelText, messageText, color } = resolveBadgeInput(input, options, secrets);
  const padX = 12;
  const leftW = Math.max(36, measureTextPx(labelText) + padX);
  const rightW = Math.max(30, measureTextPx(messageText) + padX);
  const totalW = leftW + rightW;
  const height = 20;
  const radius = styleRaw === 'flat-square' ? 0 : 3;

  const leftCx = (leftW / 2).toFixed(1);
  const rightCx = (leftW + rightW / 2).toFixed(1);
  const aria = `${labelText}: ${messageText}`;
  const clipId = `ca-badge-r-${totalW}`;
  const gradId = `ca-badge-g`;

  const defs =
    styleRaw === 'flat'
      ? `<defs><linearGradient id="${gradId}" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".14"/><stop offset="1" stop-opacity=".14"/></linearGradient><clipPath id="${clipId}"><rect width="${totalW}" height="${height}" rx="${radius}" fill="#fff"/></clipPath></defs>`
      : `<defs><clipPath id="${clipId}"><rect width="${totalW}" height="${height}" rx="${radius}" fill="#fff"/></clipPath></defs>`;

  const sheen =
    styleRaw === 'flat'
      ? `<rect width="${totalW}" height="${height}" fill="url(#${gradId})"/>`
      : '';

  const escapedAria = escapeXml(aria);
  const escapedLabel = escapeXml(labelText);
  const escapedMessage = escapeXml(messageText);

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="${height}" viewBox="0 0 ${totalW} ${height}" role="img" aria-label="${escapedAria}" data-grade="${escapeXml(grade)}" data-style="${styleRaw}"><title>${escapedAria}</title>${defs}<g clip-path="url(#${clipId})"><rect width="${leftW}" height="${height}" fill="#334155"/><rect x="${leftW}" width="${rightW}" height="${height}" fill="${color}"/>${sheen}</g><g fill="#fff" text-anchor="middle" font-family="${FONT_STACK}" text-rendering="geometricPrecision" font-size="11" font-weight="600"><text x="${leftCx}" y="14" fill="#010101" fill-opacity=".35">${escapedLabel}</text><text x="${leftCx}" y="13">${escapedLabel}</text><text x="${rightCx}" y="14" fill="#010101" fill-opacity=".35">${escapedMessage}</text><text x="${rightCx}" y="13">${escapedMessage}</text></g></svg>\n`;
}
