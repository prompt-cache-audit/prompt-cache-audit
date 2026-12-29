import { randomBytes } from 'node:crypto';
import {
  closeSync,
  constants,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { basename, dirname, join, parse, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { analyzeLogs } from './analyze.mjs';
import { renderTrustBadge } from './badge.mjs';
import {
  compareProbes,
  formatCompareMarkdown,
  loadCompareInputs,
  renderCompareCard,
} from './compare.mjs';
import {
  formatAnalyzeReport,
  formatHelpText,
  formatProbeReport,
  formatReceiptVerificationReport,
} from './format.mjs';
import { renderLeaderboardHtml } from './leaderboard-html.mjs';
import { resolveProvider, runProbe } from './probe.mjs';
import {
  loadPublicKeyFromFileOrString,
  loadReceiptFromFileOrJson,
  parseEd25519PublicKey,
  verifyReceipt,
} from './receipt.mjs';
import { parseSafeJson, sanitizeText } from './redact.mjs';
import { normalizeCardTheme, renderShareCard } from './share-card.mjs';
import { evaluateCompareGates, normalizeGrade, summarizeTrust } from './trust.mjs';

const PKG_PATH = join(dirname(fileURLToPath(import.meta.url)), '..', 'package.json');
const PKG_VERSION = JSON.parse(readFileSync(PKG_PATH, 'utf8')).version;

const MAX_CUSTOM_PRICING_BYTES = 1024 * 1024;

function loadCustomPricing(filePath) {
  if (!filePath) return undefined;
  const st = statSync(filePath);
  if (!st.isFile()) {
    throw new Error('Custom pricing path must point to a regular file');
  }
  if (st.size > MAX_CUSTOM_PRICING_BYTES) {
    throw new Error(`Custom pricing file exceeds maximum allowed size (${MAX_CUSTOM_PRICING_BYTES} bytes)`);
  }
  const raw = readFileSync(filePath, 'utf8');
  const parsed = parseSafeJson(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Custom pricing file must contain a JSON object keyed by model name');
  }
  return parsed;
}

function makeSavedInvalidReceipt(rv) {
  return {
    status: 'invalid',
    verified: false,
    keyId: null,
    publicKeyFingerprint: null,
    receiptId: null,
    issuer: null,
    reason: typeof rv.reason === 'string' && rv.reason.trim() ? rv.reason.trim().slice(0, 64) : 'invalid_receipt',
    summary: 'Saved report recorded a failed Ed25519 receipt verification.',
  };
}

const MAX_SAVED_REPORT_BYTES = 32 * 1024 * 1024;

function loadSavedReport(filePath) {
  const trimmed = String(filePath ?? '').trim();
  if (!trimmed) {
    throw new Error('Invalid value for --input: expected a JSON report file path');
  }
  const st = statSync(trimmed);
  if (!st.isFile()) {
    throw new Error('Input report path must point to a regular file');
  }
  if (st.size > MAX_SAVED_REPORT_BYTES) {
    throw new Error(`Input report file exceeds maximum allowed size (${MAX_SAVED_REPORT_BYTES} bytes)`);
  }
  const raw = readFileSync(trimmed, 'utf8');
  const parsed = parseSafeJson(raw);
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    (parsed.mode !== 'analyze' && parsed.mode !== 'probe' && parsed.mode !== 'compare')
  ) {
    throw new Error(
      'Input report file must contain a valid cacheaudit --json report (mode "analyze", "probe", or "compare")'
    );
  }
  const hasTopRv = Object.hasOwn(parsed, 'receiptVerification');
  const { receiptVerification: topRv, trust: _ignoredTrust, ...sanitized } = parsed;
  if (
    sanitized.mode === 'probe' &&
    hasTopRv &&
    topRv &&
    typeof topRv === 'object' &&
    String(topRv.status || '').toLowerCase() === 'invalid'
  ) {
    sanitized.receiptVerification = makeSavedInvalidReceipt(topRv);
  }
  if (sanitized.mode === 'compare' && Array.isArray(sanitized.entries)) {
    let passCount = 0;
    let warnCount = 0;
    let skimmingCount = 0;
    let invalidReceiptCount = 0;
    sanitized.entries = sanitized.entries
      .filter((entry) => entry && typeof entry === 'object' && !Array.isArray(entry))
      .map((entry) => {
        const hasPrevRv = Object.hasOwn(entry, 'receiptVerification');
        const { receiptVerification: prevRv, trust: _prevTrust, ...cleanEntry } = entry;
        const v = typeof cleanEntry.verdict === 'string' ? cleanEntry.verdict.toLowerCase() : '';
        if (v === 'pass') passCount += 1;
        else if (v === 'warn') warnCount += 1;
        else if (v === 'skimming') skimmingCount += 1;
        else warnCount += 1;
        const isInvalidRv =
          hasPrevRv &&
          prevRv &&
          typeof prevRv === 'object' &&
          String(prevRv.status || '').toLowerCase() === 'invalid';
        if (isInvalidRv) {
          invalidReceiptCount += 1;
        }
        return {
          ...cleanEntry,
          receiptVerification: isInvalidRv
            ? makeSavedInvalidReceipt(prevRv)
            : {
                status: 'none',
                verified: false,
                keyId: null,
                publicKeyFingerprint: null,
                receiptId: null,
                issuer: null,
                reason: null,
                summary: 'Offline verification not re-run from saved compare summary.',
              },
        };
      });
    const baseSummary =
      sanitized.summary && typeof sanitized.summary === 'object' && !Array.isArray(sanitized.summary)
        ? sanitized.summary
        : {};
    const prevInvalidSummary =
      typeof baseSummary.invalidReceiptCount === 'number' &&
      Number.isFinite(baseSummary.invalidReceiptCount) &&
      baseSummary.invalidReceiptCount > 0
        ? Math.round(baseSummary.invalidReceiptCount)
        : 0;
    sanitized.summary = {
      ...baseSummary,
      totalGateways: sanitized.entries.length,
      passCount,
      warnCount,
      skimmingCount,
      verifiedCount: 0,
      invalidReceiptCount: Math.max(invalidReceiptCount, prevInvalidSummary),
      trust: summarizeTrust(sanitized.entries),
    };
  }
  return sanitized;
}

function lstatOrNull(targetPath) {
  try {
    return lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

const isDarwinRootAlias = (p) => {
  if (process.platform !== 'darwin' || (p !== '/tmp' && p !== '/var' && p !== '/etc')) return false;
  try { return realpathSync(p) === `/private${p}`; } catch { return false; }
};

function assertNoSymlinkAncestors(absPath, secrets = [], createMissing = false) {
  const { root } = parse(absPath);
  const rel = dirname(absPath).slice(root.length);
  const parts = rel ? rel.split(/[\\/]+/).filter(Boolean) : [];
  let cur = root;
  for (const part of parts) {
    cur = join(cur, part);
    let st = lstatOrNull(cur);
    if (!st) {
      if (!createMissing) break;
      try { mkdirSync(cur); } catch (err) { if (!err || err.code !== 'EEXIST') throw err; }
      st = lstatSync(cur);
    }
    if (st.isSymbolicLink()) {
      if (isDarwinRootAlias(cur)) continue;
      throw new Error(`Refusing to write --out through symbolic link parent: ${sanitizeText(cur, secrets)}`);
    }
    if (!st.isDirectory()) {
      throw new Error(`Invalid value for --out: parent path is not a directory (${sanitizeText(cur, secrets)})`);
    }
  }
}

function validateSafeOutPath(rawOut, secrets = []) {
  const trimmed = String(rawOut ?? '').trim();
  if (!trimmed) {
    throw new Error('Invalid value for --out: expected a non-empty file path');
  }
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001F\u007F]/.test(trimmed)) {
    throw new Error('Invalid value for --out: control characters are not allowed in file paths');
  }
  const absPath = resolve(trimmed);
  assertNoSymlinkAncestors(absPath, secrets, false);
  const st = lstatOrNull(absPath);
  if (st) {
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to write --out through symbolic link: ${sanitizeText(trimmed, secrets)}`);
    }
    if (st.isDirectory()) {
      throw new Error(`Invalid value for --out: path points to a directory (${sanitizeText(trimmed, secrets)})`);
    }
  }
  return trimmed;
}

function writeSafeOutFile(outPath, content, secrets = []) {
  const absPath = resolve(outPath);
  assertNoSymlinkAncestors(absPath, secrets, true);
  const realParent = realpathSync(dirname(absPath));
  const finalTarget = join(realParent, basename(absPath));
  const st = lstatOrNull(finalTarget);
  if (st && (st.isSymbolicLink() || st.isDirectory())) {
    throw new Error(`Refusing unsafe --out target: ${sanitizeText(outPath, secrets)}`);
  }
  const tmpPath = join(realParent, `.cacheaudit-${process.pid}-${randomBytes(6).toString('hex')}.tmp`);
  const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = openSync(tmpPath, flags, 0o600);
    writeSync(fd, content, 0, 'utf8');
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
  try {
    const pre = lstatOrNull(finalTarget);
    if (pre && (pre.isSymbolicLink() || pre.isDirectory())) {
      throw new Error(`Refusing unsafe --out target: ${sanitizeText(outPath, secrets)}`);
    }
    renameSync(tmpPath, finalTarget);
  } catch (err) {
    try { unlinkSync(tmpPath); } catch { /* ignore cleanup */ }
    throw err;
  }
}
function parseOptionalNumber(raw, flagName, { positive = false } = {}) {
  if (raw === undefined) return undefined;
  if (typeof raw === 'string' && raw.trim() === '') {
    throw new Error(
      `Invalid value for --${flagName}: expected a ${positive ? 'positive' : 'non-negative'} number`
    );
  }
  const num = Number(raw);
  if (!Number.isFinite(num) || (positive ? num <= 0 : num < 0)) {
    throw new Error(
      `Invalid value for --${flagName}: expected a ${positive ? 'positive' : 'non-negative'} number`
    );
  }
  return num;
}

function formatReceiptInlineNote(verification) {
  if (!verification) return '';
  if (verification.verified) {
    return `Receipt Verify   : VERIFIED (Ed25519, kid=${verification.keyId})\n`;
  }
  return `Receipt Verify   : INVALID (${verification.reason || 'signature_mismatch'})\n`;
}

export async function runCli(argv = [], deps = {}) {
  const stdout = deps.stdout || process.stdout;
  const stderr = deps.stderr || process.stderr;
  const env = deps.env || process.env;
  const secrets = [];
  if (env.ANTHROPIC_API_KEY) secrets.push(env.ANTHROPIC_API_KEY);
  if (env.OPENAI_API_KEY) secrets.push(env.OPENAI_API_KEY);
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--api-key' && argv[i + 1]) {
      secrets.push(argv[i + 1]);
    } else if (argv[i].startsWith('--api-key=')) {
      secrets.push(argv[i].slice('--api-key='.length));
    }
  }

  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      strict: true,
      options: {
        probe: { type: 'boolean', default: false },
        analyze: { type: 'boolean', default: false },
        compare: { type: 'boolean', default: false },
        aggregate: { type: 'boolean', default: false },
        provider: { type: 'string' },
        'base-url': { type: 'string' },
        'api-key': { type: 'string' },
        model: { type: 'string' },
        'prefix-tokens': { type: 'string' },
        timeout: { type: 'string' },
        'settle-ms': { type: 'string' },
        'no-stream': { type: 'boolean', default: false },
        stream: { type: 'boolean', default: false },
        strict: { type: 'boolean', default: false },
        source: { type: 'string' },
        'claude-dir': { type: 'string' },
        'codex-dir': { type: 'string' },
        days: { type: 'string' },
        since: { type: 'string' },
        until: { type: 'string' },
        pricing: { type: 'string' },
        'share-card': { type: 'boolean', default: false },
        html: { type: 'boolean', default: false },
        badge: { type: 'boolean', default: false },
        grade: { type: 'string' },
        score: { type: 'string' },
        message: { type: 'string' },
        style: { type: 'string' },
        'min-grade': { type: 'string' },
        'fail-on-tamper': { type: 'boolean', default: false },
        out: { type: 'string', short: 'o' },
        theme: { type: 'string' },
        title: { type: 'string' },
        label: { type: 'string' },
        input: { type: 'string', multiple: true },
        receipt: { type: 'string' },
        pubkey: { type: 'string' },
        'public-key': { type: 'string' },
        'verify-receipt': { type: 'boolean', default: false },
        json: { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false },
      },
    });
  } catch (err) {
    stderr.write(`Error: ${sanitizeText(err.message, secrets)}\nRun "cacheaudit --help" for usage.\n`);
    return 1;
  }

  const { values, positionals } = parsed;
  if (values['api-key']) secrets.push(values['api-key']);
  if (env.ANTHROPIC_API_KEY) secrets.push(env.ANTHROPIC_API_KEY);
  if (env.OPENAI_API_KEY) secrets.push(env.OPENAI_API_KEY);

  if (values.version) {
    stdout.write(`cacheaudit ${PKG_VERSION}\n`);
    return 0;
  }

  const subcommand = positionals[0]?.toLowerCase();
  const knownSubcommands = new Set([
    'probe',
    'analyze',
    'compare',
    'share-card',
    'badge',
    'verify-receipt',
  ]);
  const wantProbe = values.probe || subcommand === 'probe';
  const wantAnalyze = values.analyze || subcommand === 'analyze';
  const wantCompare = values.compare || subcommand === 'compare';
  const wantShareCard = values['share-card'] || subcommand === 'share-card';
  const wantHtml = values.html;
  const wantBadge = values.badge || subcommand === 'badge';
  const wantVerifyReceipt = values['verify-receipt'] || subcommand === 'verify-receipt';
  const comparePositionalFiles =
    wantCompare ? (subcommand === 'compare' ? positionals.slice(1) : positionals) : [];

  if (values.help || argv.length === 0) {
    stdout.write(formatHelpText(PKG_VERSION));
    return 0;
  }

  if (!wantCompare && positionals.length > 0 && !knownSubcommands.has(subcommand)) {
    stderr.write(
      `Error: Unknown command "${sanitizeText(positionals[0], secrets)}". Use --probe, --analyze, --compare, --share-card, --badge, or --verify-receipt.\n`
    );
    return 1;
  }

  if (wantProbe && wantAnalyze) {
    stderr.write('Error: Cannot combine --probe and --analyze in the same invocation.\n');
    return 1;
  }

  if (wantCompare && (wantProbe || wantAnalyze || wantVerifyReceipt || wantBadge)) {
    stderr.write(
      'Error: Cannot combine --compare with --probe, --analyze, --badge, or --verify-receipt.\n'
    );
    return 1;
  }

  if (wantBadge && (wantProbe || wantAnalyze || wantCompare || wantShareCard || wantVerifyReceipt || wantHtml)) {
    stderr.write(
      'Error: Cannot combine --badge with --probe, --analyze, --compare, --share-card, --html, or --verify-receipt.\n'
    );
    return 1;
  }

  if (wantHtml && !wantCompare) {
    stderr.write('Error: --html requires --compare.\n');
    return 1;
  }

  if (wantHtml && wantShareCard) {
    stderr.write('Error: Cannot combine --html and --share-card in the same invocation.\n');
    return 1;
  }

  if ((values['min-grade'] !== undefined || values['fail-on-tamper']) && !wantCompare) {
    stderr.write('Error: --min-grade and --fail-on-tamper require --compare.\n');
    return 1;
  }

  if (values.aggregate && !wantCompare) {
    stderr.write('Error: --aggregate requires --compare.\n');
    return 1;
  }

  if (values.stream && values['no-stream']) {
    stderr.write('Error: Cannot combine --stream and --no-stream in the same invocation.\n');
    return 1;
  }

  if ((values.stream || values['no-stream']) && !wantProbe) {
    stderr.write('Error: --stream and --no-stream require --probe.\n');
    return 1;
  }

  if (wantVerifyReceipt && (wantProbe || wantAnalyze || wantCompare || wantShareCard)) {
    stderr.write(
      'Error: Cannot combine --verify-receipt with --probe, --analyze, --compare, or --share-card.\n'
    );
    return 1;
  }

  if (values.pubkey !== undefined && values['public-key'] !== undefined) {
    stderr.write('Error: Use either --pubkey or --public-key, not both.\n');
    return 1;
  }

  const rawPubkey = values.pubkey ?? values['public-key'];

  if (values.out !== undefined && !wantShareCard && !wantHtml && !wantBadge) {
    stderr.write('Error: --out requires --share-card, --html, or --badge.\n');
    return 1;
  }

  if (values.input !== undefined && !wantShareCard && !wantCompare && !wantBadge) {
    stderr.write('Error: --input requires --share-card, --compare, or --badge.\n');
    return 1;
  }

  if (
    !wantProbe &&
    !wantAnalyze &&
    !wantCompare &&
    !wantShareCard &&
    !wantHtml &&
    !wantBadge &&
    !wantVerifyReceipt &&
    positionals.length === 0
  ) {
    stdout.write(formatHelpText(PKG_VERSION));
    return 0;
  }

  if (values.input !== undefined && (wantProbe || wantAnalyze)) {
    stderr.write('Error: Cannot combine --input with --probe or --analyze.\n');
    return 1;
  }

  if (!wantCompare && Array.isArray(values.input) && values.input.length > 1) {
    stderr.write('Error: Multiple --input flags require --compare.\n');
    return 1;
  }

  if (wantCompare && values.receipt !== undefined) {
    stderr.write(
      'Error: Cannot combine --compare with single --receipt; embed receipts in probe JSON or pass --pubkey.\n'
    );
    return 1;
  }

  try {
    const theme = values.theme !== undefined ? normalizeCardTheme(values.theme) : 'dark';
    const outPath = values.out !== undefined ? validateSafeOutPath(values.out, secrets) : null;
    if (values['min-grade'] !== undefined && !normalizeGrade(values['min-grade'])) {
      throw new Error(
        `Invalid --min-grade "${sanitizeText(values['min-grade'], secrets)}"; expected A+, A, B, C, D, or F`
      );
    }

    if (values.receipt !== undefined && values.receipt.trim() === '') {
      throw new Error('Invalid value for --receipt: expected a non-empty receipt JSON file path');
    }
    if (rawPubkey !== undefined && rawPubkey.trim() === '') {
      throw new Error('Invalid value for --pubkey: expected an Ed25519 public key or file path');
    }

    if (wantVerifyReceipt) {
      if (!values.receipt || !rawPubkey) {
        throw new Error('--verify-receipt requires both --receipt <file.json> and --pubkey <hex|pem|file>');
      }
      const receiptObj = loadReceiptFromFileOrJson(values.receipt);
      const pubKey = loadPublicKeyFromFileOrString(rawPubkey);
      const result = verifyReceipt(receiptObj, pubKey, { secrets });

      if (values.json) {
        stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      } else {
        stdout.write(formatReceiptVerificationReport(result, { color: deps.color }));
      }
      return result.verified ? 0 : 2;
    }

    if (wantShareCard && values.json && !outPath) {
      throw new Error('--share-card with --json requires --out <file.svg>');
    }

    if (wantHtml && values.json && !outPath) {
      throw new Error('--html with --json requires --out <file.html>');
    }

    if (wantBadge) {
      const badgeInput = values.input !== undefined ? loadSavedReport(values.input[0]) : null;
      if (values.grade !== undefined && !normalizeGrade(values.grade)) {
        throw new Error(`Invalid --grade "${sanitizeText(values.grade, secrets)}"; expected A+, A, B, C, D, or F`);
      }
      if (!badgeInput && values.grade === undefined) {
        throw new Error('--badge requires either --input <report.json> or --grade <A+|A|B|C|D|F>');
      }
      const badgeScore = parseOptionalNumber(values.score, 'score');
      const badgeStyle = values.style !== undefined ? values.style : 'flat';
      if (!String(badgeStyle).trim()) {
        throw new Error('Invalid badge style ""; expected "flat" or "flat-square"');
      }
      const badgeSvg = renderTrustBadge(badgeInput, {
        grade: values.grade,
        score: badgeScore,
        label: values.label,
        message: values.message,
        style: badgeStyle,
        secrets,
      });
      if (outPath) {
        writeSafeOutFile(outPath, badgeSvg, secrets);
        if (values.json) {
          stdout.write(`${JSON.stringify({ badge: { path: outPath, style: badgeStyle } }, null, 2)}\n`);
        } else {
          stdout.write(`Trust Badge      : ${outPath}\n`);
        }
      } else {
        stdout.write(badgeSvg);
      }
      return 0;
    }

    if (values.receipt && !rawPubkey) {
      throw new Error('--receipt requires --pubkey <hex|pem|file> for offline Ed25519 verification');
    }

    if (!wantProbe && !wantCompare && values.input === undefined && rawPubkey && !values.receipt) {
      throw new Error('--pubkey requires --receipt <file.json>');
    }

    const preloadedReceipt = values.receipt ? loadReceiptFromFileOrJson(values.receipt) : null;
    const preloadedPubKey = rawPubkey ? loadPublicKeyFromFileOrString(rawPubkey) : null;
    if (preloadedPubKey !== null) {
      try {
        parseEd25519PublicKey(preloadedPubKey);
      } catch (err) {
        if (!String(err?.message || '').includes('Multiple Ed25519 public keys in key set')) {
          throw err;
        }
      }
    }

    const customPricing = loadCustomPricing(values.pricing);
    let report;

    if (wantCompare) {
      const compareInputPaths = [
        ...(Array.isArray(values.input) ? values.input : []),
        ...comparePositionalFiles,
      ];
      const loadedItems = loadCompareInputs(compareInputPaths, { secrets });
      report = compareProbes(loadedItems, {
        aggregate: values.aggregate,
        publicKey: preloadedPubKey,
        timestamp: deps.nowMs,
        secrets,
      });
    } else if (values.input !== undefined) {
      report = loadSavedReport(values.input[0]);
    } else if (wantProbe) {
      let inferredProvider = values.provider;
      if (!inferredProvider && !values.model && !values['base-url']) {
        if (!env.ANTHROPIC_API_KEY && env.OPENAI_API_KEY) {
          inferredProvider = 'openai';
        }
      }
      const provider = resolveProvider({
        provider: inferredProvider,
        model: values.model,
        baseUrl: values['base-url'],
      });
      const baseUrl =
        values['base-url'] ||
        (provider === 'anthropic' ? env.ANTHROPIC_BASE_URL : env.OPENAI_BASE_URL);
      const apiKey =
        values['api-key'] ||
        (provider === 'anthropic' ? env.ANTHROPIC_API_KEY : env.OPENAI_API_KEY) ||
        '';
      if (apiKey) secrets.push(apiKey);

      report = await runProbe({
        provider,
        baseUrl,
        apiKey,
        model: values.model,
        prefixTokens: parseOptionalNumber(values['prefix-tokens'], 'prefix-tokens', {
          positive: true,
        }),
        timeoutMs: parseOptionalNumber(values.timeout, 'timeout', { positive: true }),
        settleDelayMs: parseOptionalNumber(values['settle-ms'], 'settle-ms'),
        stream: !values['no-stream'],
        customPricing,
        transport: deps.transport,
        now: deps.now,
        sleep: deps.sleep,
        probeRunId: deps.probeRunId,
      });
    } else {
      report = await analyzeLogs({
        source: values.source || 'all',
        claudeDir: values['claude-dir'],
        codexDir: values['codex-dir'],
        days: parseOptionalNumber(values.days, 'days', { positive: true }),
        since: values.since,
        until: values.until,
        customPricing,
        homeDir: deps.homeDir,
        nowMs: deps.nowMs,
      });
    }

    let receiptVerification = null;
    if (preloadedReceipt) {
      receiptVerification = verifyReceipt(preloadedReceipt, preloadedPubKey, { report, secrets });
    } else if (preloadedPubKey !== null && !wantCompare) {
      if (report.receipt) {
        receiptVerification = verifyReceipt(report.receipt, preloadedPubKey, { report, secrets });
      } else if (wantProbe) {
        receiptVerification = {
          verified: false,
          status: 'invalid',
          alg: 'Ed25519',
          keyId: null,
          publicKeyFingerprint: null,
          receiptId: null,
          receiptType: null,
          issuedAt: null,
          issuer: null,
          reason: 'no_receipt_in_response',
          summary: 'Endpoint response did not include a signed receipt for offline verification.',
        };
      } else {
        throw new Error('--pubkey requires --receipt <file.json>');
      }
    }

    const enrichedReport = receiptVerification ? { ...report, receiptVerification } : report;

    let gateResult = null;
    if (wantCompare && (values['min-grade'] !== undefined || values['fail-on-tamper'])) {
      gateResult = evaluateCompareGates(enrichedReport, {
        minGrade: values['min-grade'],
        failOnTamper: Boolean(values['fail-on-tamper']),
      });
    }

    if (wantHtml) {
      const html = renderLeaderboardHtml(enrichedReport, {
        theme,
        title: values.title,
        label: values.label,
        secrets,
      });
      if (outPath) {
        writeSafeOutFile(outPath, html, secrets);
        if (values.json) {
          stdout.write(
            `${JSON.stringify({ ...enrichedReport, htmlLeaderboard: { path: outPath, theme }, ...(gateResult ? { gate: gateResult } : {}) }, null, 2)}\n`
          );
        } else {
          stdout.write(formatCompareMarkdown(enrichedReport, { title: values.title, secrets }));
          stdout.write(`\nHTML Leaderboard : ${outPath} (${theme} theme)\n`);
        }
      } else {
        stdout.write(html);
      }
    } else if (wantShareCard) {
      const svg =
        enrichedReport.mode === 'compare'
          ? renderCompareCard(enrichedReport, {
              theme,
              title: values.title,
              label: values.label,
              secrets,
            })
          : renderShareCard(enrichedReport, {
              theme,
              title: values.title,
              label: values.label,
              receiptVerification,
              secrets,
            });

      if (outPath) {
        writeSafeOutFile(outPath, svg, secrets);

        if (values.json) {
          stdout.write(
            `${JSON.stringify({ ...enrichedReport, shareCard: { path: outPath, theme } }, null, 2)}\n`
          );
        } else if (wantCompare) {
          stdout.write(formatCompareMarkdown(enrichedReport, { title: values.title, secrets }));
          stdout.write(`\nShare Card       : ${outPath} (${theme} theme)\n`);
        } else if (values.input !== undefined) {
          stdout.write(`Share Card       : ${outPath} (${theme} theme)\n`);
          if (receiptVerification) {
            stdout.write(formatReceiptInlineNote(receiptVerification));
          }
        } else if (wantProbe) {
          stdout.write(formatProbeReport(enrichedReport, { color: deps.color, secrets }));
          stdout.write(`Share Card       : ${outPath} (${theme} theme)\n`);
          if (receiptVerification) {
            stdout.write(formatReceiptInlineNote(receiptVerification));
          }
        } else {
          stdout.write(formatAnalyzeReport(enrichedReport, { color: deps.color }));
          stdout.write(`Share Card       : ${outPath} (${theme} theme)\n`);
          if (receiptVerification) {
            stdout.write(formatReceiptInlineNote(receiptVerification));
          }
        }
      } else {
        if (values.json) {
          throw new Error('--share-card with --json requires --out <file.svg>');
        }
        stdout.write(svg);
      }
    } else if (values.json) {
      stdout.write(`${JSON.stringify(enrichedReport, null, 2)}\n`);
    } else if (wantCompare) {
      stdout.write(formatCompareMarkdown(enrichedReport, { title: values.title, secrets }));
    } else if (wantProbe) {
      stdout.write(formatProbeReport(enrichedReport, { color: deps.color, secrets }));
      if (receiptVerification) {
        stdout.write(formatReceiptInlineNote(receiptVerification));
      }
    } else {
      stdout.write(formatAnalyzeReport(enrichedReport, { color: deps.color }));
      if (receiptVerification) {
        stdout.write(formatReceiptInlineNote(receiptVerification));
      }
    }

    let finalExit = 0;
    if (values.strict) {
      if (receiptVerification && !receiptVerification.verified) finalExit = 2;
      else if (report.mode === 'probe' && report.verdict === 'skimming') finalExit = 2;
      else if (report.mode === 'probe' && report.verdict === 'warn') finalExit = 1;
      else if (report.mode === 'compare') {
        if (report.summary?.skimmingCount > 0 || report.summary?.invalidReceiptCount > 0) finalExit = 2;
        else if (report.summary?.warnCount > 0 || report.summary?.totalGateways === 0) finalExit = 1;
      }
    }
    if (gateResult && !gateResult.passed) {
      for (const msg of gateResult.failures) {
        stderr.write(`Gate FAIL: ${sanitizeText(msg, secrets)}\n`);
      }
      finalExit = Math.max(finalExit, gateResult.exitCode);
    }
    return finalExit;
  } catch (err) {
    stderr.write(`Error: ${sanitizeText(err?.message || String(err), secrets)}\n`);
    return 1;
  }
}
