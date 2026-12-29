#!/usr/bin/env node
/**
 * Zero-dependency release preflight gate for cacheaudit.
 * Verifies:
 *   1. package.json release metadata & zero runtime dependencies
 *   2. Publishable files brand-firewall & secret isolation scan
 *   3. Full unit test suite (unless --skip-tests is passed)
 *   4. Real npm tarball build, file whitelist, size budget & isolated CLI smoke test
 */
import { execFileSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const MAX_TARBALL_BYTES = 95 * 1024;
const MAX_UNPACKED_BYTES = 400 * 1024;
const ALLOWED_TARBALL_EXACT = new Set(['package.json', 'README.md', 'LICENSE']);
const ALLOWED_TARBALL_PREFIXES = ['bin/', 'src/'];

const FORBIDDEN_PATTERNS = [
  { name: 'openai_sk_key', re: /\bsk-[A-Za-z0-9_-]{20,}\b/ },
  { name: 'anthropic_sk_key', re: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/ },
  { name: 'google_api_key', re: /\bAIza[0-9A-Za-z_-]{20,}\b/ },
  { name: 'github_pat', re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { name: 'aws_access_key', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'private_key_block', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: 'jwt_token', re: /\beyJ[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/ },
  { name: 'rfc1918_10_ip', re: /\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/ },
  { name: 'rfc1918_192_ip', re: /\b192\.168\.\d{1,3}\.\d{1,3}\b/ },
  { name: 'brand_airgap_domain', re: new RegExp(['bh', 'b', 'tc'].join(''), 'i') },
  { name: 'brand_airgap_api', re: new RegExp(['api\\.', 'bh', 'b', 'tc', '\\.xyz'].join(''), 'i') },
  { name: 'brand_airgap_handle', re: new RegExp(['be', 'i', 'ha', 'i'].join(''), 'i') },
  { name: 'brand_airgap_home', re: new RegExp(['\\/Users\\/', 'be', 'i', 'ha', 'i'].join(''), 'i') },
  { name: 'brand_airgap_org', re: new RegExp(['sa', 'ts', '4', 'to', 'ke', 'ns'].join(''), 'i') },
  { name: 'brand_airgap_shop', re: /\b1688\b/ },
  { name: 'brand_airgap_cigar', re: new RegExp(['ci', 'gar'].join(''), 'i') },
  { name: 'brand_airgap_wechat', re: new RegExp(`\\b(?:wxid_[A-Za-z0-9_-]{4,}|${['we', 'chat'].join('')}|${['wei', 'xin'].join('')})\\b`, 'i') },
  { name: 'cjk_chars', re: /[\u4E00-\u9FFF\u3400-\u4DBF\u3000-\u303F\uFF00-\uFFEF]/ },
];
const CONFUSABLES = {
  '\u0430': 'a', '\u0410': 'a', '\u03b1': 'a', '\u0391': 'a',
  '\u0432': 'b', '\u0412': 'b', '\u03b2': 'b', '\u0392': 'b',
  '\u0441': 'c', '\u0421': 'c', '\u0435': 'e', '\u0415': 'e',
  '\u043d': 'h', '\u041d': 'h', '\u0456': 'i', '\u0406': 'i',
  '\u043e': 'o', '\u041e': 'o', '\u03bf': 'o', '\u039f': 'o',
  '\u0440': 'p', '\u0420': 'p', '\u0455': 's', '\u0405': 's',
  '\u0442': 't', '\u0422': 't', '\u0445': 'x', '\u0425': 'x',
};
const CONFUSABLE_RE = new RegExp(`[${Object.keys(CONFUSABLES).join('')}]`, 'g');
const normalizeScanText = (t) =>
  t.normalize('NFKD').replace(/[\p{Cf}\p{Cc}\p{Co}\p{Mn}\p{Me}]/gu, '').replace(CONFUSABLE_RE, (c) => CONFUSABLES[c] ?? c);

function fail(message) {
  console.error(`[preflight] FAIL: ${message}`);
  process.exit(1);
}

function walkFiles(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function checkPackageMetadata() {
  const pkgPath = join(REPO_ROOT, 'package.json');
  const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));

  if (pkg.name !== 'prompt-cache-audit') fail(`Unexpected package name: ${pkg.name}`);
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(String(pkg.version || ''))) {
    fail(`Invalid semver version: ${pkg.version}`);
  }
  if (pkg.license !== 'MIT') fail(`Expected MIT license, got: ${pkg.license}`);
  for (const depField of ['dependencies', 'optionalDependencies', 'bundledDependencies', 'bundleDependencies', 'peerDependencies']) {
    const val = pkg[depField];
    if (val === true || (Array.isArray(val) && val.length > 0) || (val && typeof val === 'object' && Object.keys(val).length > 0)) {
      fail(`Expected zero runtime ${depField}, got: ${JSON.stringify(val)}`);
    }
  }
  if (!pkg.bin?.['prompt-cache-audit'] || !pkg.bin?.cacheaudit) fail('Missing bin.prompt-cache-audit or bin.cacheaudit entry');
  if (pkg.repository?.type !== 'git' || !/^git\+https:\/\/github\.com\/[^/]+\/(?:cacheaudit|prompt-cache-audit)\.git$/.test(String(pkg.repository?.url || ''))) {
    fail(`Invalid or missing repository metadata: ${JSON.stringify(pkg.repository)}`);
  }
  if (!/^https:\/\/github\.com\/[^/]+\/(?:cacheaudit|prompt-cache-audit)#readme$/.test(String(pkg.homepage || ''))) {
    fail(`Invalid or missing homepage: ${pkg.homepage}`);
  }
  if (!/^https:\/\/github\.com\/[^/]+\/(?:cacheaudit|prompt-cache-audit)\/issues$/.test(String(pkg.bugs?.url || ''))) {
    fail(`Invalid or missing bugs.url: ${JSON.stringify(pkg.bugs)}`);
  }
  return pkg;
}

function checkBrandFirewallAndSecrets() {
  const targets = [
    join(REPO_ROOT, 'package.json'),
    join(REPO_ROOT, 'README.md'),
    join(REPO_ROOT, 'LICENSE'),
    ...walkFiles(join(REPO_ROOT, 'bin')),
    ...walkFiles(join(REPO_ROOT, 'src')),
    ...walkFiles(join(REPO_ROOT, 'examples')),
  ];

  const extraRaw = (process.env.CACHEAUDIT_EXTRA_FORBIDDEN || '').trim();
  const patterns = [...FORBIDDEN_PATTERNS];
  if (extraRaw) {
    for (const token of extraRaw.split(',').map((s) => s.trim()).filter(Boolean)) {
      const escaped = token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      patterns.push({ name: 'extra_env_pattern', re: new RegExp(escaped, 'i') });
    }
  }

  const hits = [];
  for (const file of targets) {
    if (!existsSync(file)) continue;
    const text = readFileSync(file, 'utf8');
    const norm = normalizeScanText(text);
    const rel = relative(REPO_ROOT, file);
    for (const { name, re } of patterns) {
      if (re.test(text) || re.test(norm)) {
        hits.push(`${rel} matched ${name}`);
      }
    }
  }
  if (hits.length > 0) {
    fail(`Brand-firewall / secret isolation failed:\n  - ${hits.join('\n  - ')}`);
  }
  const readme = readFileSync(join(REPO_ROOT, 'README.md'), 'utf8');
  if (!/offline-first/i.test(readme) || !/ZERO unsolicited telemetry/i.test(readme) || !/--base-url/.test(readme)) {
    fail('README.md must state honest network boundary (offline-first, ZERO unsolicited telemetry, --probe --base-url)');
  }
  return targets.length;
}

async function checkPricingInvariants() {
  const {
    calculateTurnEconomics,
    detectContextCliff,
    inferProviderFromModel,
    lookupModelPricing,
    VERTEX_PRIORITY_MULTIPLIER,
  } = await import('../src/pricing.mjs');

  const sonnet45 = lookupModelPricing('claude-sonnet-4-5');
  if (sonnet45.cacheWrite5mMultiplier !== 1.25 || sonnet45.cacheWrite1hMultiplier !== 2.0 || sonnet45.cacheReadMultiplier !== 0.1) {
    fail(`Anthropic base cache multipliers invalid: ${JSON.stringify(sonnet45)}`);
  }
  if (detectContextCliff({ model: 'claude-sonnet-4-5', uncachedInputTokens: 200_000 }) !== null) {
    fail('claude-sonnet-4-5 must not trigger >200k cliff at exactly 200,000 tokens');
  }
  const c200 = detectContextCliff({ model: 'claude-sonnet-4-5', uncachedInputTokens: 200_001, outputTokens: 1000 });
  if (!c200 || c200.code !== 'CLAUDE_200K_2X_CLIFF' || c200.inputMultiplier !== 2 || c200.outputMultiplier !== 1.5) {
    fail(`claude-sonnet-4-5 >200k cliff invariant failed: ${JSON.stringify(c200)}`);
  }
  if (detectContextCliff({ model: 'claude-haiku-5.5', uncachedInputTokens: 100_000 }) !== null) {
    fail('claude-haiku-5.5 must not trigger >100k cliff at 100,000 tokens');
  }
  const h55 = detectContextCliff({ model: 'claude-haiku-5.5', uncachedInputTokens: 100_001, outputTokens: 1000 });
  if (!h55 || h55.code !== 'HAIKU_100K_5X_CLIFF' || h55.inputMultiplier !== 5 || h55.outputMultiplier !== 5) {
    fail(`claude-haiku-5.5 >100k cliff invariant failed: ${JSON.stringify(h55)}`);
  }
  const vp = calculateTurnEconomics({
    model: 'vertex/claude-sonnet-5-5',
    serviceTier: 'priority',
    uncachedInputTokens: 100_000,
    cacheWrite5mTokens: 100_000,
    cacheWrite1hTokens: 100_000,
    cacheReadTokens: 100_000,
    outputTokens: 10_000,
  });
  if (VERTEX_PRIORITY_MULTIPLIER !== 1.8 || vp.serviceTierMultiplier !== 1.8 || vp.pricingTier !== 'vertex_priority') {
    fail(`Vertex Priority 1.8x invariant failed: ${JSON.stringify(vp)}`);
  }
  const directGemPrio = calculateTurnEconomics({
    model: 'gemini-3.1-pro',
    serviceTier: 'priority',
    uncachedInputTokens: 100_000,
  });
  if (directGemPrio.serviceTierMultiplier !== 1 || directGemPrio.pricingTier !== 'standard') {
    fail(`Direct Gemini priority must not apply Vertex 1.8x: ${JSON.stringify(directGemPrio)}`);
  }
  const vertexGemPrio = calculateTurnEconomics({
    model: 'vertex/gemini-3.1-pro',
    serviceTier: 'priority',
    uncachedInputTokens: 100_000,
  });
  if (vertexGemPrio.serviceTierMultiplier !== 1.8 || vertexGemPrio.pricingTier !== 'vertex_priority') {
    fail(`Vertex Gemini priority must apply 1.8x: ${JSON.stringify(vertexGemPrio)}`);
  }
  const fastLegacy = calculateTurnEconomics({
    model: 'claude-sonnet-5-5',
    fastMode: true,
    uncachedInputTokens: 100_000,
  });
  if (fastLegacy.serviceTierMultiplier !== 1) {
    fail(`Legacy fastMode must not apply 2x multiplier: got ${fastLegacy.serviceTierMultiplier}`);
  }
  if (inferProviderFromModel('gemini-9-unknown') !== 'gemini' || lookupModelPricing('gemini-9-unknown').provider !== 'gemini') {
    fail('Unknown gemini-* model must fall back to gemini provider, never openai');
  }
  const badTok = calculateTurnEconomics({ model: 'claude-sonnet-4-5', uncachedInputTokens: '200001' });
  if (badTok.valid !== false || badTok.cliff !== null) {
    fail('Malformed string token count must fail closed without bypassing cliff');
  }
}

function runUnitTests() {
  execFileSync('npm', ['test'], {
    cwd: REPO_ROOT,
    stdio: 'inherit',
  });
}

function checkTarballAndIsolatedCli(pkg) {
  const workDir = mkdtempSync(join(tmpdir(), 'cacheaudit-preflight-'));
  try {
    const packStdout = execFileSync(
      'npm',
      ['pack', '--json', '--pack-destination', workDir],
      { cwd: REPO_ROOT, encoding: 'utf8' }
    );
    const packList = JSON.parse(packStdout);
    if (!Array.isArray(packList) || packList.length !== 1) {
      fail('npm pack --json did not return exactly 1 tarball record');
    }
    const info = packList[0];
    const tgzPath = join(workDir, info.filename);
    if (!existsSync(tgzPath)) fail(`Expected tarball missing at ${tgzPath}`);

    const tarballBytes = statSync(tgzPath).size;
    if (tarballBytes > MAX_TARBALL_BYTES) {
      fail(`Tarball size ${tarballBytes}B exceeds budget ${MAX_TARBALL_BYTES}B`);
    }
    if (info.unpackedSize > MAX_UNPACKED_BYTES) {
      fail(`Unpacked size ${info.unpackedSize}B exceeds budget ${MAX_UNPACKED_BYTES}B`);
    }

    const packedFiles = (info.files || []).map((f) => f.path);
    const disallowed = packedFiles.filter(
      (p) =>
        !ALLOWED_TARBALL_EXACT.has(p) &&
        !ALLOWED_TARBALL_PREFIXES.some((prefix) => p.startsWith(prefix))
    );
    if (disallowed.length > 0) {
      fail(`Disallowed files in npm tarball: ${disallowed.join(', ')}`);
    }

    const extractDir = join(workDir, 'extracted');
    const emptyClaudeDir = join(workDir, 'empty-claude');
    const emptyCodexDir = join(workDir, 'empty-codex');
    mkdirSync(extractDir, { recursive: true });
    mkdirSync(emptyClaudeDir, { recursive: true });
    mkdirSync(emptyCodexDir, { recursive: true });

    execFileSync('tar', ['-xzf', tgzPath, '-C', extractDir]);
    const unpackedPkgDir = join(extractDir, 'package');
    const unpackedBin = join(unpackedPkgDir, 'bin', 'cacheaudit.mjs');
    if (!existsSync(unpackedBin)) fail('Unpacked tarball missing bin/cacheaudit.mjs');

    const versionOut = execFileSync(process.execPath, [unpackedBin, '--version'], {
      cwd: workDir,
      encoding: 'utf8',
    }).trim();
    if (versionOut !== `cacheaudit ${pkg.version}`) {
      fail(`Unexpected --version output: "${versionOut}" (expected "cacheaudit ${pkg.version}")`);
    }

    const helpOut = execFileSync(process.execPath, [unpackedBin, '--help'], {
      cwd: workDir,
      encoding: 'utf8',
    });
    for (const flag of ['--probe', '--analyze', '--compare', '--share-card', '--verify-receipt', '--stream', '--no-stream']) {
      if (!helpOut.includes(flag)) fail(`--help output missing ${flag}`);
    }
    if (!/offline-first/i.test(helpOut) || !/ZERO unsolicited telemetry/i.test(helpOut) || !/--base-url/.test(helpOut)) {
      fail('--help output missing honest network boundary statement');
    }

    const analyzeOut = execFileSync(
      process.execPath,
      [
        unpackedBin,
        '--analyze',
        '--claude-dir',
        emptyClaudeDir,
        '--codex-dir',
        emptyCodexDir,
        '--json',
      ],
      { cwd: workDir, encoding: 'utf8' }
    );
    const analyzeReport = JSON.parse(analyzeOut);
    if (analyzeReport.mode !== 'analyze') {
      fail(`Unexpected --analyze --json mode: ${analyzeReport.mode}`);
    }

    const compareFixturePath = join(workDir, 'compare-smoke.json');
    writeFileSync(
      compareFixturePath,
      JSON.stringify([
        {
          mode: 'probe',
          provider: 'anthropic',
          endpoint: 'https://gw-pass.example.com/v1/messages',
          resolvedModel: 'claude-sonnet-5-5',
          verdict: 'pass',
          metrics: {
            cachePassThroughRatio: 0.99,
            effectiveDiscountRatio: 0.94,
            effectiveInputMultiplier: 0.06,
            ttftTurn1Ms: 700,
            ttftTurn2Ms: 200,
          },
        },
        {
          mode: 'probe',
          provider: 'anthropic',
          endpoint: 'https://gw-skim.example.com/v1/messages',
          resolvedModel: 'claude-sonnet-5-5',
          verdict: 'skimming',
          metrics: {
            cachePassThroughRatio: 0,
            effectiveDiscountRatio: 0,
            effectiveInputMultiplier: 1.0,
            ttftTurn1Ms: 800,
            ttftTurn2Ms: 250,
          },
        },
      ]),
      'utf8'
    );
    const compareOut = execFileSync(
      process.execPath,
      [unpackedBin, '--compare', '--input', compareFixturePath, '--json'],
      { cwd: workDir, encoding: 'utf8' }
    );
    const compareReport = JSON.parse(compareOut);
    if (
      compareReport.mode !== 'compare' ||
      compareReport.summary?.totalGateways !== 2 ||
      compareReport.entries?.[0]?.verdict !== 'pass' ||
      compareReport.entries?.[1]?.verdict !== 'skimming'
    ) {
      fail('Unexpected --compare --json smoke output from unpacked tarball');
    }

    return {
      filename: info.filename,
      fileCount: packedFiles.length,
      tarballBytes,
      unpackedBytes: info.unpackedSize,
      versionOut,
    };
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

const skipTests = process.argv.includes('--skip-tests');
const checkGitRelease = process.argv.includes('--check-git-release');
if (skipTests) {
  fail('--skip-tests is disallowed for release preflight; full test suite must execute before PREFLIGHT_PASS');
}

function checkGitReleaseReadiness(pkg) {
  const remoteArg = process.argv.find((a) => a.startsWith('--remote='));
  const remoteName = remoteArg ? remoteArg.slice('--remote='.length) : 'origin';
  const sinceArg = process.argv.find((a) => a.startsWith('--since='));
  const revRange = sinceArg ? `${sinceArg.slice('--since='.length)}..HEAD` : 'HEAD';
  const remoteUrl = execFileSync('git', ['remote', 'get-url', remoteName], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  }).trim();
  const repoSlugMatch = (u) => {
    const m = String(u || '').match(/github\.com[:/]([^/]+\/[^/]+?)(?:\.git)?$/i);
    return m ? m[1].toLowerCase() : null;
  };
  const remoteSlug = repoSlugMatch(remoteUrl);
  const pkgSlug = repoSlugMatch(pkg.repository?.url);
  if (!remoteSlug || !pkgSlug || remoteSlug !== pkgSlug) {
    fail(
      `Git remote "${remoteName}" slug (${remoteSlug || remoteUrl}) does not match package.json repository.url (${pkgSlug || pkg.repository?.url}); npm OIDC --provenance will fail`
    );
  }
  const logOut = execFileSync(
    'git',
    ['log', revRange, '--format=%H %an <%ae> %s'],
    { cwd: REPO_ROOT, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 }
  );
  const hits = [];
  for (const line of logOut.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const norm = normalizeScanText(line);
    for (const rule of FORBIDDEN_PATTERNS) {
      if (rule.re.test(norm)) {
        hits.push(`${line.slice(0, 12)}:${rule.name}`);
      }
    }
  }
  if (hits.length > 0) {
    fail(
      `Git history air-gap leak detected in ${revRange} (${hits.length} commit/rule matches, e.g. ${hits.slice(0, 5).join(', ')}); scrub history into clean release commit before tagging`
    );
  }
  return { remoteName, remoteSlug, revRange, historyScanned: true };
}

const pkg = checkPackageMetadata();
const scannedCount = checkBrandFirewallAndSecrets();
const gitRelease = checkGitRelease ? checkGitReleaseReadiness(pkg) : null;
await checkPricingInvariants();
runUnitTests();
const tarballSummary = checkTarballAndIsolatedCli(pkg);

console.log(
  JSON.stringify(
    {
      status: 'PREFLIGHT_PASS',
      package: `${pkg.name}@${pkg.version}`,
      zeroDependencies: true,
      networkBoundary: 'offline-first; ZERO unsolicited telemetry (--probe hits only user-specified --base-url)',
      pricingInvariantsVerified: true,
      scannedFiles: scannedCount,
      gitReleaseVerified: Boolean(gitRelease),
      testsExecuted: true,
      tarball: tarballSummary,
    },
    null,
    2
  )
);
