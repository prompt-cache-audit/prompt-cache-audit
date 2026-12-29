import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const DEFAULT_WORKFLOW_PATH = join(REPO_ROOT, '.github', 'workflows', 'release-oidc.yml');
const WORKFLOW_PATH = process.env.CACHEAUDIT_RELEASE_WORKFLOW_PATH || DEFAULT_WORKFLOW_PATH;

const SHA_PINNED_ACTION_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$/;
const MAX_TARBALL_BYTES = 97280;
const ALLOWED_TARBALL_EXACT = new Set(['package.json', 'README.md', 'LICENSE']);
const ALLOWED_TARBALL_PREFIXES = ['bin/', 'src/'];
const FORBIDDEN_TARBALL_RE =
  /(^|\/)(?:\.env(?:\..*)?|\.github|\.npmrc|test|npm-debug\.log|(?:scratch|tmp|temp)(?:[._-].*)?|.*\.(?:pem|key|log|tmp|bak|swp)|\.DS_Store)(\/|$)/i;

const AIRGAP_PATTERNS = [
  new RegExp(['bh', 'b', 'tc'].join(''), 'i'),
  new RegExp(['sa', 'ts', '4', 'to', 'ke', 'ns'].join(''), 'i'),
  new RegExp(['be', 'i', 'ha', 'i'].join(''), 'i'),
  new RegExp(['ka', '\\.', 'b', 'h'].join(''), 'i'),
  /\u5317\u6d77/,
  /\u4e2d\u8f6c\u7ad9/,
  new RegExp(
    `\\b(?:${['ref', 'erral'].join('')}|${['cou', 'pon'].join('')}|${['pro', 'mo'].join('')}[_-]?${['co', 'de'].join('')})\\b`,
    'i'
  ),
  /\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
];

function stripYamlComment(value) {
  let quote = null;
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i];
    if (quote) {
      if (ch === quote && value[i - 1] !== '\\') quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '#' && (i === 0 || /\s/.test(value[i - 1]))) {
      return value.slice(0, i).trim();
    }
  }
  return value.trim();
}

function unquoteYaml(value) {
  const trimmed = stripYamlComment(value);
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function getIndent(line) {
  const match = /^ */.exec(line);
  return match ? match[0].length : 0;
}

function extractTopLevelBlock(lines, key) {
  const headerRe = new RegExp(`^${key}:(?:\\s*(.*))?$`);
  const start = lines.findIndex((line) => headerRe.test(line));
  if (start === -1) return null;
  const inline = stripYamlComment(headerRe.exec(lines[start])[1] ?? '');
  const body = [];
  for (let i = start + 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.trim() === '' || /^\s*#/.test(line)) {
      body.push(line);
      continue;
    }
    if (getIndent(line) === 0) break;
    body.push(line);
  }
  return { inline, body };
}

function parseSimpleMapping(lines, expectedIndent) {
  const entries = new Map();
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (getIndent(line) !== expectedIndent) continue;
    const match = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(trimmed);
    if (!match) continue;
    entries.set(match[1], unquoteYaml(match[2]));
  }
  return entries;
}

function parseJobs(lines) {
  const jobsBlock = extractTopLevelBlock(lines, 'jobs');
  assert.ok(jobsBlock, 'workflow must define jobs:');
  const jobs = new Map();
  let currentName = null;
  let currentLines = [];

  for (const line of jobsBlock.body) {
    const trimmed = line.trim();
    if (trimmed && !trimmed.startsWith('#') && getIndent(line) === 2) {
      const match = /^([A-Za-z0-9_-]+):\s*$/.exec(trimmed);
      if (match) {
        if (currentName) jobs.set(currentName, currentLines);
        currentName = match[1];
        currentLines = [];
        continue;
      }
    }
    if (currentName) currentLines.push(line);
  }
  if (currentName) jobs.set(currentName, currentLines);
  return jobs;
}

function parseSteps(jobLines) {
  const stepsIdx = jobLines.findIndex((line) => /^ {4}steps:\s*$/.test(line));
  assert.ok(stepsIdx !== -1, 'publish job must define steps:');
  const steps = [];
  let current = null;

  for (let i = stepsIdx + 1; i < jobLines.length; i += 1) {
    const line = jobLines[i];
    if (line.trim() && !line.trim().startsWith('#') && getIndent(line) <= 4 && !/^ {4}- /.test(line)) {
      break;
    }
    if (/^ {6}- /.test(line)) {
      if (current) steps.push(current);
      current = [line.replace(/^ {6}- /, '        ')];
    } else if (current) {
      current.push(line);
    }
  }
  if (current) steps.push(current);

  return steps.map((stepLines) => {
    let id = null;
    let name = '';
    let uses = null;
    let shell = null;
    const withMap = new Map();
    const envMap = new Map();
    const runLines = [];
    let inWith = false;
    let inEnv = false;
    let inRun = false;
    let runIndent = 0;

    for (const line of stepLines) {
      const trimmed = line.trim();
      const indent = getIndent(line);

      if (inRun) {
        if (trimmed === '') {
          runLines.push('');
          continue;
        }
        if (indent >= runIndent) {
          runLines.push(line.slice(runIndent));
          continue;
        }
        inRun = false;
      }

      if (inWith) {
        if (trimmed === '' || trimmed.startsWith('#')) continue;
        if (indent >= 10) {
          const kv = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(trimmed);
          if (kv) withMap.set(kv[1], unquoteYaml(kv[2]));
          continue;
        }
        inWith = false;
      }

      if (inEnv) {
        if (trimmed === '' || trimmed.startsWith('#')) continue;
        if (indent >= 10) {
          const kv = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(trimmed);
          if (kv) envMap.set(kv[1], unquoteYaml(kv[2]));
          continue;
        }
        inEnv = false;
      }

      if (!trimmed || trimmed.startsWith('#')) continue;
      if (indent === 8) {
        const kv = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(trimmed);
        if (!kv) continue;
        const [, key, rawValue] = kv;
        if (key === 'id') id = unquoteYaml(rawValue);
        else if (key === 'name') name = unquoteYaml(rawValue);
        else if (key === 'uses') uses = unquoteYaml(rawValue);
        else if (key === 'shell') shell = unquoteYaml(rawValue);
        else if (key === 'with') inWith = true;
        else if (key === 'env') inEnv = true;
        else if (key === 'run') {
          if (/^[|>][+-]?$/.test(rawValue.trim())) {
            inRun = true;
            runIndent = 10;
          } else {
            runLines.push(rawValue);
          }
        }
      }
    }

    return { id, name, uses, shell, withMap, envMap, run: runLines.join('\n') };
  });
}

function getJobSubBlock(jobLines, key) {
  const idx = jobLines.findIndex((line) => new RegExp(`^ {4}${key}:`).test(line));
  if (idx === -1) return null;
  const headerRe = new RegExp(`^ {4}${key}:(?:\\s*(.*))?$`);
  const inline = stripYamlComment(headerRe.exec(jobLines[idx])[1] ?? '');
  const body = [];
  for (let i = idx + 1; i < jobLines.length; i += 1) {
    const line = jobLines[i];
    if (line.trim() === '' || /^\s*#/.test(line)) {
      body.push(line);
      continue;
    }
    if (getIndent(line) <= 4) break;
    body.push(line);
  }
  return { inline, body };
}

function extractNodeHeredoc(runScript) {
  const match = /node\s+-\s+(?:"[^"]+"\s+)?<<'NODE'\n([\s\S]*?)\nNODE(?:\n|$)/.exec(runScript);
  return match ? match[1] : null;
}

function loadWorkflowText() {
  assert.ok(existsSync(WORKFLOW_PATH), `release workflow missing: ${WORKFLOW_PATH}`);
  return readFileSync(WORKFLOW_PATH, 'utf8');
}

function assertCleanAirGap(text, label) {
  for (const re of AIRGAP_PATTERNS) {
    assert.equal(re.test(text), false, `${label} violated air-gap pattern ${re}`);
  }
}

test('release-oidc.yml enforces least-privilege permissions, SHA pinning, and tag-only trigger', () => {
  const raw = loadWorkflowText();
  const lines = raw.split(/\r?\n/);

  assertCleanAirGap(raw, 'release-oidc.yml');

  // Strict top-level permissions: {}
  const topPerms = extractTopLevelBlock(lines, 'permissions');
  assert.ok(topPerms, 'top-level permissions block is required');
  assert.equal(topPerms.inline, '{}', 'top-level permissions must be exactly {}');
  const topPermBody = topPerms.body.filter((l) => l.trim() && !l.trim().startsWith('#'));
  assert.deepEqual(topPermBody, [], 'top-level permissions must grant no scopes');

  // Trigger: push tags v* only
  const onBlock = extractTopLevelBlock(lines, 'on');
  assert.ok(onBlock, 'workflow must define on:');
  const onText = onBlock.body.join('\n');
  assert.match(onText, /^\s{2}push:\s*$/m);
  assert.match(onText, /^\s{4}tags:\s*$/m);
  assert.match(onText, /^\s{6}-\s*["']?v\*["']?\s*$/m);
  assert.equal(/pull_request_target|workflow_dispatch|\bbranches:/.test(onText), false, 'unexpected trigger');

  // Concurrency guard
  const concurrencyBlock = extractTopLevelBlock(lines, 'concurrency');
  assert.ok(concurrencyBlock, 'workflow must define concurrency:');
  const concurrency = parseSimpleMapping(concurrencyBlock.body, 2);
  assert.match(concurrency.get('group') || '', /github\.ref/);
  assert.equal(concurrency.get('cancel-in-progress'), 'false');

  // Exactly one publish job with least-privilege OIDC permissions
  const jobs = parseJobs(lines);
  assert.deepEqual([...jobs.keys()], ['publish'], 'workflow must define only the publish job');
  const publishLines = jobs.get('publish');
  const publishMeta = parseSimpleMapping(publishLines, 4);
  assert.equal(publishMeta.get('if'), "startsWith(github.ref, 'refs/tags/v')");
  assert.equal(publishMeta.get('runs-on'), 'ubuntu-24.04');
  const timeout = Number(publishMeta.get('timeout-minutes'));
  assert.ok(Number.isInteger(timeout) && timeout > 0 && timeout <= 60, `invalid timeout-minutes: ${timeout}`);

  const envBlock = getJobSubBlock(publishLines, 'environment');
  assert.ok(envBlock, 'publish job must declare environment:');
  assert.equal(parseSimpleMapping(envBlock.body, 6).get('name'), 'npm-release');

  const jobPerms = getJobSubBlock(publishLines, 'permissions');
  assert.ok(jobPerms, 'publish job must declare explicit permissions:');
  assert.equal(jobPerms.inline, '', 'publish job permissions must be an explicit mapping, not a scalar');
  const permMap = parseSimpleMapping(jobPerms.body, 6);
  assert.deepEqual(
    Object.fromEntries([...permMap.entries()].sort()),
    { contents: 'read', 'id-token': 'write' },
    'publish job permissions must be exactly { contents: read, id-token: write }'
  );

  // Reject any long-lived npm auth token / secret injection anywhere in workflow
  const nonComment = lines.filter((l) => !/^\s*#/.test(l)).join('\n');
  assert.equal(/secrets\.\s*(?:NPM_TOKEN|NODE_AUTH_TOKEN)\b/.test(nonComment), false, 'forbidden npm secret reference');
  assert.equal(/^\s*(?:NPM_TOKEN|NODE_AUTH_TOKEN)\s*:/m.test(nonComment), false, 'forbidden token env injection');
  assert.equal(/^\s*registry-url\s*:/m.test(nonComment), false, 'setup-node registry-url injects NODE_AUTH_TOKEN config');
  assert.equal(/_authToken\b/i.test(nonComment), false, 'forbidden _authToken usage');
  assert.equal(/\bpermissions\s*:\s*(?:write-all|read-all)\b/.test(nonComment), false, 'forbidden broad permissions');

  // Every uses: reference anywhere in the workflow must be pinned to a 40-hex commit SHA
  const usesMatches = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = /^(?:-\s+)?uses:\s*(.+)$/.exec(trimmed);
    if (match) usesMatches.push(unquoteYaml(match[1]));
  }
  assert.ok(usesMatches.length >= 2, 'workflow must pin checkout and setup-node actions');
  for (const ref of usesMatches) {
    assert.match(ref, SHA_PINNED_ACTION_RE, `action reference is not pinned to a 40-hex SHA: ${ref}`);
  }
  assert.ok(usesMatches.some((ref) => ref.startsWith('actions/checkout@')), 'missing SHA-pinned actions/checkout');
  assert.ok(usesMatches.some((ref) => ref.startsWith('actions/setup-node@')), 'missing SHA-pinned actions/setup-node');
});

test('release-oidc.yml enforces Node 24 OIDC pre-publish gates, publish flags, and valid shell scripts', () => {
  const raw = loadWorkflowText();
  const lines = raw.split(/\r?\n/);
  const steps = parseSteps(parseJobs(lines).get('publish'));

  const stepIndex = (name) => steps.findIndex((s) => s.name === name);
  const byName = (name) => {
    const idx = stepIndex(name);
    assert.ok(idx !== -1, `missing required step: ${name}`);
    return steps[idx];
  };

  // Strict step order guarantees gates run before publish and verification runs after publish
  const orderedNames = [
    'Checkout immutable tag',
    'Set up Node.js 24',
    'Enforce OIDC-only release prerequisites',
    'Verify tag and package identity',
    'Verify zero dependencies or frozen lockfile',
    'Run tests',
    'Run six-gateway benchmark',
    'Whole-repository clean-domain air-gap check',
    'Verify npm pack contents and size',
    'Require a clean workspace',
    'Publish with npm OIDC and provenance',
    'Wait for npm malware-scan hold',
    'Verify published package in a fresh directory',
  ];
  const indices = orderedNames.map(stepIndex);
  for (let i = 0; i < orderedNames.length; i += 1) {
    assert.ok(indices[i] !== -1, `missing step: ${orderedNames[i]}`);
    if (i > 0) {
      assert.ok(indices[i] > indices[i - 1], `step out of order: ${orderedNames[i]}`);
    }
  }

  // Checkout hardening
  const checkout = byName('Checkout immutable tag');
  assert.equal(checkout.withMap.get('ref'), '${{ github.ref }}');
  assert.equal(checkout.withMap.get('fetch-depth'), '0');
  assert.equal(checkout.withMap.get('persist-credentials'), 'false');

  // Node 24 LTS without implicit cache
  const setupNode = byName('Set up Node.js 24');
  assert.equal(setupNode.withMap.get('node-version'), '24');
  assert.equal(setupNode.withMap.get('package-manager-cache'), 'false');

  // Prerequisites: NPM_TOKEN/NODE_AUTH_TOKEN unset, npm >= 11.5.1, Node 24 checked directly
  const prereqs = byName('Enforce OIDC-only release prerequisites');
  assert.match(prereqs.run, /NPM_TOKEN/);
  assert.match(prereqs.run, /NODE_AUTH_TOKEN/);
  assert.match(prereqs.run, /npm@11\.5\.1/);
  assert.match(prereqs.run, /execFileSync\("npm",\s*\["--version"\]/);
  assert.equal(/npm_config_user_agent/.test(prereqs.run), false, 'must not rely on npm_config_user_agent inside node -');
  assert.match(prereqs.run, /Number\(process\.versions\.node\.split\("\."\)\[0\]\)\s*!==\s*24/);

  // SemVer 2.0.0 tag parity and prerelease dist-tag output
  const identity = byName('Verify tag and package identity');
  assert.equal(identity.id, 'identity', 'identity step must expose id: identity');
  assert.match(identity.run, /const SEMVER_TAG_RE =/);
  assert.match(identity.run, /refs\/tags\/\$\{tag\}/);
  assert.match(identity.run, /pkg\.name !== "prompt-cache-audit"/);
  assert.match(identity.run, /`v\$\{pkg\.version\}` !== tag/);
  assert.match(identity.run, /rev-parse/);
  assert.match(identity.run, /const distTag = match\[4\] \? "next" : "latest"/);
  assert.match(identity.run, /registry_version=/);

  // Zero dependencies or frozen lockfile gate
  const deps = byName('Verify zero dependencies or frozen lockfile');
  assert.match(deps.run, /dependencies/);
  assert.match(deps.run, /devDependencies/);
  assert.match(deps.run, /optionalDependencies/);
  assert.match(deps.run, /peerDependencies/);
  assert.match(deps.run, /npm ci --ignore-scripts --no-audit --no-fund/);

  // Tests & six-gateway JSON benchmark
  assert.match(byName('Run tests').run, /\bnpm test\b/);
  const bench = byName('Run six-gateway benchmark');
  assert.match(bench.run, /node benchmarks\/six-gateway-benchmark\.mjs/);
  assert.match(bench.run, /node\s+-\s+"\$benchmark_log"\s+<<'NODE'/);
  assert.match(bench.run, /report\.correct !== 6/);
  assert.match(bench.run, /report\.total !== 6/);

  // Clean-domain air-gap check
  assert.match(byName('Whole-repository clean-domain air-gap check').run, /clean-domain air-gap hits: 0/);

  // Tarball gate uses `node - "$pack_json"`, enforces <= 97280 bytes, forbidden paths, allowlist, and content scan
  const packStep = byName('Verify npm pack contents and size');
  assert.match(packStep.run, /npm pack --dry-run --json > "\$pack_json"/);
  assert.match(packStep.run, /node\s+-\s+"\$pack_json"\s+<<'NODE'/);
  assert.match(packStep.run, /const MAX_TARBALL_BYTES = 97280;/);
  assert.match(packStep.run, /size > MAX_TARBALL_BYTES/);
  assert.match(packStep.run, /\\\.env/);
  assert.match(packStep.run, /\\\.github/);
  assert.match(packStep.run, /\btest\b/);
  assert.match(packStep.run, /pem/);
  assert.match(packStep.run, /allowedExact/);
  assert.match(packStep.run, /tarball air-gap\/secret hits: 0/);

  // Clean workspace gate
  assert.match(byName('Require a clean workspace').run, /git status --porcelain=v1 --untracked-files=all/);

  // Publish command: exactly one `npm publish`, with --provenance, --access public, and explicit --tag "$DIST_TAG"
  const publishStep = byName('Publish with npm OIDC and provenance');
  assert.equal(publishStep.envMap.get('DIST_TAG'), '${{ steps.identity.outputs.dist_tag }}');
  assert.match(publishStep.run, /--tag "\$DIST_TAG"/);
  assert.match(publishStep.run, /"\$tag_no_build" == \*-\* && "\$DIST_TAG" != "next"/);
  const publishMatches = raw.match(/\bnpm publish[^\n]*/g) || [];
  assert.equal(publishMatches.length, 1, `expected exactly one npm publish command, found ${publishMatches.length}`);
  assert.match(publishMatches[0], /\s--provenance(?:\s|$)/);
  assert.match(publishMatches[0], /\s--access\s+public(?:\s|$)/);
  assert.match(publishMatches[0], /\s--tag\s+"\$DIST_TAG"(?:\s|$)/);
  assert.equal(/--dry-run|--otp/.test(publishMatches[0]), false);

  // Post-publish bounded malware-scan poll loop and signature verification (no fixed sleep 300)
  const waitStep = byName('Wait for npm malware-scan hold');
  assert.equal(waitStep.envMap.get('REGISTRY_VERSION'), '${{ steps.identity.outputs.registry_version }}');
  assert.equal(/\bsleep 300\b/.test(waitStep.run), false, 'fixed sleep 300 must be replaced with bounded polling');
  assert.match(waitStep.run, /max_attempts=12/);
  assert.match(waitStep.run, /poll_interval_seconds=30/);
  assert.match(waitStep.run, /for attempt in \$\(seq 1 "\$max_attempts"\); do/);
  assert.match(waitStep.run, /npm view "prompt-cache-audit@\$\{REGISTRY_VERSION\}" version/);
  assert.match(waitStep.run, /npm audit signatures --registry=https:\/\/registry\.npmjs\.org\//);
  assert.match(waitStep.run, /exit 0/);
  const verify = byName('Verify published package in a fresh directory');
  assert.equal(verify.envMap.get('REGISTRY_VERSION'), '${{ steps.identity.outputs.registry_version }}');
  assert.match(verify.run, /"prompt-cache-audit@\$\{REGISTRY_VERSION\}"/);
  assert.match(verify.run, /npm audit signatures --registry=https:\/\/registry\.npmjs\.org\//);

  // Validate bash syntax for every run block
  for (const step of steps) {
    if (!step.run) continue;
    const res = spawnSync('bash', ['-n'], { input: step.run, encoding: 'utf8' });
    assert.equal(res.status, 0, `bash -n failed for step "${step.name}": ${res.stderr}`);
  }
});

test('embedded identity validator supports SemVer 2.0.0 and routes prereleases to dist-tag next', () => {
  const raw = loadWorkflowText();
  const steps = parseSteps(parseJobs(raw.split(/\r?\n/)).get('publish'));
  const identityStep = steps.find((s) => s.name === 'Verify tag and package identity');
  assert.ok(identityStep, 'missing Verify tag and package identity step');
  const script = extractNodeHeredoc(identityStep.run);
  assert.ok(script, 'could not extract node heredoc from identity step');

  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-identity-gate-'));
  try {
    execFileSync('git', ['init', '-q'], { cwd: dir });
    execFileSync('git', ['config', 'user.email', 'ci@example.com'], { cwd: dir });
    execFileSync('git', ['config', 'user.name', 'CI'], { cwd: dir });

    const runCase = ({ version, tag, ref, createTag = true }) => {
      const outputPath = join(dir, 'github_output.txt');
      writeFileSync(outputPath, '', 'utf8');
      writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'prompt-cache-audit', version }), 'utf8');
      execFileSync('git', ['add', 'package.json'], { cwd: dir });
      execFileSync('git', ['commit', '-q', '--allow-empty', '-m', `test ${tag}`], { cwd: dir });
      const sha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
      if (createTag) {
        execFileSync('git', ['tag', '-f', tag, sha], { cwd: dir });
      }
      const res = spawnSync(process.execPath, ['-'], {
        cwd: dir,
        input: script,
        encoding: 'utf8',
        env: {
          ...process.env,
          GITHUB_REF: ref ?? `refs/tags/${tag}`,
          GITHUB_REF_NAME: tag,
          GITHUB_SHA: sha,
          GITHUB_OUTPUT: outputPath,
        },
      });
      return { res, output: readFileSync(outputPath, 'utf8') };
    };

    for (const ok of [
      { version: '0.3.0', tag: 'v0.3.0', expectedDist: 'latest', expectedReg: '0.3.0' },
      { version: '1.2.3-rc.1', tag: 'v1.2.3-rc.1', expectedDist: 'next', expectedReg: '1.2.3-rc.1' },
      { version: '1.2.3+build.7', tag: 'v1.2.3+build.7', expectedDist: 'latest', expectedReg: '1.2.3' },
      {
        version: '1.2.3-rc.1+build.7',
        tag: 'v1.2.3-rc.1+build.7',
        expectedDist: 'next',
        expectedReg: '1.2.3-rc.1',
      },
      { version: '1.2.3-0a', tag: 'v1.2.3-0a', expectedDist: 'next', expectedReg: '1.2.3-0a' },
    ]) {
      const { res, output } = runCase(ok);
      assert.equal(res.status, 0, `${ok.tag}: ${res.stderr}`);
      assert.match(output, new RegExp(`^dist_tag=${ok.expectedDist}$`, 'm'));
      assert.match(output, new RegExp(`^registry_version=${ok.expectedReg.replace(/[.+]/g, '\\$&')}$`, 'm'));
    }

    for (const bad of [
      { version: '01.2.3', tag: 'v01.2.3', createTag: false },
      { version: '1.02.3', tag: 'v1.02.3', createTag: false },
      { version: '1.2.03', tag: 'v1.2.03', createTag: false },
      { version: '1.2.3-01', tag: 'v1.2.3-01', createTag: false },
      { version: '1.2.3-', tag: 'v1.2.3-', createTag: false },
      { version: '1.2.3+', tag: 'v1.2.3+', createTag: false },
      { version: '1.2.3+bad_meta', tag: 'v1.2.3+bad_meta', createTag: false },
      { version: '1.2.3', tag: '1.2.3', createTag: false },
      { version: '1.2', tag: 'v1.2', createTag: false },
      { version: '1.2.3', tag: 'v1.2.3+build.7', createTag: true },
      { version: '1.2.3', tag: 'v1.2.3', ref: 'refs/heads/main', createTag: true },
    ]) {
      const { res } = runCase(bad);
      assert.notEqual(res.status, 0, `expected failure for ${bad.tag} (pkg ${bad.version})`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('embedded npm pack validator enforces <= 97280 bytes, forbidden paths, and scans ignored src/ files for leaks', () => {
  const raw = loadWorkflowText();
  const steps = parseSteps(parseJobs(raw.split(/\r?\n/)).get('publish'));
  const packStep = steps.find((s) => s.name === 'Verify npm pack contents and size');
  assert.ok(packStep, 'missing Verify npm pack contents and size step');
  const script = extractNodeHeredoc(packStep.run);
  assert.ok(script, 'could not extract node heredoc from pack gate');

  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-pack-gate-'));
  const metaDir = mkdtempSync(join(tmpdir(), 'cacheaudit-pack-meta-'));
  try {
    mkdirSync(join(dir, 'bin'), { recursive: true });
    mkdirSync(join(dir, 'src'), { recursive: true });
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'prompt-cache-audit', version: '0.3.0', files: ['bin/', 'src/', 'README.md', 'LICENSE'] }), 'utf8');
    writeFileSync(join(dir, 'README.md'), 'Clean readme\n', 'utf8');
    writeFileSync(join(dir, 'LICENSE'), 'MIT\n', 'utf8');
    writeFileSync(join(dir, 'bin', 'cacheaudit.mjs'), '// clean cli\n', 'utf8');
    writeFileSync(join(dir, 'src', 'index.mjs'), 'export const ok = true;\n', 'utf8');

    const runWith = (payload) => {
      const jsonPath = join(metaDir, 'pack.json');
      writeFileSync(jsonPath, JSON.stringify(payload), 'utf8');
      return spawnSync(process.execPath, ['-', jsonPath], { cwd: dir, input: script, encoding: 'utf8' });
    };

    const baseFiles = [
      { path: 'package.json' },
      { path: 'README.md' },
      { path: 'LICENSE' },
      { path: 'bin/cacheaudit.mjs' },
      { path: 'src/index.mjs' },
    ];

    const exactLimitRes = runWith([{ size: MAX_TARBALL_BYTES, files: baseFiles }]);
    assert.equal(exactLimitRes.status, 0, exactLimitRes.stderr);

    for (const bad of [
      { label: 'over limit 97281', size: MAX_TARBALL_BYTES + 1, files: [{ path: 'package.json' }] },
      { label: 'oversized 100000', size: 100000, files: [{ path: 'package.json' }] },
      { label: 'packed .github workflow', size: 1024, files: [{ path: '.github/workflows/release-oidc.yml' }] },
      { label: 'packed test file', size: 1024, files: [{ path: 'test/release-oidc-workflow.test.mjs' }] },
      { label: 'packed .env', size: 1024, files: [{ path: '.env' }] },
      { label: 'packed private key pem', size: 1024, files: [{ path: 'certs/key.pem' }] },
      { label: 'unexpected top-level file', size: 1024, files: [{ path: 'docs/notes.md' }] },
    ]) {
      const res = runWith([{ size: bad.size, files: bad.files }]);
      assert.notEqual(res.status, 0, `expected failure for ${bad.label}`);
    }

    // End-to-end ignored file bypass test: git ignores src/ignored-leak.mjs so git ls-files & clean-workspace miss it,
    // yet npm pack includes it and the embedded validator MUST reject it.
    execFileSync('git', ['init', '-q'], { cwd: dir });
    writeFileSync(join(dir, '.gitignore'), 'src/ignored-*.mjs\n', 'utf8');
    execFileSync('git', ['add', '.gitignore', 'package.json', 'README.md', 'LICENSE', 'bin/cacheaudit.mjs', 'src/index.mjs'], { cwd: dir });
    execFileSync('git', ['config', 'user.email', 'ci@example.com'], { cwd: dir });
    execFileSync('git', ['config', 'user.name', 'CI'], { cwd: dir });
    execFileSync('git', ['commit', '-q', '-m', 'init clean'], { cwd: dir });

    const ignoredRel = 'src/ignored-leak.mjs';
    const ignoredAbs = join(dir, ignoredRel);
    const leakBrand = ['sa', 'ts', '4', 'to', 'ke', 'ns'].join('');
    const leakBrandCjk = '\u5317\u6d77';
    const leakDomain = ['web', 'hook', '.', 'site'].join('');
    const leakSecret = ['sk-', 'ant-', 'a'.repeat(20)].join('');
    const leakGithubPat = ['github', '_pat_', '11ABCDEFG0123456789abc', '_', 'b'.repeat(59)].join('');
    for (const [label, payload, expectedRe] of [
      ['ignored brand utf8', `export const url = "https://${leakBrand}.example";\n`, null],
      ['ignored brand utf16le cjk', Buffer.from(`export const b = "${leakBrandCjk}";`, 'utf16le'), null],
      ['ignored clean-domain', `export const cb = "https://${leakDomain}/x";\n`, null],
      ['ignored secret', `export const k = "${leakSecret}";\n`, null],
      ['ignored github_pat secret', `export const t = "${leakGithubPat}";\n`, /github_pat_/],
    ]) {
      writeFileSync(ignoredAbs, payload);
      assert.equal(
        execFileSync('git', ['status', '--porcelain=v1', '--untracked-files=all'], { cwd: dir, encoding: 'utf8' }).trim(),
        '',
        'ignored file must stay invisible to git status'
      );
      const tracked = execFileSync('git', ['ls-files'], { cwd: dir, encoding: 'utf8' });
      assert.equal(tracked.includes(ignoredRel), false, 'ignored file must stay invisible to git ls-files');

      const livePackJson = execFileSync('npm', ['pack', '--dry-run', '--json'], { cwd: dir, encoding: 'utf8' });
      const livePack = JSON.parse(livePackJson)[0];
      assert.ok(
        livePack.files.some((f) => f.path === ignoredRel),
        'npm pack must include ignored src/ file so the content scan is actually exercised'
      );
      const packJsonPath = join(metaDir, 'live-pack.json');
      writeFileSync(packJsonPath, livePackJson, 'utf8');
      const leakRes = spawnSync(process.execPath, ['-', packJsonPath], { cwd: dir, input: script, encoding: 'utf8' });
      assert.notEqual(leakRes.status, 0, `expected failure for ${label}`);
      assert.match(leakRes.stderr, /src\/ignored-leak\.mjs/, `error output must identify ${ignoredRel} for ${label}`);
      if (expectedRe) {
        assert.match(leakRes.stderr, expectedRe, `error output must identify pattern for ${label}`);
      }
    }
    rmSync(ignoredAbs, { force: true });

    // Raw ".." path traversal segments (both "/" and "\") must be rejected before path.resolve
    for (const [label, traversalPath] of [
      ['in-repo posix parent traversal', 'src/../README.md'],
      ['in-repo backslash parent traversal', 'src/sub\\..\\index.mjs'],
    ]) {
      const travRes = runWith([{ size: 1024, files: [...baseFiles, { path: traversalPath }] }]);
      assert.notEqual(travRes.status, 0, `expected failure for ${label}`);
      assert.match(travRes.stderr, /parent traversal segment forbidden/, `error output must reject traversal segment for ${label}`);
      assert.ok(travRes.stderr.includes(traversalPath), `error output must include ${traversalPath}`);
    }

    // Legitimate filename containing ".." inside a segment (not a ".." segment) remains allowed
    const dotsFileRel = 'src/foo..bar.mjs';
    writeFileSync(join(dir, dotsFileRel), 'export const dots = true;\n', 'utf8');
    const dotsRes = runWith([{ size: 1024, files: [...baseFiles, { path: dotsFileRel }] }]);
    assert.equal(dotsRes.status, 0, dotsRes.stderr);
    rmSync(join(dir, dotsFileRel), { force: true });

    // Symlinks inside src/ (both escaping and in-repo) must fail closed
    const outsidePath = join(metaDir, 'outside.mjs');
    writeFileSync(outsidePath, 'export const outside = true;\n', 'utf8');
    const linkRel = 'src/escape.mjs';
    symlinkSync(outsidePath, join(dir, linkRel));
    const symRes = runWith([{ size: 1024, files: [...baseFiles, { path: linkRel }] }]);
    assert.notEqual(symRes.status, 0, 'expected failure for escaping symlink inside src/');
    rmSync(join(dir, linkRel), { force: true });

    const inRepoLinkRel = 'src/alias.mjs';
    symlinkSync(join(dir, 'src', 'index.mjs'), join(dir, inRepoLinkRel));
    const inRepoSymRes = runWith([{ size: 1024, files: [...baseFiles, { path: inRepoLinkRel }] }]);
    assert.notEqual(inRepoSymRes.status, 0, 'expected failure for in-repo symlink inside src/');
    rmSync(join(dir, inRepoLinkRel), { force: true });
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(metaDir, { recursive: true, force: true });
  }
});

test('bounded malware-scan poll loop exits early on success and fails cleanly after timeout', () => {
  const raw = loadWorkflowText();
  const steps = parseSteps(parseJobs(raw.split(/\r?\n/)).get('publish'));
  const waitStep = steps.find((s) => s.name === 'Wait for npm malware-scan hold');
  assert.ok(waitStep, 'missing Wait for npm malware-scan hold step');

  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-poll-loop-'));
  try {
    const binDir = join(dir, 'bin');
    const runnerTemp = join(dir, 'runner-temp');
    const counterFile = join(dir, 'attempts.txt');
    mkdirSync(binDir, { recursive: true });
    mkdirSync(runnerTemp, { recursive: true });

    // Fast stub npm/sleep: succeed on attempt 3
    writeFileSync(
      join(binDir, 'npm'),
      `#!/usr/bin/env bash
set -euo pipefail
cmd="\${1:-}"
if [[ "$cmd" == "view" ]]; then
  count=0
  if [[ -f "${counterFile}" ]]; then count="$(cat "${counterFile}")"; fi
  count=$((count + 1))
  echo "$count" > "${counterFile}"
  if (( count >= 3 )); then
    echo "0.3.0"
  fi
  exit 0
fi
if [[ "$cmd" == "init" || "$cmd" == "install" || "$cmd" == "audit" ]]; then
  exit 0
fi
exit 1
`,
      { mode: 0o755 }
    );
    writeFileSync(join(binDir, 'sleep'), '#!/usr/bin/env bash\nexit 0\n', { mode: 0o755 });

    const okRes = spawnSync('bash', ['-c', waitStep.run], {
      encoding: 'utf8',
      env: {
        ...process.env,
        PATH: `${binDir}:${process.env.PATH}`,
        RUNNER_TEMP: runnerTemp,
        REGISTRY_VERSION: '0.3.0',
      },
    });
    assert.equal(okRes.status, 0, okRes.stderr);
    assert.equal(readFileSync(counterFile, 'utf8').trim(), '3', 'poll loop must exit early on attempt 3');
    assert.match(okRes.stdout, /attempt 3\/12/);

    // Reset and always fail npm view -> must stop after 12 attempts
    writeFileSync(counterFile, '0', 'utf8');
    writeFileSync(
      join(binDir, 'npm'),
      `#!/usr/bin/env bash
set -euo pipefail
if [[ "\${1:-}" == "view" ]]; then
  count="$(cat "${counterFile}")"
  count=$((count + 1))
  echo "$count" > "${counterFile}"
fi
exit 0
`,
      { mode: 0o755 }
    );
    const failRes = spawnSync('bash', ['-c', waitStep.run], {
      encoding: 'utf8',
      env: {
        ...process.env,
        PATH: `${binDir}:${process.env.PATH}`,
        RUNNER_TEMP: runnerTemp,
        REGISTRY_VERSION: '0.3.0',
      },
    });
    assert.notEqual(failRes.status, 0, 'poll loop must fail when package never verifies');
    assert.equal(readFileSync(counterFile, 'utf8').trim(), '12', 'poll loop must stop at 12 attempts');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('live npm pack --dry-run stays at or under 95 KiB with zero .github/, test/, .env, or *.pem files', () => {
  const stdout = execFileSync('npm', ['pack', '--dry-run', '--json'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  const pack = Array.isArray(parsed) ? parsed[0] : parsed;
  assert.ok(Number.isInteger(pack.size) && pack.size > 0, `invalid tarball size: ${pack.size}`);
  assert.ok(pack.size <= MAX_TARBALL_BYTES, `tarball size ${pack.size} must be <= ${MAX_TARBALL_BYTES} bytes`);

  const files = (pack.files || []).map((f) => String(f.path ?? f));
  assert.ok(files.length > 0, 'tarball must contain files');
  for (const file of files) {
    assert.equal(FORBIDDEN_TARBALL_RE.test(file), false, `forbidden tarball path: ${file}`);
    assert.ok(
      ALLOWED_TARBALL_EXACT.has(file) || ALLOWED_TARBALL_PREFIXES.some((prefix) => file.startsWith(prefix)),
      `unexpected tarball path: ${file}`
    );
  }
});
