#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$REPO_ROOT"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/verify-cacheaudit.XXXXXX")"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "[1/5] Doctor: checking runtime and entrypoints..."
for cmd in node npm tar; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "FAIL: missing required command: $cmd" >&2
    exit 1
  fi
done

node -e '
const [major] = process.versions.node.split(".").map(Number);
if (!Number.isInteger(major) || major < 22) {
  console.error(`FAIL: Node.js >=22.0.0 required, got ${process.versions.node}`);
  process.exit(1);
}
const fs = require("node:fs");
for (const rel of ["package.json", "bin/cacheaudit.mjs", "scripts/release-preflight.mjs"]) {
  if (!fs.existsSync(rel)) {
    console.error(`FAIL: missing required file: ${rel}`);
    process.exit(1);
  }
}
const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
if (Array.isArray(pkg.files) && pkg.files.some((f) => String(f).includes(".agents"))) {
  console.error("FAIL: package.json files must not include .agents/");
  process.exit(1);
}
'
echo "DOCTOR_OK node=$(node -v) npm=$(npm -v)"

echo "[2/5] Drive: running npm test..."
npm test
echo "TESTS_OK"

echo "[3/5] Drive: running offline --compare Markdown, SVG, and --strict smoke..."
FIXTURE="$TMP_DIR/compare-fixture.json"
DARK_SVG="$TMP_DIR/compare-dark.svg"
LIGHT_SVG="$TMP_DIR/compare-light.svg"
MD_OUT="$TMP_DIR/compare.md"

cat >"$FIXTURE" <<'EOF'
[
  {
    "mode": "probe",
    "provider": "anthropic",
    "endpoint": "https://gw-pass.example.com/v1/messages",
    "resolvedModel": "claude-sonnet-5-5",
    "verdict": "pass",
    "metrics": {
      "cachePassThroughRatio": 0.98,
      "effectiveDiscountRatio": 0.93,
      "effectiveInputMultiplier": 0.07,
      "ttftTurn1Ms": 680,
      "ttftTurn2Ms": 190
    }
  },
  {
    "mode": "probe",
    "provider": "anthropic",
    "endpoint": "https://gw-skim.example.com/v1/messages",
    "resolvedModel": "claude-sonnet-5-5",
    "verdict": "skimming",
    "metrics": {
      "cachePassThroughRatio": 0,
      "effectiveDiscountRatio": 0,
      "effectiveInputMultiplier": 1.0,
      "ttftTurn1Ms": 820,
      "ttftTurn2Ms": 260
    }
  }
]
EOF

node bin/cacheaudit.mjs --compare --input "$FIXTURE" >"$MD_OUT"
node bin/cacheaudit.mjs --compare --input "$FIXTURE" --share-card --theme dark --out "$DARK_SVG" >/dev/null
node bin/cacheaudit.mjs --compare --input "$FIXTURE" --share-card --theme light --out "$LIGHT_SVG" >/dev/null

set +e
node bin/cacheaudit.mjs --compare --input "$FIXTURE" --strict >/dev/null 2>&1
STRICT_RC=$?
set -e
if [[ "$STRICT_RC" -ne 2 ]]; then
  echo "FAIL: expected --compare --strict exit code 2 on skimming gateway, got $STRICT_RC" >&2
  exit 1
fi

node -e '
const fs = require("node:fs");
const [mdPath, darkPath, lightPath] = process.argv.slice(1);
const md = fs.readFileSync(mdPath, "utf8");
for (const expected of ["gw-pass.example.com", "gw-skim.example.com", "**PASS**", "**SKIMMING**"]) {
  if (!md.includes(expected)) {
    console.error(`FAIL: compare Markdown missing token: ${expected}`);
    process.exit(1);
  }
}
for (const svgPath of [darkPath, lightPath]) {
  const svg = fs.readFileSync(svgPath, "utf8");
  if (!svg.includes("<svg") || !svg.includes("</svg>")) {
    console.error(`FAIL: invalid SVG output: ${svgPath}`);
    process.exit(1);
  }
}
' "$MD_OUT" "$DARK_SVG" "$LIGHT_SVG"
echo "COMPARE_SMOKE_OK strict_rc=$STRICT_RC"

echo "[4/5] Drive: running release-preflight (tarball hygiene + unpacked CLI smoke)..."
PREFLIGHT_OUT="$TMP_DIR/preflight.json"
node scripts/release-preflight.mjs --skip-tests >"$PREFLIGHT_OUT"
node -e '
const fs = require("node:fs");
const report = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
if (report.status !== "PREFLIGHT_PASS") {
  console.error(`FAIL: unexpected preflight status: ${report.status}`);
  process.exit(1);
}
console.log(`PREFLIGHT_PASS pkg=${report.package} files=${report.tarball.fileCount} bytes=${report.tarball.tarballBytes}`);
' "$PREFLIGHT_OUT"

echo "[5/5] Evidence: checking verify-cacheaudit skill hygiene..."
node -e '
const fs = require("node:fs");
const path = require("node:path");
const skillDir = path.join(process.cwd(), ".agents", "skills", "verify-cacheaudit");
const cjkRe = /[\u3000-\u303f\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uff00-\uffef]/;
const nonAsciiRe = /[^\x00-\x7f]/;
const homePathRe = /\/Users\/[A-Za-z0-9._-]+|\/home\/[A-Za-z0-9._-]+/;
const extra = (process.env.CACHEAUDIT_EXTRA_FORBIDDEN || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean)
  .map((tok) => new RegExp(tok.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i"));

for (const name of fs.readdirSync(skillDir)) {
  const full = path.join(skillDir, name);
  if (!fs.statSync(full).isFile()) continue;
  const text = fs.readFileSync(full, "utf8");
  if (cjkRe.test(text) || nonAsciiRe.test(text)) {
    console.error(`FAIL: non-ASCII or CJK character found in ${name}`);
    process.exit(1);
  }
  if (homePathRe.test(text)) {
    console.error(`FAIL: hardcoded local home path found in ${name}`);
    process.exit(1);
  }
  for (const re of extra) {
    if (re.test(text)) {
      console.error(`FAIL: forbidden token matched in ${name}`);
      process.exit(1);
    }
  }
}
'
echo "SKILL_HYGIENE_OK"
echo "CLEANUP_OK (temp dir removed on exit)"
