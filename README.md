# cacheaudit

Zero-dependency Node.js CLI (`>=22`) for measuring LLM prompt-cache pass-through, auditing local `~/.claude` and `~/.codex` session logs, generating standalone SVG savings cards, and verifying Ed25519 gateway receipts offline.

## Features

- **2-Turn Pass-Through Probe (`--probe`)**: Sends a deterministic fixed prefix (`~2,200` tokens by default) across two sequential turns to Anthropic `/v1/messages` or OpenAI `/v1/responses` (or compatible gateways), measuring cache read pass-through, TTFT speedup, effective input multiplier, and billing-vs-token consistency in under 30 seconds.
- **Multi-Gateway Comparison Leaderboard (`--compare`)**: Reads multiple `--probe --json` reports (or a JSON array), ranks gateways by verdict (`pass`/`warn`/`skimming`), realized cache hit rate, effective cost multiplier, warm TTFT, latency drift, and Ed25519 receipt status, and renders either a reproducible Markdown table or a high-contrast 16:9 dark/light SVG leaderboard card.
- **Local Usage Log Analyzer (`--analyze`)**: Scans local `~/.claude/projects/**/*.jsonl` and `~/.codex/` rollout logs offline to compute overall and warm-turn cache hit rates, estimated reference-pricing savings (accounting for Anthropic 5m/1h cache write surcharges), and warm-turn cache-miss bleed while isolating Claude Code subagent/sidechain timelines.
- **Standalone SVG Share Cards (`--share-card`)**: Renders crisp 840×440 dark or light SVG audit cards with strict XML escaping, secret redaction, and zero external assets (no remote fonts, images, scripts, or `<foreignObject>`).
- **Offline Ed25519 Receipt Verification (`--verify-receipt`)**: Cryptographically verifies canonical JSON receipts using built-in `node:crypto` Ed25519 without making network requests or trusting keys embedded inside untrusted receipts.
- **Privacy & Secret Safety**: Offline-first with zero runtime dependencies and ZERO unsolicited telemetry — `--probe` sends requests ONLY to the user-specified `--base-url` endpoint (or official provider URL). API keys are redacted from reports and represented only as truncated SHA-256 fingerprints (`sha256:...`).

## Requirements

- Node.js `>=22.0.0`

## Quick Start

```bash
# Analyze the last 30 days of local Claude Code and Codex logs
npx prompt-cache-audit --analyze --days 30

# Generate a dark-theme SVG savings card from local logs
npx prompt-cache-audit --analyze --days 30 --share-card --theme dark --out cache-audit-dark.svg

# Run a 2-turn prompt-cache pass-through probe against an Anthropic-compatible endpoint
export ANTHROPIC_API_KEY="your-api-key"
npx prompt-cache-audit --probe --model claude-sonnet-5-5

# Run a probe against an OpenAI-compatible endpoint
export OPENAI_API_KEY="your-api-key"
npx prompt-cache-audit --probe --provider openai --model gpt-6.1-sol
```

## Sample SVG Cards

Generated directly by `npx prompt-cache-audit --analyze --days 30 --share-card`:

**Dark Theme (`--theme dark`)**

![cacheaudit dark theme sample card](examples/sample-card-dark.svg)

**Light Theme (`--theme light`)**

![cacheaudit light theme sample card](examples/sample-card-light.svg)

## Usage

### 1. Live 2-Turn Pass-Through Probe (`--probe`)

```bash
# Probe a custom gateway endpoint with strict exit codes for CI/monitoring
export ANTHROPIC_API_KEY="your-api-key"
npx prompt-cache-audit --probe \
  --base-url https://api.example.com \
  --model claude-sonnet-5-5 \
  --strict

# Non-streaming JSON mode with machine-readable output
npx prompt-cache-audit --probe \
  --provider openai \
  --base-url https://api.example.com \
  --model gpt-6.1-sol \
  --no-stream \
  --json
```

Verdicts and `--strict` exit codes:

| Verdict | Meaning | `--strict` Exit Code |
| --- | --- | --- |
| `pass` | Cache pass-through and effective discount match expected baseline | `0` |
| `warn` | Partial pass-through (15%–70%), sub-threshold input (`<1,024` tokens), unexpected Turn 2 rewrite, or partial discount shortfall | `1` |
| `skimming` | Zero or negligible (`<15%`) Turn 2 cache reads above threshold, or billed cost ignores reported cache discount | `2` |

### 2. Local Log Analysis (`--analyze`)

```bash
# Scan both ~/.claude/projects and ~/.codex
npx prompt-cache-audit --analyze

# Filter by source and date range
npx prompt-cache-audit --analyze --source claude --since 2026-11-01 --until 2026-12-01

# Custom log directories and JSON output
npx prompt-cache-audit --analyze \
  --claude-dir /path/to/.claude/projects \
  --codex-dir /path/to/.codex \
  --json > audit-report.json
```

Health classifications:

- `healthy`: Strong warm-turn cache hit rate and low cache-miss bleed share.
- `degraded`: Warm-turn hit rate `<65%` or cache-miss bleed share `>=15%` of no-cache input cost.
- `bleeding`: Warm-turn hit rate `<25%` or cache-miss bleed share `>=35%` of no-cache input cost.
- `no_data`: No parseable usage records in the selected scope/window.

### 3. Multi-Gateway Leaderboard & 16:9 SVG Cards (`--compare`)

Compare saved `--probe --json` runs across multiple providers or gateway configurations:

```bash
# Render a reproducible Markdown benchmark table
npx prompt-cache-audit --compare gw-direct.json gw-proxy-a.json gw-proxy-b.json

# Or combine repeated --input flags / a JSON array file and export a 16:9 dark/light leaderboard SVG
npx prompt-cache-audit --compare \
  --input all-gateways.json \
  --pubkey ./trusted-keys.jwks.json \
  --share-card --theme dark --out gateway-leaderboard.svg

# Exit non-zero in CI if any gateway is warn (1) or skimming (2)
npx prompt-cache-audit --compare --input all-gateways.json --strict --json
```

### 4. Shareable SVG Cards (`--share-card`)

```bash
# Render directly from live analysis (dark or light)
npx prompt-cache-audit --analyze --days 30 --share-card --theme dark --out audit-dark.svg
npx prompt-cache-audit --analyze --days 30 --share-card --theme light --out audit-light.svg

# Re-render from a saved --json report with custom title/subtitle
npx prompt-cache-audit --share-card \
  --input audit-report.json \
  --theme light \
  --title "TEAM CACHE AUDIT" \
  --label "30d local telemetry" \
  --out team-audit.svg
```

### 5. Offline Ed25519 Receipt Verification (`--verify-receipt`)

Gateways that issue Ed25519-signed cache receipts over canonical JSON payloads can be verified completely offline against a trusted public key (raw 32-byte hex, base64/base64url, SPKI PEM, OKP Ed25519 JWK, key descriptor JSON, or JWKS file):

```bash
# Standalone offline verification (exits 0 on VERIFIED, 2 on INVALID)
npx prompt-cache-audit --verify-receipt \
  --receipt ./receipt.json \
  --pubkey ./gateway-ed25519-pub.pem

# Render a share card with a verified Ed25519 badge
npx prompt-cache-audit --share-card \
  --input audit-report.json \
  --receipt ./receipt.json \
  --pubkey ./gateway-ed25519-pub.pem \
  --out verified-card.svg
```

Expected signed receipt JSON envelope:

```json
{
  "alg": "Ed25519",
  "keyId": "0123456789abcdef",
  "payload": {
    "receiptId": "rcpt-001",
    "mode": "probe",
    "verdict": "pass",
    "issuedAt": "2026-12-07T15:30:00.000Z"
  },
  "signature": "<64-byte Ed25519 signature in base64url, base64, or hex>"
}
```

### 6. Reference Pricing & Custom Overrides (`--pricing`)

Built-in reference public list pricing (base tier, USD per 1M tokens) covers Anthropic Claude 5.x (`claude-fable-5-2`, `claude-fable-5-1`, `claude-fable-5`, `claude-opus-5-5`, `claude-opus-5`, `claude-sonnet-5-5`, `claude-sonnet-5`, `claude-haiku-5-5`), Claude 4.x / 3.x, and OpenAI GPT-6.x (`gpt-6.2-astra`, `gpt-6-astra`, `gpt-6.2-sol`, `gpt-6.1-sol`, `gpt-6-sol`, `gpt-6.1-terra`, `gpt-6-luna`), GPT-5.x / Codex, GPT-4.1 / 4o, and `o3` / `o4-mini`.

Pass `--pricing pricing.json` to override or add custom model pricing:

```json
{
  "claude-sonnet-5-5": {
    "provider": "anthropic",
    "inputPerMTok": 2.0,
    "outputPerMTok": 10.0,
    "cacheReadMultiplier": 0.05,
    "cacheWrite5mMultiplier": 1.25,
    "cacheWrite1hMultiplier": 2.0
  }
}
```

### 7. Reusable GitHub Action (`action.yml`) & CI Gates

Use the composite action in `action.yml` to compare multiple `--probe --json` reports, emit `leaderboard.html` + `trust-badge.svg` + `compare-report.json`, post a job summary table, and fail CI on grade regressions or tampering:

```yaml
- uses: actions/checkout@v4
# Pin to a full 40-char commit SHA in production workflows instead of a moving tag
- uses: prompt-cache-audit/prompt-cache-audit@v0.3.0
  with:
    compare-files: 'reports/*.json'
    min-grade: 'B'
    fail-on-tamper: 'true'
    theme: 'dark'
    output-dir: 'cacheaudit-report'
```

CLI equivalents:

```bash
# Self-contained zero-CDN interactive HTML leaderboard (sortable, filterable, diff drawer)
npx prompt-cache-audit compare gw-a.json gw-b.json --html --out leaderboard.html --theme dark

# Deterministic shields-style SVG trust badge
npx prompt-cache-audit badge --input compare-report.json --out trust-badge.svg
npx prompt-cache-audit badge --grade A+ --label "cache trust" --style flat-square --out badge.svg

# Enforce CI gates directly (exit 1 on min-grade breach, exit 2 on tamper/integrity fault)
npx prompt-cache-audit compare reports/*.json --min-grade B --fail-on-tamper --html --out leaderboard.html
```

Run the deterministic 6-gateway synthetic benchmark suite (local HTTP SSE mocks for honest pass-through, prefix injector, cache swallower, model downgrader, latency-throttled proxy, and streaming truncator):

```bash
node benchmarks/six-gateway-benchmark.mjs --out-dir ./benchmark-out
```

For single-endpoint scheduled probing, [`examples/ci-cache-regression.yml`](examples/ci-cache-regression.yml) remains available as a standalone workflow template.

## CLI Reference

```text
Usage:
  prompt-cache-audit --probe [options]         Run a 2-turn fixed-prefix prompt-cache probe (<30s)
  prompt-cache-audit --analyze [options]       Analyze ~/.claude/projects/**/*.jsonl & ~/.codex/ logs
  cacheaudit --compare [files...]      Compare multiple --probe --json gateway reports
  cacheaudit --share-card --out <svg>  Render a cyber-audit SVG savings card (dark/light)
  cacheaudit badge [options]           Render a deterministic shields-style SVG trust badge
  cacheaudit --verify-receipt [opts]   Verify a gateway Ed25519 signed receipt offline
```

*(Installing globally or locally also exposes the shorter `cacheaudit` bin alias.)*

Run `npx prompt-cache-audit --help` for the complete list of flags.

## Programmatic API

```js
import {
  analyzeLogs,
  compareProbes,
  formatCompareMarkdown,
  renderCompareCard,
  renderShareCard,
  runProbe,
  verifyReceipt,
} from 'prompt-cache-audit';

const report = await analyzeLogs({ source: 'all', days: 30 });
const svg = renderShareCard(report, { theme: 'dark' });
```

Subpath exports are also available: `prompt-cache-audit/probe`, `prompt-cache-audit/analyze`, `prompt-cache-audit/compare`, `prompt-cache-audit/pricing`, `prompt-cache-audit/redact`, `prompt-cache-audit/receipt`, `prompt-cache-audit/share-card`, `prompt-cache-audit/trust`, `prompt-cache-audit/badge`, and `prompt-cache-audit/leaderboard-html`.

## Methodology & Known Limits

`cacheaudit` only grades signals observable in request/response telemetry and explicitly states what it cannot prove:

- **Cache billing & pass-through gap**: Measured on two sequential turns with a byte-identical fixed prefix (`~2,200` tokens by default) via `cachePassThroughRatio = cache_read / total_input` (`uncached_fraction = 1 - cachePassThroughRatio`), optional billed-cost discount headers/fields, and Turn 1 -> Turn 2 TTFT speedup. Unpinned multi-provider routers that switch upstreams between turns can also reset prompt caches; pin your upstream route or use `--compare --aggregate` across repeated runs before attributing misses to skimming.
- **Model-ID mismatch (`response.model != request.model`)**: Flags disclosed identity swaps, tier/version downgrades, or missing/unknown `resolvedModel` on HTTP 200. **Limit**: cannot cryptographically prove upstream model weights or quantization when a provider serves degraded weights under an unchanged model ID.
- **Prefix growth & Turn 2 rewrites**: Detects unexpected Turn 2 cache rewrites or input-token inflation on an identical prefix. **Limit**: single-principal probe — it does **not** test two-tenant cross-account KV-cache isolation or recover foreign prompt bits.
- **Cut SSE streams & latency**: Detects SSE connections closing without clean terminal completion (Anthropic `message_stop`, with `message_delta` carrying incremental `stop_reason`/usage beforehand; OpenAI `response.completed` or `response.incomplete` before `[DONE]`). Latency (`p50`/`p95` warm TTFT) is measured from a single vantage point and reflects network distance alongside gateway overhead.
- **No retention claims**: Does not test or guarantee server-side zero data retention (ZDR) or upstream prompt logging.

## Security & Privacy

- **Zero runtime dependencies**: Implemented solely with Node.js standard library modules (`node:crypto`, `node:fs`, `node:os`, `node:path`, `node:perf_hooks`, `node:url`, `node:util`). The published npm tarball contains only 17 files (`package.json`, `README.md`, `LICENSE`, `bin/cacheaudit.mjs`, and 13 `src/*.mjs` modules).
- **Strict network boundary**: Offline-first; ZERO unsolicited telemetry — `--probe` sends requests ONLY to the user-specified `--base-url` endpoint (or official provider URL) and phones nowhere else. `--analyze`, `--compare`, `--html`, `--badge`, `--share-card`, and `--verify-receipt` make zero outbound network calls.
- **Secret redaction**: API keys are stripped from transport errors, HTTP error snippets, HTML leaderboards, and SVG card strings before output.
- **Safe cryptographic defaults**: Receipt verification enforces `alg: "Ed25519"`, rejects private key PEM/JWK inputs where a public key is expected, and never trusts self-asserted `verified` status or `trust` grade fields embedded in untrusted JSON files.

## Development & Testing

```bash
npm test
```

All tests run offline using Node's built-in test runner (`node --test test/*.test.mjs`).

## License

[MIT](LICENSE)
