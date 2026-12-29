# prompt-cache-audit v0.3.0 Launch Pack

Zero-hype, English-only launch copy and empirical counter-proofs for `prompt-cache-audit` (`cacheaudit`) v0.3.0.
This file lives under `docs/` and is excluded from the published npm tarball (`package.json` `files` whitelist: `bin/`, `src/`, `README.md`, `LICENSE`).

## Pre-Launch Verification Snapshot (v0.3.0)

| Check | Measured Value | How to Reproduce |
| --- | --- | --- |
| Package / bin aliases | `prompt-cache-audit@0.3.0` (`prompt-cache-audit`, `cacheaudit`) | `cat package.json` |
| Runtime dependencies | `0` (Node.js `>=22` stdlib only) | `node scripts/release-preflight.mjs` |
| Published npm tarball | `17` files, `94,311` bytes (`~92.1 KiB`), `373,784` bytes unpacked | `npm pack --dry-run --json` |
| Offline test suite | `91/91` passing (unit, adversarial, prototype-isolation, reference parity, regression, 10k+ fuzz cases) | `npm test` |
| CLI flag surface | `--help`, `--analyze`, `--compare`, `--fail-on-tamper`, `--min-grade`, `--aggregate`, `--html`, `--probe`, `--share-card`, `--verify-receipt`, `badge` verified against `src/cli.mjs` | `node bin/cacheaudit.mjs --help` & `test/reference-parity-and-launch.test.mjs` |
| Deterministic 6-gateway mock benchmark | `6/6` localhost mocks classified as expected (self-check on repo mocks, not a real-world benchmark) | `node benchmarks/six-gateway-benchmark.mjs` (after clone) |
| Outbound network scope | `--probe` calls only `--base-url` (or official provider URL); `--analyze`, `--compare`, `--html`, `badge`, `--share-card`, `--verify-receipt` make `0` network calls | Inspect `src/probe.mjs` and `src/` |

### Pre-Publish Rules

- Pin the GitHub Action in production workflows to a full 40-character commit SHA instead of a moving tag.
- Keep `docs/` out of `package.json` `files` so the published tarball stays 17 files and under 95 KiB.
- Do not use phrases that outrun what the binary measures: avoid `-100% billed delta`, `tamper-proof`, `trustless`, `guaranteed`, `audited`, `blazing`, or `cross-tenant injection detection`.
- Lead every post with what the CLI can observe and what it cannot prove.

---

## 1. Show HN

### Title (75 chars; HN limit is 80)

```text
Show HN: prompt-cache-audit - CLI to audit LLM cache billing and local logs
```

### First Comment

```text
I got tired of guessing why a Claude Code session was paying for cache writes. prompt-cache-audit --analyze reads the JSONL already under ~/.claude/projects, and the local Codex and OpenAI logs, and prints the usage objects those calls already returned. --analyze makes no network calls. The license is MIT.

The counts are easy to add up wrong, so the report follows the vendor docs instead of the field names. On Anthropic, input_tokens is only the tail after the last breakpoint, and cache_creation_input_tokens is already the sum of the 5-minute and 1-hour writes. On the Responses API, input_tokens already includes cached_tokens and cache_write_tokens, and that usage is only on the response.completed event. If you have a log where those three disagree with what you were billed, I want the redacted usage object.
```

---

## 2. Reddit Posts

### A. `r/LocalLLaMA` — OPTIONAL / DO NOT DOUBLE-DROP SAME DAY AS `r/ClaudeAI`

> **Rule 4 warning**: `r/LocalLLaMA` tightened Rule 4 in May 2026 (karma floor and automod on self-promo). Because `prompt-cache-audit` grades commercial Claude/OpenAI endpoints rather than local models, prefer `r/ClaudeAI` as the primary Reddit post and do not double-drop both subreddits on the same day.

**Title**

```text
prompt-cache-audit v0.3: CLI to catch LLM gateway cache-billing gaps, model-ID swaps, and cut SSE streams (6 local HTTP mocks)
```

**Body**

```markdown
If you route agent traffic through third-party OpenAI-compatible or Anthropic-compatible gateways, a missed cache read is billed as uncached input. Claude cached reads currently run from 0.025x to 0.1x of base input; Sonnet 5.5 is 0.05x. Sometimes an unpinned router switched hosts mid-session; sometimes a proxy strips or swallows cache reads.

I released v0.3.0 of `prompt-cache-audit` (`cacheaudit`), an MIT-licensed Node.js (>=22) CLI for checking what a gateway actually returns on the wire.

### What you can run offline right now (no API key needed)

```bash
git clone https://github.com/prompt-cache-audit/prompt-cache-audit.git
cd prompt-cache-audit
npm test
node benchmarks/six-gateway-benchmark.mjs --out-dir ./benchmark-out
```

The benchmark starts an ephemeral local HTTP SSE server on `127.0.0.1:0` simulating six gateway behaviors and outputs a self-contained static HTML leaderboard (`leaderboard-dark.html` / `leaderboard-light.html`, zero external CDN calls, hash-pinned CSP) plus deterministic SVG badges:

Read tamperDetected as the gate: a D with verdict pass still fails --fail-on-tamper.

| Mock Archetype | Grade | Score | Verdict | `tamperDetected` |
| --- | --- | ---: | --- | --- |
| `honest-official` | A+ | 100 | `pass` | `false` |
| `latency-throttled` | B | 84 | `pass` | `false` |
| `model-downgrader` | D | 59 | `pass` | `true` |
| `streaming-truncator` | D | 59 | `pass` | `true` |
| `prefix-injector` | F | 36 | `warn` | `true` |
| `cache-swallower` | F | 27 | `skimming` | `true` |

### Probing a real endpoint and comparing against direct first-party

```bash
export ANTHROPIC_API_KEY="your-key"
npx prompt-cache-audit --probe --base-url https://api.anthropic.com --model claude-sonnet-5-5 --json > direct.json
npx prompt-cache-audit --probe --base-url https://gateway.example.com --model claude-sonnet-5-5 --json > proxy.json

# Compare, emit offline HTML leaderboard, and enforce CI gates
npx prompt-cache-audit --compare direct.json proxy.json --html --out leaderboard.html --min-grade B --fail-on-tamper
```

For noisy routes, run multiple probes and pass `--aggregate` so `--compare` computes median hit rates, cross-run TTFT drift, and p50/p95 warm latency while still failing if any single run in the batch had a model downgrade, rewrite, or cut stream.

### Known limits (important)

- **Cannot prove hidden quantization or weights**: `detectSilentDowngrade()` checks `response.model != request.model` (and missing `resolvedModel` on HTTP 200). If a host quantizes quietly under the same model string, you still need behavioral evals.
- **Not a cross-tenant KV-cache leak test**: prefix checks only detect single-principal Turn 2 rewrites and input-token inflation; it does not test multi-tenant KeyPooling-style isolation.
- **Unpinned routers reset caches legitimately**: pin the upstream provider or run repeated `--compare --aggregate` samples next to a direct control before blaming a router for skimming.
- **Latency is single-vantage-point**: p95 warm TTFT includes your own network RTT, which is why high latency lowers the grade without tripping `--fail-on-tamper`.
- **Network boundary**: `--probe` talks only to the `--base-url` you configure; `--analyze`, `--compare`, `--html`, `badge`, and `--verify-receipt` make zero outbound calls.

Repo: https://github.com/prompt-cache-audit/prompt-cache-audit
```

### B. `r/ClaudeAI`

**Title**

```text
prompt-cache-audit: local CLI to audit ~/.claude and ~/.codex prompt-cache hit rates and warm-turn cache-miss bleed (no network calls on --analyze)
```

**Body**

```markdown
When long Claude Code sessions lose prompt-cache hits mid-conversation, costs jump fast, especially when you pay the 1.25x (5m) or 2.0x (1h) cache-write surcharge and then miss the read on the next turn.

I built `prompt-cache-audit` (`cacheaudit`), an MIT-licensed Node.js (>=22) CLI that parses local `~/.claude/projects/**/*.jsonl` and `~/.codex/` rollout logs with no network calls on `--analyze`.

### Quick start (0 network calls)

```bash
# Audit the last 30 days of local Claude Code + Codex usage logs
npx prompt-cache-audit --analyze --days 30

# Only Claude Code logs, JSON output
npx prompt-cache-audit --analyze --source claude --days 30 --json > report.json

# Render a standalone dark/light SVG summary card (no external fonts/assets)
npx prompt-cache-audit --analyze --days 30 --share-card --theme dark --out cache-audit.svg
```

### What `--analyze` handles

- Deduplicates Claude JSONL streaming entries by `message.id` so multi-chunk turns are not double-counted.
- Isolates Claude Code subagent/sidechain timelines from parent sessions so parallel tool agents do not distort warm-turn cache continuity.
- Accounts for both 5-minute (`1.25x`) and 1-hour (`2.0x`) ephemeral cache-write surcharges when estimating reference-pricing savings and warm-turn cache-miss bleed.
- Supports `--pricing pricing.json` if your plan or custom gateway uses different per-MTok rates.

### Optional gateway probe (`--probe`)

If you also use an API gateway or proxy in front of Anthropic/OpenAI, `--probe` runs a 2-turn fixed-prefix check (~2,200 tokens) to measure Turn 2 cache read pass-through, Turn 2 cache rewrites, `response.model` mismatches, and truncated SSE streams.

### Privacy & inspection

- No runtime dependencies; auditable MIT-licensed Node.js stdlib code.
- `--analyze`, `--compare`, `--html`, `--share-card`, and `--verify-receipt` make zero outbound network requests.
- `--probe` sends only a synthetic prefix and your API key to the endpoint URL you specify; error outputs redact keys and store only truncated SHA-256 fingerprints (`sha256:...`).

Repo: https://github.com/prompt-cache-audit/prompt-cache-audit
```

---

## 3. X (Twitter) EN Launch Thread

> Rule enforced: **0 external links in Tweet 1**, and every tweet stays within the 280-character limit.

### Tweet 1 (0 external links)

```text
When a gateway drops prompt caching, a Claude cached read (0.025x-0.1x) bills as full input that turn.

prompt-cache-audit v0.3 audits ~/.claude + ~/.codex logs (no network calls on --analyze) and probes gateways for 4 concrete faults. (1/6)
```

### Tweet 2

```text
Two modes in one CLI:

1) --analyze: parses ~/.claude/projects + ~/.codex with 0 network calls, isolates subagents, and computes 5m/1h write-surcharge math.

2) --probe: 2-turn prefix check for cache pass-through, Turn 2 rewrites, model-ID swaps, and cut SSE. (2/6)
```

### Tweet 3

```text
6 deterministic localhost HTTP SSE mocks (0 API keys; run after cloning):

honest-official: A+ (100)
latency-throttled: B (84)
model-downgrader: D (59)
streaming-truncator: D (59)
prefix-injector: F (36)
cache-swallower: F (27) (3/6)
```

### Tweet 4

```text
What it cannot prove:

- Hidden weights/quantization when response.model stays unchanged.
- Cross-tenant KV-cache leaks (single-key probe, not KeyPooling).
- Zero data retention (use canaries for prompt logging).
- High latency lowers grade, never trips --fail-on-tamper. (4/6)
```

### Tweet 5

```text
Security boundary:

- Node >=22 stdlib only (0 deps)
- 91/91 offline tests (10k+ fuzz, anti-forgery recompute, prototype guards)
- --compare --html emits 1 offline file: 0 CDN calls, SHA-256 CSP
- --probe hits only --base-url; other modes make 0 calls (5/6)
```

### Tweet 6

```text
Try it:

npx prompt-cache-audit --analyze --days 30
(after clone) node benchmarks/six-gateway-benchmark.mjs

GitHub: https://github.com/prompt-cache-audit/prompt-cache-audit
npm: https://www.npmjs.com/package/prompt-cache-audit

Pin action.yml to a 40-char SHA. (6/6)
```

---

## 4. Empirical Counter-Proofs to the Top 6 Skeptical HN Questions

### Q1. "Self-reported `cached_tokens` can lie, and '-100% billed delta' is marketing math."

**Direct concession & exact formula**
- We dropped `-100% billed delta` completely. Uncached billing against a `0.025x–0.1x` Claude cached-read baseline is a `10x–40x` bill on that turn (for `claude-sonnet-5-5` at `0.05x`, a `20x` jump; a `100%` miss of the cache discount), not a `-100%` delta.
- `prompt-cache-audit` reports `cachePassThroughRatio = cache_read_tokens / total_input_tokens` (equivalently `uncached_fraction = 1 - cachePassThroughRatio`) alongside `effectiveInputMultiplier` and `effectiveDiscountRatio`.

**Empirical counter-proof in code**
- **Raw-token cross-check against forged summaries (`src/trust.mjs`)**: `computeTrustAssessment()` computes `rawTokenHitRate` directly from `turns.turn2.usage.cacheReadTokens / turns.turn2.usage.totalInputTokens` and takes `Math.min(reportedHitRate, rawTokenHitRate)`. A JSON report claiming `verdict: "pass"` and `cachePassThroughRatio: 1` with `cacheReadTokens: 0` is still flagged `cacheSwallowing: true`, `tamperDetected: true`, Grade `F` (covered by `test/v03-adversarial.test.mjs`).
- **Dual-channel timing divergence (`src/probe.mjs`, `src/trust.mjs`)**: When `effectiveCacheHitRate < 0.15` while `TTFT_turn1 / TTFT_turn2 >= 1.5`, `ttftDivergence` fires (`ttft_speedup_without_reported_cache_read`), catching gateways that serve from a warm cache internally while reporting zero `cache_read` tokens.
- **Billing-header cross-check (`src/probe.mjs`, `src/trust.mjs`)**: When a gateway exposes billed cost (`x-billed-cost-usd` or equivalent), `billedShortfall = max(0, tokenImpliedDiscountRatio - billedDiscountRatio) >= 0.10` flags `billed_cost_discount_mismatch` and caps the grade at `F`.
- **Honest limit**: If a gateway simultaneously fakes `cached_tokens` upward *and* hides real invoices off-band without billing headers, comparing against a pinned direct-provider baseline run (`--compare --aggregate`) and reconciling against monthly billing CSVs is still required.

---

### Q2. "You measured an unpinned load balancer switching providers between Turn 1 and Turn 2, not skimming."

**Direct concession**
- On multi-provider routers with automatic failover or unpinned routing, Turn 1 and Turn 2 can hit different upstream hosts, resetting the KV cache legitimately and charging full uncached input without intentional skimming.

**Empirical counter-proof & workflow**
- **Repeated runs + direct control (`--compare --aggregate`)**: Instead of declaring skimming from a single unpinned probe, run repeated probes (`n >= 30` on noisy public routers) alongside a pinned direct first-party control and aggregate with `cacheaudit --compare direct-*.json router-*.json --aggregate`.
- **Cross-run visibility (`src/compare.mjs`)**: Aggregation computes median `cachePassThroughRatio`, median `effectiveInputMultiplier`, cross-run Turn 2 TTFT spread (`latencyDriftMs`, `driftSource: "cross_run_spread"`), and p50/p95 warm latency across the full run set rather than cherry-picking a single clean or noisy sample.
- **Honest limit**: `v0.3.0` does not yet emit a separate `UNPINNED_ROUTE` verdict when an aggregator silently switches upstream provider slugs mid-probe; `README.md` explicitly instructs users to pin upstream routing before attributing low pass-through to skimming.

---

### Q3. "Prefix injection is a cross-tenant attack (KeyPooling). You cannot detect that with a single-key CLI."

**Direct concession**
- Agreed. KeyPooling (arXiv:2608.17485) required two principals sharing an upstream credential, a cold prime, and cross-account prompt-bit recovery. A single-key CLI cannot see another tenant's prefix landing in KV cache.

**Empirical counter-proof & exact detection bound**
- **Explicit bound**: `prompt-cache-audit` does **not** test two-tenant KV-cache isolation and does **not** recover foreign prompt bits.
- **What `prefixTampering` actually detects (`src/trust.mjs`, `benchmarks/six-gateway-benchmark.mjs`)**: single-principal middlebox prefix rewriting, specifically:
  1. Unexpected Turn 2 cache rewrites (`turn2Total >= 1024` and `turn2CacheWrite > 25%` of `turn2Total`) on a byte-identical prefix.
  2. Unexpected Turn 2 input-token growth (`turn1Total >= 256` and `turn2Total > turn1Total + max(64, 8% of turn1Total)`).
  3. Turn 1 input-token inflation exceeding `ceil(expectedPrefixChars / 2.2) + 256`.
- **Reproducible red mock**: In `benchmarks/six-gateway-benchmark.mjs`, `prefix-injector` injects a dynamic system prompt causing partial read (`600` tokens) and heavy Turn 2 rewrite (`2,200` tokens) and deterministically grades `F` (`36`, `archetype: "prefix-injector"`), while a sparse Turn-2-only honest entry is explicitly verified NOT to false-positive (`test/v03-adversarial.test.mjs`).

---

### Q4. "Silent model downgrade detection is mostly false positives when most routes match advertised models."

**Direct concession**
- In December 2026 behavioral fingerprinting checks across 21 gateways, roughly 98% of gradeable routes matched the advertised model **or a close variant**, while a handful of Opus model IDs still behaved like DeepSeek V4.1 Flash with unchanged `response.model` and token counts. A tool that flags honest routes red is measuring its own noise, and a CLI comparing `response.model` strings cannot catch hidden weight swaps when a provider keeps the model string identical.

**Empirical counter-proof in code**
- **Narrow, deterministic scope (`detectSilentDowngrade` in `src/trust.mjs`)**:
  - Strips vendor prefixes (`anthropic/`, `openai/`, etc.) and date/`-latest` suffixes before comparison so benign alias normalization (e.g., `claude-sonnet-5-5-20261101` vs `claude-sonnet-5-5`) returns `risk: "none", flagged: false`.
  - Fires `risk: "high"` only on cross-vendor swaps, tier downgrades (e.g., `claude-sonnet-5-5` -> `claude-haiku-4-5`), or major version drops.
  - Fires `risk: "medium"` on minor version drops, unrecognized model-ID mismatches, or missing/`"unknown"` `resolvedModel` when `requestedModel` was known (`unresolved_model_identity`).
- **Clean negative baseline**: In `benchmarks/six-gateway-benchmark.mjs`, `honest-official` grades `A+ (100)` with zero false flags, while `model-downgrader` (`claude-sonnet-5-5` -> `claude-haiku-4-5`) grades `D (59)` and trips `--fail-on-tamper` (`exit 2`).
- **Cut streams are separate and artifact-backed**: `streamingTruncation` fires only when the SSE stream closes without clean terminal completion (Anthropic streams terminate on `message_stop` after incremental `message_delta` `stop_reason`/usage events; OpenAI streams emit `response.completed` or `response.incomplete` before `[DONE]`, covered by `test/v03-adversarial.test.mjs` and `test/reference-parity-and-launch.test.mjs`).

---

### Q5. "Your latency grade just measures the distance from a GitHub runner to the GPU."

**Direct concession**
- Warm Turn 2 TTFT (`p50`/`p95`) is measured from a single vantage point and reflects both network RTT and gateway overhead. It is not a controlled multi-region network benchmark.

**Empirical counter-proof in code**
- **Decoupled from tamper gates (`src/trust.mjs`)**: Look at `tamperDetected`:
  ```js
  const tamperDetected = Boolean(
    prefixTampering.flagged ||
      cacheSwallowing.flagged ||
      silentDowngrade.flagged ||
      streamingTruncation.flagged ||
      receiptInvalid
  );
  ```
  `latency.throttled` is **excluded** from `tamperDetected`. In the 6-gateway benchmark, `latency-throttled` (`p95 = 1263 ms`) grades `B (84)` with `tamperDetected: false`, so `--fail-on-tamper` (and the default `--min-grade B` in `action.yml`) does **not** fail CI on slow runner-to-GPU links.
- **Paired baseline workflow**: Run your gateway probe and a direct first-party control from the same runner/network and compare `cohortLatencyDriftMs` side by side in `--compare`.

---

### Q6. "Badges outlive runs, leaderboards are marketing pages, and a key-holding CLI/Action is a LiteLLM-style supply-chain risk."

**Direct concession**
- After two 2026 LiteLLM supply-chain compromises (PyPI and container registries), anyone piping API keys into a third-party CLI or unpinned GitHub Action should inspect every byte and network call first.

**Empirical counter-proof & audit surface**
- **Zero dependencies, 17 auditable files (`94,311` bytes tarball)**:
  - `LICENSE`, `README.md`, `package.json`, `bin/cacheaudit.mjs`, and 13 `src/*.mjs` files (`analyze`, `badge`, `cli`, `compare`, `format`, `index`, `leaderboard-html`, `pricing`, `probe`, `receipt`, `redact`, `share-card`, `trust`). You can read the entire unpacked tarball in one sitting (`npm pack && tar -tzf prompt-cache-audit-0.3.0.tgz`).
- **Strict network boundary**: `--analyze`, `--compare`, `--html`, `badge`, `--share-card`, and `--verify-receipt` perform zero outbound HTTP calls. `--probe` sends requests only to `--base-url` (or official provider URL) and rejects embedded URL credentials, control characters, and port `0` (`validateEndpointUrl` in `src/redact.mjs`).
- **Anti-forgery & prototype-pollution hardening (`src/compare.mjs`, `src/trust.mjs`, `src/leaderboard-html.mjs`, `src/cli.mjs`)**:
  - `stripUntrustedVerification()` strips own and inherited `trust`, `receiptVerification`, `__proto__`, `constructor`, and `prototype` keys (returning null-prototype objects when prototype hazards are present), and `computeTrustAssessment()` / `classifyGatewayArchetype()` / `summarizeTrust()` / `renderLeaderboardHtml()` enforce `Object.hasOwn` guards.
  - Self-asserted `trust.grade: "A+"` or `receiptVerification.status: "verified"` in saved JSON files are ignored; verified status requires in-process cryptographic verification with a caller-supplied `--pubkey` (`Ed25519` only, private keys rejected where public keys are expected).
- **Hardened static HTML & GitHub Action (`src/leaderboard-html.mjs`, `action.yml`)**:
  - `--html` writes one offline HTML file with zero CDN requests, zero telemetry, and a SHA-256 hash-pinned `script-src 'sha256-...'` CSP (no `'unsafe-inline'`).
  - `action.yml` enforces relative workspace-contained `output-dir` (blocking `..`, absolute paths, flags, control characters, and symlink segments), escapes HTML/Markdown in `GITHUB_STEP_SUMMARY`, and advises pinning to a full 40-char commit SHA.
- **Honest badge limit**: `badge` renders a deterministic static SVG from the input report (`grade` + score or gateway count) with no embedded network calls; teams publishing badges in READMEs should link directly to the CI artifact/JSON run and regenerate on a schedule so badges do not go stale.
