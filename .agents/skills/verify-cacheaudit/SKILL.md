---
name: verify-cacheaudit
description: Run offline end-to-end verification for prompt-cache-audit (doctor checks, unit test suite, offline --compare Markdown/SVG/strict smoke, release-preflight tarball hygiene, and skill cleanliness). Zero network calls or API keys required.
---

# Verify `prompt-cache-audit`

Run this skill after modifying `bin/`, `src/`, `test/`, `examples/`, `scripts/release-preflight.mjs`, or `package.json`. Keep every file in this skill strictly English, ASCII-only, and free of local paths, credentials, or private brand identifiers.

## Lifecycle

Execute the self-contained harness from the repository root:

```bash
bash .agents/skills/verify-cacheaudit/verify.sh
```

The script enforces a closed `Launch -> Doctor -> Drive -> Evidence -> Cleanup` loop with zero external network calls:

1. **Launch / Doctor**: Verifies Node.js `>=22.0.0`, `npm`, `tar`, and required entrypoints (`package.json`, `bin/cacheaudit.mjs`, `scripts/release-preflight.mjs`) inside an isolated `mktemp -d` workspace.
2. **Drive**:
   - Runs `npm test` (unit, CLI, receipt, redaction, compare, and mutation-killer tests).
   - Generates a synthetic 2-gateway fixture (`pass` vs `skimming` on `*.example.com`) and exercises offline `--compare` Markdown output, `--share-card --theme dark|light` SVG generation, and `--compare --strict` exit code `2`.
   - Runs `node scripts/release-preflight.mjs --skip-tests` to verify package metadata, zero runtime dependencies, brand/secret firewall, `npm pack` file whitelist (`.agents/` excluded from tarball), size budgets, and isolated unpacked CLI smoke checks.
   - Audits `.agents/skills/verify-cacheaudit/` itself for pure-English ASCII cleanliness, zero local home paths, and any tokens passed via `CACHEAUDIT_EXTRA_FORBIDDEN`.
3. **Evidence**: Prints `DOCTOR_OK`, `TESTS_OK`, `COMPARE_SMOKE_OK`, `PREFLIGHT_PASS`, `SKILL_HYGIENE_OK`, and `CLEANUP_OK`.
4. **Cleanup**: Removes the temporary workspace via an `EXIT` trap so no generated artifacts remain in the repository.

## Extra Brand-Firewall Check

Before tagging or publishing a release, also run the standalone preflight with any private-to-public blocklist tokens supplied at invocation time:

```bash
CACHEAUDIT_EXTRA_FORBIDDEN="token1,token2" node scripts/release-preflight.mjs
```

## Exit Criteria

- `bash .agents/skills/verify-cacheaudit/verify.sh` exits `0`.
- `release-preflight.mjs` outputs `"status": "PREFLIGHT_PASS"` and packs only `package.json`, `README.md`, `LICENSE`, `bin/`, and `src/`.
- `git status --short` shows no stray generated files.
