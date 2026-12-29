import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { addCliffCost, analyzeLogs } from '../src/analyze.mjs';
import { formatAnalyzeReport } from '../src/format.mjs';
import { detectContextCliff as reexportedDetectContextCliff } from '../src/index.mjs';
import { calculateTurnEconomics, detectContextCliff, lookupModelPricing } from '../src/pricing.mjs';

test('Q1-2027 cliff detector: re-exported from src/index.mjs and exact Haiku 5.5 100k 5x cliff boundaries', () => {
  assert.equal(reexportedDetectContextCliff, detectContextCliff);

  // Exact 100,000 across all input categories -> NO cliff
  assert.equal(
    detectContextCliff({
      model: 'claude-haiku-5.5',
      uncachedInputTokens: 25_000,
      cacheReadTokens: 25_000,
      cacheWrite5mTokens: 25_000,
      cacheWrite1hTokens: 25_000,
      outputTokens: 10_000,
    }),
    null
  );

  // 100,001 across all categories -> 5x ALL token categories (incl. output)
  const hit = detectContextCliff({
    model: 'claude-haiku-5.5',
    uncachedInputTokens: 1,
    cacheReadTokens: 40_000,
    cacheWrite5mTokens: 30_000,
    cacheWrite1hTokens: 30_000,
    outputTokens: 100_000,
  });
  assert.ok(hit);
  assert.equal(hit.code, 'HAIKU_100K_5X_CLIFF');
  assert.equal(hit.severity, 'cliff');
  assert.equal(hit.threshold, 100_000);
  assert.equal(hit.totalInputTokens, 100_001);
  assert.equal(hit.inputMultiplier, 5);
  assert.equal(hit.cacheReadMultiplier, 5);
  assert.equal(hit.cacheWriteMultiplier, 5);
  assert.equal(hit.outputMultiplier, 5);
  const baseCost =
    (1 * 0.1 + 40_000 * 0.01 + 30_000 * 0.125 + 30_000 * 0.2 + 100_000 * 0.5) / 1e6;
  assert.ok(Math.abs(hit.extraCostUsd - baseCost * 4) < 1e-12);

  // Pure cached reads push Haiku 5.5 over 100k
  const cacheOnly = detectContextCliff({
    model: 'anthropic/claude-haiku-5-5',
    uncachedInputTokens: 0,
    cacheReadTokens: 100_001,
  });
  assert.equal(cacheOnly?.code, 'HAIKU_100K_5X_CLIFF');
  assert.equal(cacheOnly?.totalInputTokens, 100_001);

  // Cache writes alone push Haiku 5.5 over 100k
  const writeOnly = detectContextCliff({
    model: 'claude-haiku-5-5',
    uncachedInputTokens: 0,
    cacheWrite5mTokens: 50_000,
    cacheWrite1hTokens: 50_001,
  });
  assert.equal(writeOnly?.code, 'HAIKU_100K_5X_CLIFF');
  assert.equal(writeOnly?.totalInputTokens, 100_001);
});

test('Q1-2027 cliff detector: GPT-6 family exact 272k 2x/1.5x cliff and GPT-6.4+ exclusion', () => {
  for (const model of ['gpt-6.2-sol', 'gpt-6.3-astra', 'gpt-6.1-terra', 'gpt-6-luna', 'gpt-6-cyber']) {
    // 272,000 incl. cached -> NO cliff
    assert.equal(
      detectContextCliff({
        model,
        uncachedInputTokens: 20_000,
        cacheReadTokens: 252_000,
        outputTokens: 5_000,
      }),
      null,
      `${model} at 272,000`
    );

    // 272,001 incl. cached -> GPT6_272K_2X_CLIFF
    const c = detectContextCliff({
      model,
      uncachedInputTokens: 20_000,
      cacheReadTokens: 252_001,
      outputTokens: 10_000,
    });
    assert.ok(c, `${model} at 272,001`);
    assert.equal(c.code, 'GPT6_272K_2X_CLIFF', model);
    assert.equal(c.severity, 'cliff', model);
    assert.equal(c.threshold, 272_000, model);
    assert.equal(c.totalInputTokens, 272_001, model);
    assert.equal(c.inputMultiplier, 2, model);
    assert.equal(c.cacheReadMultiplier, 2, model);
    assert.equal(c.cacheWriteMultiplier, 2, model);
    assert.equal(c.outputMultiplier, 1.5, model);
  }

  // Exact extraCostUsd for GPT-6.2 Sol ($2/$10, 0.05x read) and GPT-6.3 Astra ($8/$40, 0.05x read)
  const solCliff = detectContextCliff({
    model: 'gpt-6.2-sol',
    uncachedInputTokens: 20_001,
    cacheReadTokens: 252_000,
    outputTokens: 10_000,
  });
  const solBaseIn = (20_001 * 2 + 252_000 * 0.1) / 1e6;
  const solBaseOut = (10_000 * 10) / 1e6;
  assert.ok(Math.abs(solCliff.extraCostUsd - (solBaseIn + solBaseOut * 0.5)) < 1e-12);

  const astraCliff = detectContextCliff({
    model: 'openai/gpt-6.3-astra:extended',
    uncachedInputTokens: 1,
    cacheReadTokens: 272_000,
    outputTokens: 10_000,
  });
  const astraBaseIn = (1 * 8 + 272_000 * 0.4) / 1e6;
  const astraBaseOut = (10_000 * 40) / 1e6;
  assert.ok(Math.abs(astraCliff.extraCostUsd - (astraBaseIn + astraBaseOut * 0.5)) < 1e-12);

  // GPT-6.4+ Astra and GPT-5.6 must NOT trigger GPT-6 272k cliff
  assert.equal(detectContextCliff({ model: 'gpt-6.4-astra', uncachedInputTokens: 300_000 }), null);
  assert.equal(detectContextCliff({ model: 'gpt-6.9-astra', uncachedInputTokens: 500_000 }), null);
  assert.equal(detectContextCliff({ model: 'gpt-5.6-sol', uncachedInputTokens: 300_000 }), null);
});

test('Q1-2027 cliff detector: Gemini 3.1 Pro 200k cliff, Claude 4.6+ flat through 1M, and Gemini 4 Jan 12 advisory', () => {
  // Gemini 3.1 Pro pricing & exact 200k boundary
  const g31Price = lookupModelPricing('gemini-3.1-pro-preview');
  assert.equal(g31Price.provider, 'gemini');
  assert.equal(g31Price.inputPerMTok, 2);
  assert.equal(g31Price.outputPerMTok, 12);
  assert.equal(g31Price.cacheReadMultiplier, 0.1);

  assert.equal(
    detectContextCliff({
      model: 'gemini-3.1-pro',
      uncachedInputTokens: 50_000,
      cacheReadTokens: 150_000,
      outputTokens: 10_000,
    }),
    null
  );
  const g31 = detectContextCliff({
    model: 'gemini-3.1-pro-preview',
    uncachedInputTokens: 50_001,
    cacheReadTokens: 150_000,
    cacheWrite5mTokens: 0,
    outputTokens: 10_000,
  });
  assert.ok(g31);
  assert.equal(g31.code, 'GEMINI_31_200K_CLIFF');
  assert.equal(g31.threshold, 200_000);
  assert.equal(g31.inputMultiplier, 2);
  assert.equal(g31.cacheReadMultiplier, 2);
  assert.equal(g31.cacheWriteMultiplier, 1);
  assert.equal(g31.outputMultiplier, 1.5);
  const g31Extra = (50_001 * 2 + 150_000 * 0.2) / 1e6 + ((10_000 * 12) / 1e6) * 0.5;
  assert.ok(Math.abs(g31.extraCostUsd - g31Extra) < 1e-12);

  // Cache writes are NOT doubled in Gemini 3.1 Pro extraCostUsd calculation
  const g31WithWrite = detectContextCliff({
    model: 'gemini-3.1-pro',
    uncachedInputTokens: 100_000,
    cacheReadTokens: 100_000,
    cacheWrite5mTokens: 1,
    outputTokens: 0,
  });
  assert.ok(g31WithWrite);
  const g31NoWriteExtra = (100_000 * 2 + 100_000 * 0.2) / 1e6;
  assert.ok(Math.abs(g31WithWrite.extraCostUsd - g31NoWriteExtra) < 1e-12);

  // Claude 4.6+ flagships: explicitly NO false 200k cliff (flat through 1M)
  for (const flagship of [
    'claude-opus-5.6',
    'claude-opus-5.5',
    'claude-sonnet-5.6',
    'claude-sonnet-5.5',
    'claude-fable-5.2',
  ]) {
    assert.equal(
      detectContextCliff({ model: flagship, uncachedInputTokens: 250_000, cacheReadTokens: 250_000, outputTokens: 20_000 }),
      null,
      `${flagship} at 500k`
    );
    assert.equal(
      detectContextCliff({ model: flagship, uncachedInputTokens: 900_000, outputTokens: 10_000 }),
      null,
      `${flagship} at 900k`
    );
  }

  // Gemini 4 named Dec-26 prices & exact 2050 vs 2051 uncached advisory
  assert.equal(lookupModelPricing('gemini-4-carbon').inputPerMTok, 4);
  assert.equal(lookupModelPricing('gemini-4-neon').inputPerMTok, 3);
  assert.equal(lookupModelPricing('gemini-4-helium').inputPerMTok, 1.5);
  assert.equal(lookupModelPricing('gemini-4-hydrogen').inputPerMTok, 1.5);

  assert.equal(
    detectContextCliff({ model: 'gemini-4-neon', uncachedInputTokens: 2_050, cacheReadTokens: 50_000 }),
    null
  );
  const g4 = detectContextCliff({
    model: 'gemini-4-neon',
    uncachedInputTokens: 2_051,
    cacheReadTokens: 10_000,
  });
  assert.ok(g4);
  assert.equal(g4.code, 'GEMINI4_JAN12_IMPLICIT_WRITE_ADVISORY');
  assert.equal(g4.severity, 'advisory');
  assert.equal(g4.threshold, 2_050);
  assert.equal(g4.cacheWriteMultiplier, 1.25);
  assert.ok(Math.abs(g4.extraCostUsd - (2_051 * 3 * 0.25) / 1e6) < 1e-12);
  assert.match(g4.message, /Jan 12 2027/);
  assert.match(g4.message, /1\.25x/);
  assert.match(g4.message, /2050-tok/);
  assert.match(g4.message, /cache_control:\{"mode":"off"\}/);

  // Batch exempt only for explicit boolean true
  assert.equal(
    detectContextCliff({ model: 'gemini-4-carbon', uncachedInputTokens: 10_000, batch: true }),
    null
  );
  assert.equal(
    detectContextCliff({ model: 'gemini-4-helium', uncachedInputTokens: 10_000, batch: 'false' })?.code,
    'GEMINI4_JAN12_IMPLICIT_WRITE_ADVISORY'
  );
  assert.equal(
    detectContextCliff({ model: 'gemini-4-hydrogen', uncachedInputTokens: 2_051 })?.code,
    'GEMINI4_JAN12_IMPLICIT_WRITE_ADVISORY'
  );
});

test('Q1-2027 cliff detector: strict non-float, negative, NaN, Infinity, safe-integer, custom, and estimated guards', () => {
  assert.equal(detectContextCliff(), null);
  for (const bad of [
    -1,
    100_000.5,
    272_000.1,
    200_000.9,
    2_050.5,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
    '200000',
    true,
    Number.MAX_SAFE_INTEGER,
    Number.MAX_SAFE_INTEGER + 1,
    1e15 + 1,
  ]) {
    assert.equal(
      detectContextCliff({ model: 'claude-haiku-5.5', uncachedInputTokens: bad }),
      null,
      `haiku uncached=${String(bad)}`
    );
    assert.equal(
      detectContextCliff({ model: 'gpt-6.2-sol', uncachedInputTokens: 272_001, cacheReadTokens: bad }),
      null,
      `gpt6 cacheRead=${String(bad)}`
    );
    assert.equal(
      detectContextCliff({ model: 'gemini-3.1-pro', uncachedInputTokens: 200_001, outputTokens: bad }),
      null,
      `gemini31 output=${String(bad)}`
    );
  }

  // Fractional floats that sum to an integer must still fail closed per-field
  assert.equal(
    detectContextCliff({ model: 'claude-haiku-5.5', uncachedInputTokens: 100_000.5, cacheReadTokens: 0.5 }),
    null
  );

  // Sum overflow guards
  assert.equal(
    detectContextCliff({ model: 'claude-haiku-5.5', uncachedInputTokens: 1e15, cacheReadTokens: 1 }),
    null
  );
  assert.equal(
    detectContextCliff({ model: 'claude-haiku-5.5', uncachedInputTokens: 1e15, outputTokens: 1 }),
    null
  );

  // Null/undefined token fields safely default to 0
  assert.equal(
    detectContextCliff({
      model: 'claude-haiku-5.5',
      uncachedInputTokens: 100_001,
      cacheReadTokens: null,
      cacheWrite5mTokens: undefined,
      cacheWrite1hTokens: 0,
      outputTokens: null,
    })?.code,
    'HAIKU_100K_5X_CLIFF'
  );

  // Custom pricing override suppresses vendor cliff; unrelated override preserves it
  assert.equal(
    detectContextCliff({
      model: 'claude-haiku-5.5',
      uncachedInputTokens: 150_000,
      customPricing: { 'claude-haiku-5.5': { inputPerMTok: 0.2 } },
    }),
    null
  );
  assert.equal(
    detectContextCliff({
      model: 'claude-haiku-5.5',
      uncachedInputTokens: 150_000,
      customPricing: { 'other-model': { inputPerMTok: 0.2 } },
    })?.code,
    'HAIKU_100K_5X_CLIFF'
  );

  // Unknown/estimated model never emits false cliff
  assert.equal(
    detectContextCliff({ model: 'unknown-vendor-model', uncachedInputTokens: 500_000 }),
    null
  );

  // calculateTurnEconomics attaches cliff without bypassing raw validation
  const econBad = calculateTurnEconomics({
    model: 'claude-haiku-5.5',
    uncachedInputTokens: 100_000.5,
  });
  assert.equal(econBad.cliff, null);
  const econGood = calculateTurnEconomics({
    model: 'claude-haiku-5.5',
    uncachedInputTokens: 100_001,
  });
  assert.equal(econGood.cliff?.code, 'HAIKU_100K_5X_CLIFF');
});

test('Q1-2027 cliff detector: analyzeLogs JSON & formatAnalyzeReport terminal summaries + TTL drift visibility', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-q1-2027-'));
  try {
    const claudeDir = join(dir, 'claude');
    const codexDir = join(dir, 'codex');
    mkdirSync(claudeDir, { recursive: true });
    mkdirSync(codexDir, { recursive: true });

    writeFileSync(
      join(claudeDir, 'cliffs.jsonl'),
      [
        JSON.stringify({
          type: 'assistant',
          sessionId: 's-haiku',
          timestamp: '2026-12-26T02:00:00.000Z',
          message: {
            id: 'm_h1',
            model: 'claude-haiku-5.5',
            usage: {
              input_tokens: 1,
              cache_read_input_tokens: 80_000,
              cache_creation_input_tokens: 20_000,
              cache_creation: { ephemeral_5m_input_tokens: 0, ephemeral_1h_input_tokens: 20_000 },
              output_tokens: 1_000,
            },
          },
        }),
        JSON.stringify({
          type: 'assistant',
          sessionId: 's-haiku',
          timestamp: '2026-12-26T02:01:00.000Z',
          message: {
            id: 'm_h2',
            model: 'claude-haiku-5.5',
            usage: {
              input_tokens: 100,
              cache_read_input_tokens: 100_000,
              cache_creation_input_tokens: 0,
              output_tokens: 500,
            },
          },
        }),
        JSON.stringify({
          type: 'assistant',
          sessionId: 's-opus',
          timestamp: '2026-12-26T02:02:00.000Z',
          message: {
            id: 'm_o1',
            model: 'claude-opus-5.6',
            usage: {
              input_tokens: 50_000,
              cache_read_input_tokens: 450_000,
              cache_creation_input_tokens: 0,
              output_tokens: 1_000,
            },
          },
        }),
      ].join('\n') + '\n',
      'utf8'
    );

    writeFileSync(
      join(codexDir, 'cliffs.jsonl'),
      [
        JSON.stringify({
          type: 'response.completed',
          timestamp: '2026-12-26T02:03:00.000Z',
          response: {
            id: 'r_sol',
            model: 'gpt-6.2-sol',
            usage: {
              input_tokens: 300_000,
              input_tokens_details: { cached_tokens: 250_000 },
              output_tokens: 2_000,
            },
          },
        }),
        JSON.stringify({
          type: 'response.completed',
          timestamp: '2026-12-26T02:04:00.000Z',
          response: {
            id: 'r_gem4',
            model: 'gemini-4-neon',
            usage: {
              input_tokens: 5_000,
              input_tokens_details: { cached_tokens: 0 },
              output_tokens: 100,
            },
          },
        }),
      ].join('\n') + '\n',
      'utf8'
    );

    const report = await analyzeLogs({ claudeDir, codexDir, source: 'all' });
    assert.equal(report.summary.turnsAnalyzed, 5);
    assert.equal(report.summary.cliffTurns, 4);
    assert.ok(report.summary.cliffExtraCostUsd > 0);
    const byCode = Object.fromEntries(report.summary.cliffs.map((c) => [c.code, c]));
    assert.equal(byCode.HAIKU_100K_5X_CLIFF?.turns, 2);
    assert.equal(byCode.GPT6_272K_2X_CLIFF?.turns, 1);
    assert.equal(byCode.GEMINI4_JAN12_IMPLICIT_WRITE_ADVISORY?.turns, 1);
    assert.equal(byCode.GEMINI_31_200K_CLIFF, undefined);

    const text = formatAnalyzeReport(report, { color: false });
    assert.match(text, /Context Cliffs/);
    assert.match(text, /HAIKU_100K_5X_CLIFF turns=2 \| \+\$/);
    assert.match(text, /GPT6_272K_2X_CLIFF turns=1 \| \+\$/);
    assert.match(text, /GEMINI4_JAN12_IMPLICIT_WRITE_ADVISORY turns=1 \| \+\$/);
    assert.match(text, /cache_write=20,000 \(1h=20,000\)/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

const BANNED_BRAND_PATTERNS = [
  new RegExp(['sa', 'ts', '4', 'to', 'ke', 'ns'].join(''), 'i'),
  new RegExp(['bh', 'b', 'tc'].join(''), 'i'),
  new RegExp(['be', 'i', 'ha', 'i'].join(''), 'i'),
  new RegExp(['ka', '\\.', 'b', 'h'].join(''), 'i'),
  /\u5317\u6d77/,
];
const CONFUSABLE_MAP = {
  '\u0430': 'a', '\u0410': 'a', '\u03b1': 'a', '\u0391': 'a',
  '\u0432': 'b', '\u0412': 'b', '\u03b2': 'b', '\u0392': 'b',
  '\u0441': 'c', '\u0421': 'c', '\u04bd': 'c', '\u03f2': 'c', '\u03f9': 'c',
  '\u0435': 'e', '\u0415': 'e', '\u0454': 'e', '\u03b5': 'e', '\u0395': 'e',
  '\u043d': 'h', '\u041d': 'h', '\u04bb': 'h', '\u04ba': 'h', '\u03b7': 'h', '\u0397': 'h',
  '\u0456': 'i', '\u0406': 'i', '\u03b9': 'i', '\u0399': 'i',
  '\u0458': 'j', '\u0408': 'j', '\u03f3': 'j', '\u037f': 'j',
  '\u043a': 'k', '\u041a': 'k', '\u03ba': 'k', '\u039a': 'k',
  '\u04cf': 'l', '\u04c0': 'l',
  '\u043c': 'm', '\u041c': 'm', '\u03bc': 'm', '\u039c': 'm',
  '\u03bd': 'n', '\u039d': 'n',
  '\u043e': 'o', '\u041e': 'o', '\u03bf': 'o', '\u039f': 'o',
  '\u0440': 'p', '\u0420': 'p', '\u03c1': 'p', '\u03a1': 'p',
  '\u0455': 's', '\u0405': 's', '\u03c2': 's', '\u03c3': 's',
  '\u0442': 't', '\u0422': 't', '\u03c4': 't', '\u03a4': 't',
  '\u0443': 'y', '\u0423': 'y', '\u03c5': 'u', '\u03a5': 'u',
  '\u0445': 'x', '\u0425': 'x', '\u03c7': 'x', '\u03a7': 'x',
};
const CONFUSABLE_RE = new RegExp(`[${Object.keys(CONFUSABLE_MAP).join('')}]`, 'g');
const STRIP_IGNORABLES_RE = /[\p{Cf}\p{Cc}\p{Co}\p{Mn}\p{Me}]/gu;

function normalizeBrandText(text) {
  return text
    .normalize('NFKD')
    .replace(STRIP_IGNORABLES_RE, '')
    .toLowerCase()
    .replace(CONFUSABLE_RE, (ch) => CONFUSABLE_MAP[ch] ?? ch);
}

function findBrandHitsInText(text, label) {
  const hits = [];
  const candidates = [text, text.replace(/\0/g, ''), normalizeBrandText(text), normalizeBrandText(text.replace(/\0/g, ''))];
  for (const re of BANNED_BRAND_PATTERNS) {
    if (candidates.some((c) => re.test(c))) hits.push(`${label} matched ${re}`);
  }
  return hits;
}

function findBrandHitsInBuffer(buf, label) {
  const views = [buf.toString('utf8')];
  for (const offset of [0, 1]) {
    const avail = buf.length - offset;
    if (avail < 2) continue;
    const slice = buf.subarray(offset, offset + avail - (avail % 2));
    views.push(slice.toString('utf16le'));
    const be = Buffer.from(slice);
    be.swap16();
    views.push(be.toString('utf16le'));
  }
  const seen = new Set();
  const hits = [];
  for (const v of views) {
    for (const h of findBrandHitsInText(v, label)) {
      if (!seen.has(h)) {
        seen.add(h);
        hits.push(h);
      }
    }
  }
  return hits;
}

test('brand air-gap: every git-tracked file, dotfile, symlink target, and normalized encoding stays clean', () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const rawList = execFileSync('git', ['ls-files', '-z'], { cwd: root });
  const files = rawList.toString('utf8').split('\0').filter(Boolean);
  assert.ok(files.length > 0, 'git ls-files -z must return tracked files');

  const hits = [];
  for (const rel of files) {
    hits.push(...findBrandHitsInText(rel, `path:${rel}`));
    const full = join(root, rel);
    const st = lstatSync(full);
    if (st.isSymbolicLink()) {
      const target = readlinkSync(full);
      hits.push(...findBrandHitsInText(target, `symlink:${rel}`));
      hits.push(`${rel} unexpected tracked symlink -> ${target}`);
    } else if (st.isFile()) {
      hits.push(...findBrandHitsInBuffer(readFileSync(full), rel));
    } else {
      hits.push(`${rel} unsupported tracked entry`);
    }
  }
  assert.deepEqual(hits, []);

  // Regression proofs for W3-100 P1-1: UTF-16LE (aligned & odd-offset), Cyrillic/Greek confusables, and Cf/Co/Mn strippers
  const plainToken = ['sa', 'ts', '4', 'to', 'ke', 'ns'].join('');
  assert.ok(findBrandHitsInBuffer(Buffer.from(plainToken, 'utf16le'), '.brand').length > 0);
  assert.ok(
    findBrandHitsInBuffer(Buffer.concat([Buffer.from([0x20]), Buffer.from(plainToken, 'utf16le')]), '.brand-odd').length > 0
  );
  const utf16be = Buffer.from(plainToken, 'utf16le');
  utf16be.swap16();
  assert.ok(findBrandHitsInBuffer(utf16be, '.brand-be').length > 0);
  const cyrillicToken = ['s', '\u0430', 'ts', '4', 'to', 'ke', 'ns'].join('');
  assert.ok(findBrandHitsInBuffer(Buffer.from(cyrillicToken, 'utf8'), '.brand-cyr').length > 0);
  assert.ok(findBrandHitsInBuffer(Buffer.from(cyrillicToken, 'utf16le'), '.brand-cyr-u16').length > 0);
  // Regression proof for Astra W3-111 P1-2: odd-offset UTF-16BE (plain & Cyrillic confusable)
  assert.ok(
    findBrandHitsInBuffer(Buffer.concat([Buffer.from([0x20]), utf16be]), '.odd-be-plain').length > 0
  );
  const cyrillicBe = Buffer.from(cyrillicToken, 'utf16le');
  cyrillicBe.swap16();
  assert.ok(
    findBrandHitsInBuffer(Buffer.concat([Buffer.from([0x20]), cyrillicBe]), '.odd-be-cyr').length > 0
  );
  const greekObfuscated = ['s', '\u03b1', 't', 's', '\u200b', '4', 't', '\u03bf', '\u0301', 'k', '\uE000', 'e', 'ns'].join('');
  assert.ok(findBrandHitsInBuffer(Buffer.from(greekObfuscated, 'utf8'), '.brand-grk').length > 0);
  const fullwidth = ['\uff53', '\uff41', '\uff54', '\uff53', '4', 'to', 'ke', 'ns'].join('');
  assert.ok(findBrandHitsInBuffer(Buffer.from(fullwidth, 'utf8'), '.brand-fw').length > 0);
});

test('Astra W3-93 regressions: Haiku 5.5 5x output parity, GPT-6.3-sol/GPT-6-astra SSOT cliff, input parity, and non-finite aggregate guard', async () => {
  // 1. P0: Haiku 5.5 output 5x parity between calculateTurnEconomics() and detectContextCliff()
  const haiku = calculateTurnEconomics({
    model: 'claude-haiku-5.5',
    uncachedInputTokens: 100_001,
    outputTokens: 1_000,
  });
  const haikuBase = (100_001 * 0.1 + 1_000 * 0.5) / 1e6;
  assert.equal(haiku.inputCliffMultiplier, 5);
  assert.equal(haiku.outputCliffMultiplier, 5);
  assert.equal(haiku.cliff?.outputMultiplier, 5);
  assert.ok(Math.abs(haiku.outputCostUsd - (1_000 * 2.5) / 1e6) < 1e-12);
  assert.ok(Math.abs(haiku.totalActualCostUsd - haikuBase * 5) < 1e-12);
  assert.ok(Math.abs(haiku.cliff.extraCostUsd - (haiku.totalActualCostUsd - haikuBase)) < 1e-12);

  // 2. P1 + P2: Every GPT-6 model recognized by lookupModelPricing() (incl. gpt-6.3-sol & gpt-6-astra) hits GPT6_272K_2X_CLIFF
  for (const model of ['gpt-6.3-sol', 'gpt-6-astra', 'gpt-6.0-astra', 'gpt-6.2-sol', 'gpt-6.1-terra', 'gpt-6-luna', 'gpt-6-cyber']) {
    assert.equal(detectContextCliff({ model, uncachedInputTokens: 272_000 }), null, `${model} at 272k`);
    const econ = calculateTurnEconomics({ model, uncachedInputTokens: 272_001, outputTokens: 1_000 });
    assert.equal(econ.cliff?.code, 'GPT6_272K_2X_CLIFF', model);
    assert.equal(econ.inputCliffMultiplier, 2, model);
    assert.equal(econ.outputCliffMultiplier, 1.5, model);
    const p = econ.pricing;
    const base = (272_001 * p.inputPerMTok + 1_000 * p.outputPerMTok) / 1e6;
    assert.ok(Math.abs(econ.cliff.extraCostUsd - (econ.totalActualCostUsd - base)) < 1e-12, model);
  }
  assert.equal(detectContextCliff({ model: 'gpt-6.4-astra', uncachedInputTokens: 300_000 }), null);

  // Gemini 3.1 Pro econ parity: writes NOT doubled while input/cache-read=2x, output=1.5x
  const g31 = calculateTurnEconomics({
    model: 'gemini-3.1-pro',
    uncachedInputTokens: 100_000,
    cacheReadTokens: 100_000,
    cacheWrite5mTokens: 1,
    outputTokens: 1_000,
  });
  assert.equal(g31.cliff?.code, 'GEMINI_31_200K_CLIFF');
  assert.equal(g31.inputCliffMultiplier, 2);
  assert.equal(g31.outputCliffMultiplier, 1.5);
  const g31Base = (100_000 * 2 + 100_000 * 0.2 + 1 * 2 + 1_000 * 12) / 1e6;
  assert.ok(Math.abs(g31.cliff.extraCostUsd - (g31.totalActualCostUsd - g31Base)) < 1e-12);

  // 3. P1: Sanitized-vs-cliff input parity (never apply a cliff when detectContextCliff() returns null)
  for (const input of [
    { uncachedInputTokens: 100_000.5 },
    { uncachedInputTokens: '100001' },
    { uncachedInputTokens: 100_001, cacheReadTokens: Number.NaN },
    { uncachedInputTokens: Number.MAX_SAFE_INTEGER, cacheReadTokens: Number.MAX_SAFE_INTEGER },
  ]) {
    const e = calculateTurnEconomics({ model: 'claude-haiku-5.5', ...input });
    const d = detectContextCliff({ model: 'claude-haiku-5.5', ...input });
    assert.equal(d, null);
    assert.equal(e.cliff, null);
    assert.equal(e.inputCliffMultiplier, 1);
    assert.equal(e.outputCliffMultiplier, 1);
    assert.equal(e.cliffApplied, null);
  }

  // Gemini 4 named models share 'g4' schedule consistently on 2027-01-12 (only when cliff is non-null)
  const g4Neon = calculateTurnEconomics({
    model: 'gemini-4-neon',
    uncachedInputTokens: 2_051,
    cacheWrite5mTokens: 40,
    observedAt: '2027-01-12T00:00:00Z',
  });
  assert.equal(g4Neon.effectiveCacheWrite5mMultiplier, 1.25);
  assert.equal(g4Neon.cliffApplied, 'gemini_4_write_1_25x_2027_01_12');
  const g4BadBatch = calculateTurnEconomics({
    model: 'gemini-4-neon',
    uncachedInputTokens: 2_051,
    cacheWrite5mTokens: 40,
    observedAt: '2027-01-12T00:00:00Z',
    batch: 'false',
  });
  assert.equal(g4BadBatch.effectiveCacheWrite5mMultiplier, 1.25);

  // 4. P1: Non-finite / safe-precision aggregate guard (never silently round Infinity -> 0)
  for (const bad of [Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, Number.NaN, -1, Number.MAX_VALUE]) {
    const s = { sum: 1, overflow: false };
    addCliffCost(s, bad);
    assert.equal(s.overflow, true, `bad=${String(bad)}`);
  }
  const precisionState = { sum: 0, overflow: false };
  addCliffCost(precisionState, 9e11);
  assert.equal(precisionState.overflow, false);
  addCliffCost(precisionState, 1e11);
  assert.equal(precisionState.overflow, true);

  // End-to-end analyzeLogs overflow check (95 x $10B gpt-6-astra turns > 2^53 / 1e4 USD precision ceiling)
  const dir = mkdtempSync(join(tmpdir(), 'cacheaudit-w393-ovf-'));
  try {
    const codexDir = join(dir, 'codex');
    const claudeDir = join(dir, 'claude');
    mkdirSync(codexDir, { recursive: true });
    mkdirSync(claudeDir, { recursive: true });
    const lines = [];
    for (let i = 0; i < 95; i++) {
      lines.push(JSON.stringify({
        type: 'response.completed',
        timestamp: `2026-12-26T03:${String(Math.floor(i / 60)).padStart(2, '0')}:${String(i % 60).padStart(2, '0')}.000Z`,
        response: { id: `r_ovf_${i}`, model: 'gpt-6-astra', usage: { input_tokens: 1e15, output_tokens: 0 } },
      }));
    }
    writeFileSync(join(codexDir, 'ovf.jsonl'), lines.join('\n') + '\n', 'utf8');
    const report = await analyzeLogs({ claudeDir, codexDir, source: 'codex' });
    assert.equal(report.summary.cliffTurns, 95);
    assert.equal(report.summary.cliffExtraCostUsd, null);
    assert.ok(report.summary.warnings.includes('cliff_cost_overflow'));
    assert.equal(report.summary.cliffs[0].code, 'GPT6_272K_2X_CLIFF');
    assert.equal(report.summary.cliffs[0].extraCostUsd, null);
    assert.equal(report.summary.cliffs[0].costOverflow, true);
    const out = formatAnalyzeReport(report, { color: false });
    assert.match(out, /GPT6_272K_2X_CLIFF turns=95 \| \+n\/a/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Astra W3-101 regressions: Gemini 4 cliff parity and GPT-6.4+ exclusion', () => {
  // P0-1: Gemini 4 on 2027-01-12 must NOT set cliffApplied or 1.25x when detectContextCliff() returns null
  for (const input of [
    { model: 'gemini-4', uncachedInputTokens: 0, observedAt: '2027-01-12' },
    { model: 'gemini-4', uncachedInputTokens: 60, cacheWrite5mTokens: 40, observedAt: '2027-01-12T00:00:00Z' },
    { model: 'gemini-4-neon', uncachedInputTokens: 2_050, cacheWrite5mTokens: 100, observedAt: '2027-01-12T00:00:00Z' },
    { model: 'gemini-4', uncachedInputTokens: 3_000.5, observedAt: '2027-01-12' },
  ]) {
    assert.equal(detectContextCliff(input), null);
    const e = calculateTurnEconomics(input);
    assert.equal(e.cliff, null);
    assert.equal(e.cliffApplied, null);
    assert.equal(e.effectiveCacheWrite5mMultiplier, 1);
  }

  // P1-1: GPT-6.4+ (incl. multi-digit/4-digit minors like Astra W3-111 gpt-6.1000-sol) excluded from 'g6' cliff
  assert.notEqual(lookupModelPricing('gpt-6.1000-sol').family, 'gpt-6-sol');
  assert.equal(lookupModelPricing('gpt-6.1000-sol').estimated, true);
  assert.equal(detectContextCliff({ model: 'gpt-6.1000-sol', uncachedInputTokens: 272_001 }), null);
  for (const futureModel of [
    'gpt-6.4-sol', 'gpt-6.5-sol', 'gpt-6.9-sol', 'gpt-6-4-sol', 'gpt-6.10-sol', 'gpt-6.100-sol',
    'gpt-6.1000-sol', 'gpt-6-1000-sol', 'gpt-6.10000-sol', 'gpt-6.1000', 'gpt-6.4',
    'gpt-6.00-sol', 'gpt-6.04-sol', 'gpt-6.20261001', 'gpt-6.20261001-sol', 'gpt-6-202610010',
    'gpt-6.4-luna', 'gpt-6.4-terra', 'gpt-6.4-astra', 'gpt-6.1000-luna', 'gpt-6.1000-terra',
    'gpt-6.1000-astra', 'openai/gpt-6.4-sol:extended', 'openai/gpt-6.1000-sol:extended',
  ]) {
    assert.equal(detectContextCliff({ model: futureModel, uncachedInputTokens: 272_001 }), null, futureModel);
    const e = calculateTurnEconomics({ model: futureModel, uncachedInputTokens: 272_001, outputTokens: 100 });
    assert.equal(e.pricing.estimated, true, futureModel);
    assert.equal(e.cliff, null, futureModel);
    assert.equal(e.cliffApplied, null, futureModel);
    assert.equal(e.inputCliffMultiplier, 1, futureModel);
    assert.equal(e.outputCliffMultiplier, 1, futureModel);
  }
  assert.equal(lookupModelPricing('gpt-6-20261001').family, 'gpt-6-sol');
  assert.equal(lookupModelPricing('gpt-6-20261001-sol').family, 'gpt-6-sol');
  for (const covered of [
    'gpt-6', 'gpt-6.0', 'gpt-6-0-sol', 'gpt-6:extended', 'gpt-6@20261001',
    'gpt-6-20261001', 'gpt-6-20261001-sol', 'gpt-6.3-sol', 'gpt-6.2-sol', 'gpt-6.1-sol',
    'gpt-6-astra', 'gpt-6.0-astra', 'gpt-6.1-terra', 'gpt-6-luna', 'gpt-6-cyber',
  ]) {
    assert.equal(detectContextCliff({ model: covered, uncachedInputTokens: 272_001 })?.code, 'GPT6_272K_2X_CLIFF', covered);
  }
});
