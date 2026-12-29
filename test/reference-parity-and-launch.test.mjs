import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { runCli } from '../src/cli.mjs';
import { runProbe } from '../src/probe.mjs';
import { computeTrustAssessment } from '../src/trust.mjs';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const REF_DIR = join(REPO_ROOT, 'docs', 'reference');
const LAUNCH_PACK_PATH = join(REPO_ROOT, 'docs', 'launch-pack-v0.3.md');
const README_PATH = join(REPO_ROOT, 'README.md');

/**
 * Strict RFC 4180 CSV parser returning array of rows (each row is string[]).
 * Rejects malformed quotes or inconsistent column counts.
 */
function parseRfc4180Csv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;
  let fieldStart = true;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
          const next = text[i + 1];
          if (next !== undefined && next !== ',' && next !== '\n' && next !== '\r') {
            throw new Error(`RFC 4180 violation: unexpected character "${next}" after closing quote`);
          }
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      if (!fieldStart) {
        throw new Error('RFC 4180 violation: unescaped quote inside unquoted field');
      }
      inQuotes = true;
      fieldStart = false;
    } else if (ch === ',') {
      row.push(field);
      field = '';
      fieldStart = true;
    } else if (ch === '\r' || ch === '\n') {
      if (ch === '\r' && text[i + 1] === '\n') i += 1;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
      fieldStart = true;
    } else {
      field += ch;
      fieldStart = false;
    }
  }

  if (inQuotes) {
    throw new Error('RFC 4180 violation: unterminated quoted field');
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }

  assert.ok(rows.length >= 2, 'CSV must have header and at least one data row');
  const expectedCols = rows[0].length;
  for (let r = 1; r < rows.length; r++) {
    assert.equal(
      rows[r].length,
      expectedCols,
      `CSV row ${r + 1} has ${rows[r].length} columns, expected ${expectedCols}`
    );
  }
  return { headers: rows[0], records: rows.slice(1) };
}

/**
 * Parse Markdown pipe tables under a heading and strip inline code backticks from cells.
 */
function extractMarkdownTable(md, headingPrefix) {
  const lines = md.split(/\r?\n/);
  const startIdx = lines.findIndex((l) => l.startsWith(headingPrefix));
  assert.ok(startIdx >= 0, `Missing heading "${headingPrefix}" in Markdown`);

  let i = startIdx + 1;
  while (i < lines.length && !lines[i].trim().startsWith('|')) {
    i += 1;
  }
  const tableLines = [];
  while (i < lines.length && lines[i].trim().startsWith('|')) {
    tableLines.push(lines[i].trim());
    i += 1;
  }
  assert.ok(tableLines.length >= 3, `Expected Markdown table under "${headingPrefix}"`);

  const splitRow = (line) => {
    assert.ok(line.startsWith('|') && line.endsWith('|'));
    return line
      .slice(1, -1)
      .split('|')
      .map((cell) => cell.trim().replace(/^`([^`]*)`$/, '$1'));
  };

  const headers = splitRow(tableLines[0]);
  const dataRows = tableLines.slice(2).map(splitRow);
  return { headers, rows: dataRows };
}

function assertCwe1236Safe(csvLabel, headers, records) {
  const hazardRe = /^[\s]*[=+\-@\t\r]/;
  for (const h of headers) {
    assert.equal(hazardRe.test(h), false, `${csvLabel} header CWE-1236 hazard: ${h}`);
  }
  for (let r = 0; r < records.length; r++) {
    for (let c = 0; c < records[r].length; c++) {
      const val = records[r][c];
      assert.equal(
        hazardRe.test(val),
        false,
        `${csvLabel} row ${r + 1} col ${headers[c]} CWE-1236 hazard: ${val}`
      );
      assert.equal(
        /[\r\n]/.test(val),
        false,
        `${csvLabel} row ${r + 1} col ${headers[c]} contains raw newline`
      );
    }
  }
}

function makeIo() {
  let out = '';
  let err = '';
  return {
    stdout: { write: (s) => { out += s; } },
    stderr: { write: (s) => { err += s; } },
    getOut: () => out,
    getErr: () => err,
  };
}

test('Astra W3-22 P0-1 & P2-1: strict 1:1 parity across cache-fields.json, cache-fields.csv, cache-break-rules.csv, and Markdown', () => {
  const json = JSON.parse(readFileSync(join(REF_DIR, 'cache-fields.json'), 'utf8'));
  const usageCsvRaw = readFileSync(join(REF_DIR, 'cache-fields.csv'), 'utf8');
  const breakCsvRaw = readFileSync(join(REF_DIR, 'cache-break-rules.csv'), 'utf8');
  const md = readFileSync(join(REF_DIR, 'cache-fields-and-break-rules.md'), 'utf8');

  assert.equal(json.usage_fields.length, 6);
  assert.equal(json.break_rules.length, 11);
  assert.deepEqual(json.csv_exports, {
    usage_fields: 'cache-fields.csv',
    break_rules: 'cache-break-rules.csv',
  });

  // Markdown header links all three machine-readable exports and mirrors core metadata
  assert.match(md, /\[`cache-fields\.json`\]\(cache-fields\.json\)/);
  assert.match(md, /\[`cache-fields\.csv`\]\(cache-fields\.csv\)/);
  assert.match(md, /\[`cache-break-rules\.csv`\]\(cache-break-rules\.csv\)/);
  assert.ok(md.includes(`Canonical UTC check date: \`${json.checked_date_utc}\``));
  assert.ok(md.includes(`Schema version: \`${json.schema_version}\``));
  assert.ok(md.includes(`License: ${json.license}`));

  const usageCols = [
    'vendor',
    'api',
    'cache_hit_field',
    'overlap_rule',
    'total_input_formula',
    'hit_definition',
    'zero_means',
    'write_or_miss_field',
    'cacheaudit_v0_3_support',
    'checked_date_utc',
    'official_doc_url',
  ];
  const breakCols = [
    'vendor',
    'model_tier_scope',
    'mode',
    'min_tokens',
    'min_tokens_note',
    'default_ttl',
    'extended_ttl',
    'write_multiplier',
    'read_multiplier',
    'position_0_edit_effect',
    'miss_proof_field',
    'cacheaudit_v0_3_support',
    'checked_date_utc',
    'official_doc_url',
  ];

  // RFC 4180 + CWE-1236 validation on both CSVs
  const usageCsv = parseRfc4180Csv(usageCsvRaw);
  const breakCsv = parseRfc4180Csv(breakCsvRaw);
  assert.deepEqual(usageCsv.headers, usageCols);
  assert.deepEqual(breakCsv.headers, breakCols);
  assert.equal(usageCsv.records.length, json.usage_fields.length);
  assert.equal(breakCsv.records.length, json.break_rules.length);
  assertCwe1236Safe('cache-fields.csv', usageCsv.headers, usageCsv.records);
  assertCwe1236Safe('cache-break-rules.csv', breakCsv.headers, breakCsv.records);

  // Markdown Table 1 (usage_fields) & Table 2 (break_rules)
  const mdUsage = extractMarkdownTable(md, '## 1. ');
  const mdBreak = extractMarkdownTable(md, '## 2. ');
  assert.equal(mdUsage.headers.length, usageCols.length);
  assert.equal(mdUsage.rows.length, json.usage_fields.length);
  assert.equal(mdBreak.headers.length, breakCols.length);
  assert.equal(mdBreak.rows.length, json.break_rules.length);

  // Strict enum check for P2-1
  const validSupportEnums = new Set(['probe+analyze', 'analyze+normalize', 'reference-only']);
  const sourceSet = new Set(json.sources);

  for (let i = 0; i < json.usage_fields.length; i++) {
    const obj = json.usage_fields[i];
    assert.deepEqual(Object.keys(obj), usageCols);
    assert.ok(
      validSupportEnums.has(obj.cacheaudit_v0_3_support),
      `Invalid cacheaudit_v0_3_support enum at usage_fields[${i}]: ${obj.cacheaudit_v0_3_support}`
    );
    assert.ok(sourceSet.has(obj.official_doc_url), `URL missing from sources: ${obj.official_doc_url}`);
    for (let c = 0; c < usageCols.length; c++) {
      const col = usageCols[c];
      const expected = String(obj[col]);
      assert.equal(usageCsv.records[i][c], expected, `usage_fields[${i}].${col} JSON vs CSV mismatch`);
      assert.equal(mdUsage.rows[i][c], expected, `usage_fields[${i}].${col} JSON vs MD mismatch`);
    }
  }

  for (let i = 0; i < json.break_rules.length; i++) {
    const obj = json.break_rules[i];
    assert.deepEqual(Object.keys(obj), breakCols);
    assert.equal(typeof obj.min_tokens, 'number');
    assert.ok(Number.isInteger(obj.min_tokens) && obj.min_tokens > 0);
    assert.ok(
      validSupportEnums.has(obj.cacheaudit_v0_3_support),
      `Invalid cacheaudit_v0_3_support enum at break_rules[${i}]: ${obj.cacheaudit_v0_3_support}`
    );
    assert.ok(sourceSet.has(obj.official_doc_url), `URL missing from sources: ${obj.official_doc_url}`);
    for (let c = 0; c < breakCols.length; c++) {
      const col = breakCols[c];
      const expected = String(obj[col]);
      assert.equal(breakCsv.records[i][c], expected, `break_rules[${i}].${col} JSON vs CSV mismatch`);
      assert.equal(mdBreak.rows[i][c], expected, `break_rules[${i}].${col} JSON vs MD mismatch`);
    }
  }

  // Sources section 1:1 URL parity between JSON and Markdown Section 4
  const sourcesIdx = md.indexOf('## 4. Official Vendor Sources');
  assert.ok(sourcesIdx >= 0);
  const mdSourceUrls = [...md.slice(sourcesIdx).matchAll(/https:\/\/[^\s)]+/g)].map((m) => m[0]);
  assert.deepEqual(mdSourceUrls, json.sources);
});

test('Astra W3-22 P1-2: reference pack uses vendor-scoped prefix matching and avoids blanket token-0 claim', () => {
  const md = readFileSync(join(REF_DIR, 'cache-fields-and-break-rules.md'), 'utf8');
  const jsonRaw = readFileSync(join(REF_DIR, 'cache-fields.json'), 'utf8');
  const breakCsvRaw = readFileSync(join(REF_DIR, 'cache-break-rules.csv'), 'utf8');

  for (const [name, content] of [
    ['cache-fields-and-break-rules.md', md],
    ['cache-fields.json', jsonRaw],
    ['cache-break-rules.csv', breakCsvRaw],
  ]) {
    assert.equal(
      /strictly\s+(?:as a prefix\s+)?starting at token\s+`?0`?/i.test(content),
      false,
      `${name} still contains blanket "strictly starting at token 0" claim`
    );
    assert.equal(
      /Strict match from token 0/i.test(content),
      false,
      `${name} still contains blanket "Strict match from token 0" claim`
    );
  }

  assert.match(
    md,
    /covers the longest matching cacheable prefix from the vendor-defined breakpoint or explicit cache object boundary; the first differing token truncates reuse from that point onward/
  );
  assert.match(jsonRaw, /the first differing token truncates reuse from that/i);
  assert.match(breakCsvRaw, /immutable cached object boundary/i);
});

test('Astra W3-22 P1-1: Anthropic SSE terminates on message_stop (not message_delta) and docs reflect exact terminal events', async () => {
  // 1. Anthropic stream stopping after message_delta WITHOUT message_stop must be flagged truncated
  const missingStopReport = await runProbe({
    provider: 'anthropic',
    baseUrl: 'https://gw.example.test',
    apiKey: 'ca-p1-1-test-key',
    model: 'claude-sonnet-5-5',
    settleDelayMs: 0,
    transport: async ({ turn }) => ({
      status: 200,
      headers: { 'content-type': 'text/event-stream' },
      body: [
        `event: message_start\ndata: ${JSON.stringify({
          type: 'message_start',
          message: {
            id: `msg_trunc_${turn}`,
            model: 'claude-sonnet-5-5',
            usage:
              turn === 1
                ? { input_tokens: 20, cache_creation_input_tokens: 2200, cache_read_input_tokens: 0, output_tokens: 1 }
                : { input_tokens: 20, cache_creation_input_tokens: 0, cache_read_input_tokens: 2200, output_tokens: 1 },
          },
        })}\n\n`,
        `event: content_block_delta\ndata: ${JSON.stringify({
          type: 'content_block_delta',
          delta: { type: 'text_delta', text: turn === 1 ? 'OK-1' : 'OK-2' },
        })}\n\n`,
        `event: message_delta\ndata: ${JSON.stringify({
          type: 'message_delta',
          delta: { stop_reason: 'end_turn' },
          usage: { output_tokens: 4 },
        })}\n\n`,
        // Turn 1 terminates cleanly on message_stop; Turn 2 drops before message_stop
        ...(turn === 1 ? [`event: message_stop\ndata: {"type":"message_stop"}\n\n`] : []),
      ].join(''),
    }),
  });

  assert.equal(missingStopReport.turns.turn1.streamCompleted, true);
  assert.equal(missingStopReport.turns.turn1.streamTruncated, false);
  assert.equal(missingStopReport.turns.turn1.stopReason, 'end_turn');
  assert.equal(missingStopReport.turns.turn1.usage.outputTokens, 4);

  assert.equal(missingStopReport.turns.turn2.streamCompleted, false);
  assert.equal(missingStopReport.turns.turn2.streamTruncated, true);
  assert.equal(missingStopReport.turns.turn2.stopReason, 'end_turn');
  const trust = computeTrustAssessment(missingStopReport);
  assert.equal(trust.streamingTruncation.flagged, true);
  assert.equal(trust.tamperDetected, true);

  // 2. OpenAI stream emits response.completed or response.incomplete before [DONE]
  const openaiReport = await runProbe({
    provider: 'openai',
    baseUrl: 'https://oai.example.test',
    apiKey: 'sk-p1-1-oai-key',
    model: 'gpt-6.1-sol',
    settleDelayMs: 0,
    transport: async ({ turn }) => ({
      status: 200,
      headers: { 'content-type': 'text/event-stream' },
      body:
        turn === 1
          ? [
              'data: {"type":"response.created","response":{"id":"r1","model":"gpt-6.1-sol"}}\n\n',
              'data: {"type":"response.completed","response":{"id":"r1","model":"gpt-6.1-sol","status":"completed","usage":{"input_tokens":2200,"output_tokens":4}}}\n\n',
              'data: [DONE]\n\n',
            ].join('')
          : [
              'data: {"type":"response.created","response":{"id":"r2","model":"gpt-6.1-sol"}}\n\n',
              'data: {"type":"response.incomplete","response":{"id":"r2","model":"gpt-6.1-sol","status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":2200,"input_tokens_details":{"cached_tokens":2200},"output_tokens":2}}}\n\n',
              'data: [DONE]\n\n',
            ].join(''),
    }),
  });
  assert.equal(openaiReport.turns.turn1.streamCompleted, true);
  assert.equal(openaiReport.turns.turn1.streamTruncated, false);
  assert.equal(openaiReport.turns.turn2.streamCompleted, false);
  assert.equal(openaiReport.turns.turn2.streamTruncated, true);

  // 3. Docs must never pair message_stop/message_delta as equal terminal events
  const launchPack = readFileSync(LAUNCH_PACK_PATH, 'utf8');
  const readme = readFileSync(README_PATH, 'utf8');
  for (const [label, doc] of [
    ['docs/launch-pack-v0.3.md', launchPack],
    ['README.md', readme],
  ]) {
    assert.equal(
      /`?message_stop`?\s*\/\s*`?message_delta`?|`?message_delta`?\s*\/\s*`?message_stop`?/i.test(doc),
      false,
      `${label} still pairs message_stop/message_delta as equal terminal events`
    );
    assert.match(doc, /message_stop/);
    assert.match(doc, /message_delta/);
    assert.match(doc, /response\.completed/);
    assert.match(doc, /response\.incomplete/);
  }
});

test('Astra W3-22 P1-4 & P2-3: documented CLI flags work end-to-end, TTFT ratio wording is exact, and all 6 X tweets stay <= 280 chars', async () => {
  const work = mkdtempSync(join(tmpdir(), 'cacheaudit-launch-cli-'));
  try {
    // Verify --help and flag combinations documented in launch pack
    for (const argv of [
      ['--help'],
      ['--analyze', '--help'],
      ['--compare', '--help'],
      ['--fail-on-tamper', '--help'],
    ]) {
      const io = makeIo();
      const rc = await runCli(argv, { stdout: io.stdout, stderr: io.stderr, env: {} });
      assert.equal(rc, 0, `Expected exit 0 for ${argv.join(' ')}`);
      const out = io.getOut();
      for (const flag of ['--probe', '--analyze', '--compare', '--fail-on-tamper', '--min-grade', '--aggregate', '--html']) {
        assert.ok(out.includes(flag), `--help output missing ${flag}`);
      }
    }

    // Verify --analyze --days 30 --json works offline
    const emptyDir = join(work, 'empty');
    const analyzeIo = makeIo();
    const analyzeRc = await runCli(
      ['--analyze', '--days', '30', '--claude-dir', emptyDir, '--codex-dir', emptyDir, '--json'],
      { stdout: analyzeIo.stdout, stderr: analyzeIo.stderr, env: {} }
    );
    assert.equal(analyzeRc, 0);
    assert.equal(JSON.parse(analyzeIo.getOut()).mode, 'analyze');

    // Verify --compare ... --html --out ... --min-grade B --fail-on-tamper works end-to-end
    const honestPath = join(work, 'direct.json');
    const tamperPath = join(work, 'proxy.json');
    const htmlOut = join(work, 'leaderboard.html');
    const baseTurn1 = {
      ttftMs: 600,
      streamCompleted: true,
      streamTruncated: false,
      stopReason: 'end_turn',
      usage: { totalInputTokens: 2220, cacheWrite5mTokens: 2200, cacheWrite1hTokens: 0, cacheReadTokens: 0, uncachedInputTokens: 20, outputTokens: 4 },
    };
    const honestReport = {
      mode: 'probe',
      provider: 'anthropic',
      endpoint: 'https://api.anthropic.com/v1/messages',
      requestedModel: 'claude-sonnet-5-5',
      resolvedModel: 'claude-sonnet-5-5',
      verdict: 'pass',
      metrics: { cachePassThroughRatio: 0.99, effectiveDiscountRatio: 0.94, effectiveInputMultiplier: 0.06, ttftTurn1Ms: 600, ttftTurn2Ms: 180, ttftSpeedupRatio: 3.33 },
      turns: {
        turn1: baseTurn1,
        turn2: { ttftMs: 180, streamCompleted: true, streamTruncated: false, stopReason: 'end_turn', usage: { totalInputTokens: 2220, cacheWrite5mTokens: 0, cacheWrite1hTokens: 0, cacheReadTokens: 2200, uncachedInputTokens: 20, outputTokens: 4 } },
      },
    };
    const tamperedReport = {
      ...honestReport,
      endpoint: 'https://proxy.example.com/v1/messages',
      resolvedModel: 'claude-haiku-4-5',
    };
    writeFileSync(honestPath, JSON.stringify(honestReport), 'utf8');
    writeFileSync(tamperPath, JSON.stringify(tamperedReport), 'utf8');

    const passIo = makeIo();
    const passRc = await runCli(
      ['--compare', honestPath, '--html', '--out', htmlOut, '--min-grade', 'B', '--fail-on-tamper'],
      { stdout: passIo.stdout, stderr: passIo.stderr, env: {} }
    );
    assert.equal(passRc, 0);

    const failIo = makeIo();
    const failRc = await runCli(
      ['--compare', honestPath, tamperPath, '--html', '--out', htmlOut, '--min-grade', 'B', '--fail-on-tamper'],
      { stdout: failIo.stdout, stderr: failIo.stderr, env: {} }
    );
    assert.equal(failRc, 2, 'Expected exit 2 from --compare --fail-on-tamper on downgraded route');

    // Verify TTFT_turn1 / TTFT_turn2 >= 1.5 wording and all 6 X tweets <= 280 chars
    const launchPack = readFileSync(LAUNCH_PACK_PATH, 'utf8');
    assert.equal(/>=\s*1\.5x\s*faster/i.test(launchPack), false, 'Ambiguous ">=1.5x faster" phrasing remains');
    assert.match(launchPack, /TTFT_turn1 \/ TTFT_turn2 >= 1\.5/);

    const tweetBlocks = [...launchPack.matchAll(/### Tweet (\d+)[^\n]*\n\n```text\n([\s\S]*?)\n```/g)];
    assert.equal(tweetBlocks.length, 6, 'Expected exactly 6 X Thread tweets');
    const allTweetsText = tweetBlocks.map((m) => m[2]).join('\n');
    for (const [, numStr, body] of tweetBlocks) {
      const num = Number(numStr);
      assert.ok(
        body.length <= 280,
        `Tweet ${num} exceeds 280 characters: ${body.length} chars`
      );
      if (num === 1) {
        assert.equal(/https?:\/\//i.test(body), false, 'Tweet 1 must contain 0 external links');
      }
    }
    for (const flag of ['--analyze', '--probe', '--compare', '--fail-on-tamper']) {
      assert.ok(allTweetsText.includes(flag), `X Thread missing documented flag ${flag}`);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('Packaging invariant: docs/ and docs/reference/ remain excluded from npm files whitelist', () => {
  const pkg = JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8'));
  assert.deepEqual(pkg.files, ['bin/', 'src/', 'README.md', 'LICENSE']);
  for (const entry of pkg.files) {
    assert.equal(String(entry).includes('docs'), false);
    assert.equal(String(entry).includes('reference'), false);
  }
});
