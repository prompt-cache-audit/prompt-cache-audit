import { createHash } from 'node:crypto';
import { isVerifiedReceiptResult, verifyReceipt } from './receipt.mjs';
import { compileSecretSanitizer } from './redact.mjs';
import { cleanSingleLine, fmtAuditTimestamp, normalizeCardTheme } from './share-card.mjs';
import {
  computePercentile,
  computeTrustAssessment,
  GRADE_RANK,
  normalizeGrade,
  TRUST_GRADES,
} from './trust.mjs';

const JSON_SCRIPT_ESCAPES = Object.freeze({
  '<': '\\u003c',
  '>': '\\u003e',
  '&': '\\u0026',
  '\u2028': '\\u2028',
  '\u2029': '\\u2029',
});

const JSON_SCRIPT_TEST_RE = /[<>&\u2028\u2029]/;
const JSON_SCRIPT_RE = /[<>&\u2028\u2029]/g;
const HEX_COLOR_RE = /^#[0-9a-fA-F]{3,8}$/;
const VALID_VERDICTS = new Set(['pass', 'warn', 'skimming']);
const VALID_RECEIPT_STATUSES = new Set(['unverified', 'none', 'invalid']);
const VALID_DOWNGRADE_RISKS = new Set(['none', 'low', 'medium', 'high']);

function replaceJsonScriptChar(ch) {
  return JSON_SCRIPT_ESCAPES[ch];
}

function safeStr(value) {
  if (typeof value === 'string') return value;
  if (value === null || value === undefined || typeof value === 'symbol') return '';
  try {
    return String(value);
  } catch {
    return '';
  }
}

export function escapeHtml(value) {
  const str = safeStr(value);
  const len = str.length;
  let i = 0;
  for (; i < len; i++) {
    const c = str.charCodeAt(i);
    if (c === 38 || c === 60 || c === 62 || c === 34 || c === 39 || c < 0x20 || c === 0x7f || c >= 0xd800) {
      break;
    }
  }
  if (i === len) return str;
  let out = str.slice(0, i);
  let last = i;
  for (; i < len; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0x20 && code < 0x7f) {
      let esc;
      if (code === 38) esc = '&amp;';
      else if (code === 60) esc = '&lt;';
      else if (code === 62) esc = '&gt;';
      else if (code === 34) esc = '&quot;';
      else if (code === 39) esc = '&#39;';
      else continue;
      if (i > last) out += str.slice(last, i);
      out += esc;
      last = i + 1;
      continue;
    }
    if (code === 9 || code === 10 || code === 13) continue;
    if (code < 0x20 || code === 0x7f || code === 0xfffe || code === 0xffff) {
      if (i > last) out += str.slice(last, i);
      last = i + 1;
      continue;
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < len) {
        const next = str.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          i += 1;
          continue;
        }
      }
      if (i > last) out += str.slice(last, i);
      last = i + 1;
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      if (i > last) out += str.slice(last, i);
      last = i + 1;
    }
  }
  return last < len ? out + str.slice(last) : out;
}

function safeJsonForScript(obj) {
  const raw = JSON.stringify(obj);
  if (!JSON_SCRIPT_TEST_RE.test(raw)) {
    return raw;
  }
  return raw.replace(JSON_SCRIPT_RE, replaceJsonScriptChar);
}

function fmtPct(v) {
  return typeof v === 'number' && Number.isFinite(v) ? `${(v * 100).toFixed(1)}%` : 'n/a';
}

function fmtMs(v) {
  return typeof v === 'number' && Number.isFinite(v) ? `${Math.round(v)} ms` : 'n/a';
}

function resolveSafeReceiptStatus(entry, options, secrets) {
  if (options?.publicKey && entry?.receipt && typeof entry.receipt === 'object') {
    const res = verifyReceipt(entry.receipt, options.publicKey, { report: entry, secrets });
    return {
      status: res.verified ? 'verified' : 'invalid',
      keyId: res.keyId || null,
      verificationResult: res,
    };
  }
  const rv =
    Object.hasOwn(entry, 'receiptVerification') &&
    entry.receiptVerification &&
    typeof entry.receiptVerification === 'object'
      ? entry.receiptVerification
      : null;
  if (!rv) return { status: 'none', keyId: null, verificationResult: null };
  const rawStatus = safeStr(rv.status).toLowerCase();
  if (rawStatus === 'verified') {
    return isVerifiedReceiptResult(rv)
      ? { status: 'verified', keyId: rv.keyId ?? null, verificationResult: rv }
      : { status: 'unverified', keyId: null, verificationResult: null };
  }
  if (VALID_RECEIPT_STATUSES.has(rawStatus)) {
    return { status: rawStatus, keyId: rv.keyId ?? null, verificationResult: null };
  }
  return { status: 'none', keyId: null, verificationResult: null };
}

function buildSafeRows(report, secrets, options = {}) {
  const entries = Array.isArray(report.entries)
    ? report.entries.filter((e) => e && typeof e === 'object' && !Array.isArray(e))
    : [];
  return entries.map((e, idx) => {
    const rv = resolveSafeReceiptStatus(e, options, secrets);
    const trustInput = rv.verificationResult
      ? { ...e, receiptVerification: rv.verificationResult }
      : { ...e, receiptVerification: { status: rv.status, verified: false } };
    const trust = computeTrustAssessment(trustInput, {
      secrets,
      thresholds: options.thresholds,
    });
    const m = e.metrics && typeof e.metrics === 'object' ? e.metrics : {};
    const safeGrade = normalizeGrade(trust.grade) || 'F';
    const safeGradeRank = Object.hasOwn(GRADE_RANK, safeGrade) ? GRADE_RANK[safeGrade] : 5;
    const safeScore = typeof trust.score === 'number' && Number.isFinite(trust.score)
      ? Math.max(0, Math.min(100, Math.round(trust.score)))
      : 0;
    const safeHitRate = typeof trust.effectiveCacheHitRate === 'number' && Number.isFinite(trust.effectiveCacheHitRate)
      ? Math.max(0, Math.min(1, trust.effectiveCacheHitRate))
      : 0;
    const safeSwallowDelta = typeof trust.cacheSwallowing?.delta === 'number' && Number.isFinite(trust.cacheSwallowing.delta)
      ? Math.max(0, trust.cacheSwallowing.delta)
      : 0;
    const safeVerdict = safeStr(e.verdict).toLowerCase();
    return {
      rank: Number.isInteger(e.rank) && e.rank > 0 ? e.rank : idx + 1,
      id: `gw-${idx}`,
      label: cleanSingleLine(e.label || `gateway-${idx + 1}`, 64, secrets),
      provider: cleanSingleLine(e.provider || 'unknown', 24, secrets),
      model: cleanSingleLine(e.model || 'unknown', 64, secrets),
      requestedModel: cleanSingleLine(trust.silentDowngrade?.requested || e.model || 'unknown', 64, secrets),
      resolvedModel: cleanSingleLine(trust.silentDowngrade?.resolved || e.model || 'unknown', 64, secrets),
      host: cleanSingleLine(e.host || 'custom', 64, secrets),
      verdict: VALID_VERDICTS.has(safeVerdict) ? safeVerdict : 'warn',
      verdictSummary: cleanSingleLine(e.verdictSummary || '', 220, secrets),
      runCount: typeof e.runCount === 'number' && Number.isFinite(e.runCount) && e.runCount > 0 ? Math.round(e.runCount) : 1,
      hitRate: safeHitRate,
      multiplier: typeof m.effectiveInputMultiplier === 'number' && Number.isFinite(m.effectiveInputMultiplier) && m.effectiveInputMultiplier >= 0
        ? m.effectiveInputMultiplier
        : 1,
      costPerMTok: typeof m.effectiveCostPerMTokUsd === 'number' && Number.isFinite(m.effectiveCostPerMTokUsd) && m.effectiveCostPerMTokUsd >= 0
        ? m.effectiveCostPerMTokUsd
        : null,
      grade: safeGrade,
      gradeRank: safeGradeRank,
      score: safeScore,
      color: HEX_COLOR_RE.test(safeStr(trust.color)) ? trust.color : '#64748b',
      archetype: cleanSingleLine(trust.archetype || 'honest-official', 32, secrets),
      tamperDetected: Boolean(trust.tamperDetected),
      prefixTampered: Boolean(trust.prefixTampering?.flagged),
      prefixReason: trust.prefixTampering?.reason ? cleanSingleLine(trust.prefixTampering.reason, 48, secrets) : null,
      injectedTokens: typeof trust.prefixTampering?.injectedTokens === 'number' && Number.isFinite(trust.prefixTampering.injectedTokens)
        ? Math.max(0, trust.prefixTampering.injectedTokens)
        : 0,
      swallowingFlagged: Boolean(trust.cacheSwallowing?.flagged),
      swallowingDelta: safeSwallowDelta,
      swallowingReason: trust.cacheSwallowing?.reason ? cleanSingleLine(trust.cacheSwallowing.reason, 48, secrets) : null,
      downgradeRisk: VALID_DOWNGRADE_RISKS.has(trust.silentDowngrade?.risk)
        ? trust.silentDowngrade.risk
        : 'none',
      downgradeFlagged: Boolean(trust.silentDowngrade?.flagged),
      downgradeReason: trust.silentDowngrade?.reason ? cleanSingleLine(trust.silentDowngrade.reason, 48, secrets) : null,
      streamTruncated: Boolean(trust.streamingTruncation?.flagged),
      p50Ms: typeof trust.latency?.p50Ms === 'number' && Number.isFinite(trust.latency.p50Ms) ? trust.latency.p50Ms : null,
      p95Ms: typeof trust.latency?.p95Ms === 'number' && Number.isFinite(trust.latency.p95Ms) ? trust.latency.p95Ms : null,
      t1Ms: typeof trust.latency?.turn1Ms === 'number' && Number.isFinite(trust.latency.turn1Ms) ? trust.latency.turn1Ms : null,
      t2Ms: typeof trust.latency?.turn2Ms === 'number' && Number.isFinite(trust.latency.turn2Ms) ? trust.latency.turn2Ms : null,
      speedup: typeof trust.latency?.speedupRatio === 'number' && Number.isFinite(trust.latency.speedupRatio) ? trust.latency.speedupRatio : null,
      throttled: Boolean(trust.latency?.throttled),
      receiptStatus: rv.status,
      receiptKeyId: rv.keyId ? cleanSingleLine(rv.keyId, 24, secrets) : null,
      deductions: Array.isArray(trust.deductions)
        ? trust.deductions.slice(0, 10).map((d) => ({
            code: cleanSingleLine(d?.code || 'rule', 32, secrets),
            points: typeof d?.points === 'number' && Number.isFinite(d.points) ? d.points : 0,
            detail: cleanSingleLine(d?.detail || '', 120, secrets),
          }))
        : [],
    };
  });
}

function renderSsrRows(rows) {
  if (rows.length === 0) {
    return '<tr><td colspan="9" class="empty">No gateway probe reports supplied.</td></tr>';
  }
  let html = '';
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const pf = r.prefixTampered ? 'FLAGGED' : 'Clean';
    const sw = r.swallowingFlagged ? `-${(r.swallowingDelta * 100).toFixed(1)}%` : '0.0%';
    const dg = r.downgradeFlagged ? r.downgradeRisk.toUpperCase() : 'None';
    const rec = r.receiptStatus.toUpperCase();
    html += `<tr data-id="${escapeHtml(r.id)}">`
      + `<td class="mono">#${r.rank}</td>`
      + `<td><strong>${escapeHtml(r.label)}</strong><div class="sub mono">${escapeHtml(r.model)} · ${escapeHtml(r.host)}</div></td>`
      + `<td><span class="gbadge" style="--gc:${escapeHtml(r.color)}">${escapeHtml(r.grade)}</span> <span class="sub mono">${r.score}</span></td>`
      + `<td class="mono">${fmtPct(r.hitRate)}</td>`
      + `<td><span class="pill ${r.prefixTampered ? 'bad' : 'ok'}">${pf}</span></td>`
      + `<td class="mono ${r.swallowingFlagged ? 'ink-bad' : ''}">${sw}</td>`
      + `<td><span class="pill ${r.downgradeFlagged ? 'bad' : 'ok'}">${dg}</span></td>`
      + `<td class="mono">${fmtMs(r.p50Ms)} / ${fmtMs(r.p95Ms)}</td>`
      + `<td><span class="pill ${r.receiptStatus === 'verified' ? 'ok' : r.receiptStatus === 'invalid' ? 'bad' : 'mut'}">${rec}</span></td>`
      + `</tr>`;
  }
  return html;
}

const CSS = `
:root,[data-theme="dark"]{
  --bg:#070b14;--bg2:#0d1526;--panel:#0e1729;--panel2:#131f36;--border:#1e3050;--div:#192842;
  --text:#f1f5f9;--text2:#94a3b8;--muted:#64748b;--accent:#22d3ee;--ok:#34d399;--ok-bg:#063a2e;
  --warn:#fbbf24;--warn-bg:#3b2809;--bad:#fb7185;--bad-bg:#450a1f;--mut-bg:#152033;
  --row-alt:#0b1322;--row-hover:#15233c;--shadow:0 18px 50px rgba(0,0,0,.55);
}
[data-theme="light"]{
  --bg:#f8fafc;--bg2:#eef3f9;--panel:#ffffff;--panel2:#f1f5f9;--border:#cbd5e1;--div:#e2e8f0;
  --text:#0f172a;--text2:#475569;--muted:#64748b;--accent:#0284c7;--ok:#047857;--ok-bg:#ecfdf5;
  --warn:#b45309;--warn-bg:#fffbeb;--bad:#be123c;--bad-bg:#fff1f2;--mut-bg:#f1f5f9;
  --row-alt:#f8fafc;--row-hover:#eef6ff;--shadow:0 18px 50px rgba(15,23,42,.18);
}
*{box-sizing:border-box}
html,body{margin:0;padding:0;min-height:100%;background:linear-gradient(145deg,var(--bg),var(--bg2));color:var(--text);font-family:ui-sans-serif,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;overflow-x:hidden}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,'Liberation Mono',monospace;font-variant-numeric:tabular-nums}
.wrap{max-width:1360px;margin:0 auto;padding:24px 20px 48px}
header{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;padding-bottom:18px;border-bottom:1px solid var(--div)}
.brand{display:flex;align-items:center;gap:12px;min-width:0}
.emblem{width:38px;height:38px;border-radius:10px;background:var(--mut-bg);border:1px solid var(--border);display:grid;place-items:center;flex:none}
h1{font-size:19px;margin:0;letter-spacing:.02em;line-height:1.2}
.subtitle{font-size:12px;color:var(--text2);margin-top:3px;word-break:break-word}
.hdr-actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
button,.chip{font:inherit;font-size:12px;font-weight:600;color:var(--text);background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:7px 12px;cursor:pointer;transition:border-color .15s,background .15s}
button:hover,.chip:hover{border-color:var(--accent)}
button:disabled{opacity:.45;cursor:not-allowed}
.chip.active{background:var(--accent);color:#04121d;border-color:var(--accent)}
.btn-primary{background:var(--accent);color:#04121d;border-color:var(--accent)}
.kpis{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin:18px 0}
.kpi{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:12px 14px;min-width:0}
.kpi .k{font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);font-weight:700}
.kpi .v{font-size:22px;font-weight:700;margin-top:4px;line-height:1.15;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.kpi .s{font-size:11px;color:var(--text2);margin-top:3px}
.toolbar{display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin:14px 0}
.search{background:var(--panel);border:1px solid var(--border);color:var(--text);border-radius:8px;padding:8px 12px;font-size:13px;min-width:220px;flex:1;max-width:340px}
.search:focus{outline:2px solid var(--accent);outline-offset:1px}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.table-wrap{background:var(--panel);border:1px solid var(--border);border-radius:14px;overflow:hidden}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
thead th{background:var(--panel2);color:var(--muted);font-size:10.5px;text-transform:uppercase;letter-spacing:.06em;text-align:left;padding:11px 12px;border-bottom:1px solid var(--border);cursor:pointer;white-space:nowrap;user-select:none}
thead th:hover{color:var(--text)}
thead th .arr{margin-left:4px;opacity:.45}
thead th.sorted{color:var(--accent)}
thead th.sorted .arr{opacity:1}
tbody tr{border-bottom:1px solid var(--div);transition:background .12s}
tbody tr:nth-child(even){background:var(--row-alt)}
tbody tr:hover{background:var(--row-hover)}
tbody tr.selected{outline:1px solid var(--accent);background:var(--row-hover)}
tbody tr:last-child{border-bottom:none}
td{padding:11px 12px;vertical-align:middle}
.sub{font-size:11px;color:var(--text2);margin-top:2px;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.gbadge{display:inline-flex;align-items:center;justify-content:center;min-width:32px;padding:2px 8px;border-radius:6px;background:var(--gc,#64748b);color:#fff;font-weight:800;font-size:12px}
.bar{width:68px;height:6px;border-radius:3px;background:var(--mut-bg);overflow:hidden;margin-top:4px}
.bar>i{display:block;height:100%;border-radius:3px;background:var(--ok)}
.bar>i.mid{background:var(--warn)}.bar>i.low{background:var(--bad)}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:10.5px;font-weight:700;letter-spacing:.03em;white-space:nowrap;border:1px solid transparent}
.pill.ok{background:var(--ok-bg);color:var(--ok);border-color:color-mix(in srgb,var(--ok) 40%,transparent)}
.pill.warn{background:var(--warn-bg);color:var(--warn);border-color:color-mix(in srgb,var(--warn) 40%,transparent)}
.pill.bad{background:var(--bad-bg);color:var(--bad);border-color:color-mix(in srgb,var(--bad) 40%,transparent)}
.pill.mut{background:var(--mut-bg);color:var(--text2);border-color:var(--border)}
.ink-ok{color:var(--ok)}.ink-warn{color:var(--warn)}.ink-bad{color:var(--bad)}
.selbox{width:16px;height:16px;accent-color:var(--accent);cursor:pointer;vertical-align:middle}
.gw-cell{display:flex;align-items:center;gap:9px;min-width:0}
.empty{text-align:center;color:var(--text2);padding:34px 16px}
.cards{display:none;gap:10px;padding:10px}
.mcard{background:var(--panel2);border:1px solid var(--border);border-radius:12px;padding:12px}
.mcard.selected{border-color:var(--accent)}
.mcard-top{display:flex;justify-content:space-between;align-items:center;gap:8px}
.mcard-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:10px;font-size:12px}
.mcard-grid .lbl{font-size:10px;color:var(--muted);text-transform:uppercase}
footer{margin-top:18px;display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;color:var(--muted);font-size:11px;border-top:1px solid var(--div);padding-top:12px}
.backdrop{position:fixed;inset:0;background:rgba(2,6,23,.6);backdrop-filter:blur(2px);display:none;z-index:40}
.backdrop.open{display:block}
.drawer{position:fixed;top:0;right:0;height:100%;width:min(760px,100vw);background:var(--panel);border-left:1px solid var(--border);box-shadow:var(--shadow);transform:translateX(100%);visibility:hidden;opacity:0;pointer-events:none;transition:transform .2s ease,opacity .2s ease;z-index:50;display:flex;flex-direction:column}
.drawer.open{transform:translateX(0);visibility:visible;opacity:1;pointer-events:auto}
.drawer-hdr{display:flex;justify-content:space-between;align-items:center;padding:16px 20px;border-bottom:1px solid var(--div)}
.drawer-hdr h2{margin:0;font-size:16px}
.drawer-body{padding:18px 20px;overflow-y:auto;flex:1}
.diff-grid{width:100%;border-collapse:collapse;font-size:12.5px}
.diff-grid th,.diff-grid td{padding:9px 10px;border-bottom:1px solid var(--div);text-align:left;vertical-align:top}
.diff-grid th{color:var(--muted);font-size:10.5px;text-transform:uppercase;background:var(--panel2)}
.win{color:var(--ok);font-weight:700}.lose{color:var(--bad);font-weight:700}
.dlist{margin:6px 0 0;padding-left:16px;font-size:11.5px;color:var(--text2)}
.dnote{font-size:11.5px;color:var(--text2);margin:0 0 12px}
@media (max-width:980px){.kpis{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media (max-width:760px){
  .wrap{padding:16px 12px 36px}
  .kpis{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
  .kpi:last-child{grid-column:1 / -1}
  .kpi .v{font-size:19px}
  .scroll{display:none}
  .cards{display:grid}
  .search{min-width:0;max-width:none;width:100%}
  .drawer{top:auto;bottom:0;left:0;right:0;height:86vh;width:100vw;border-left:none;border-top:1px solid var(--border);border-radius:16px 16px 0 0;transform:translateY(100%)}
  .drawer.open{transform:translateY(0)}
}
`;

const CLIENT_JS = `
(()=>{
  const root=document.documentElement;
  const el=document.getElementById('ca-data');
  const DATA=el?JSON.parse(el.textContent||'{}'):{rows:[]};
  const rows=Array.isArray(DATA.rows)?DATA.rows:[];
  let sortKey='gradeRank',sortDir='asc',filter='all',query='',selected=[];
  const $=(id)=>document.getElementById(id);
  const mk=(tag,cls,txt)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined&&txt!==null)n.textContent=String(txt);return n;};
  const pct=(v)=>typeof v==='number'&&isFinite(v)?(v*100).toFixed(1)+'%':'n/a';
  const ms=(v)=>typeof v==='number'&&isFinite(v)?Math.round(v)+' ms':'n/a';
  const setTheme=(t)=>{
    root.setAttribute('data-theme',t);
    const b=$('themeBtn');if(b)b.textContent=t==='dark'?'Light Theme':'Dark Theme';
    try{localStorage.setItem('cacheaudit-theme',t);}catch{}
  };
  const themeBtn=$('themeBtn');
  if(themeBtn){themeBtn.addEventListener('click',()=>setTheme(root.getAttribute('data-theme')==='dark'?'light':'dark'));}
  const updateCmpBtn=()=>{
    const b=$('cmpBtn');if(!b)return;
    b.textContent='Compare ('+selected.length+'/2)';
    b.disabled=selected.length!==2;
  };
  const toggleSelect=(id)=>{
    const idx=selected.indexOf(id);
    if(idx>=0)selected.splice(idx,1);
    else{if(selected.length>=2)selected.shift();selected.push(id);}
    updateCmpBtn();render();
  };
  const filteredSorted=()=>{
    const q=query.trim().toLowerCase();
    const out=rows.filter((r)=>{
      if(filter==='top'&&!(r.grade==='A+'||r.grade==='A'))return false;
      if(filter==='mid'&&!(r.grade==='B'||r.grade==='C'))return false;
      if(filter==='risk'&&!r.tamperDetected&&r.grade!=='D'&&r.grade!=='F')return false;
      if(filter==='verified'&&r.receiptStatus!=='verified')return false;
      if(!q)return true;
      return [r.label,r.model,r.host,r.provider,r.archetype,r.grade].join(' ').toLowerCase().includes(q);
    });
    const dir=sortDir==='asc'?1:-1;
    const cmpVal=(a,b,k)=>{
      const av=a[k],bv=b[k];
      if(av===null||av===undefined)return bv===null||bv===undefined?0:1;
      if(bv===null||bv===undefined)return -1;
      if(typeof av==='number'&&typeof bv==='number')return (av-bv)*dir;
      return String(av).localeCompare(String(bv))*dir;
    };
    out.sort((a,b)=>{
      const c=cmpVal(a,b,sortKey);
      return c!==0?c:(a.rank-b.rank);
    });
    return out;
  };
  const makePill=(cls,txt)=>mk('span','pill '+cls,txt);
  const makeGradeBadge=(r)=>{
    const wrap=mk('span');
    const b=mk('span','gbadge',r.grade);b.style.setProperty('--gc',r.color||'#64748b');
    wrap.appendChild(b);
    const sc=mk('span','sub mono',' '+r.score);wrap.appendChild(sc);
    return wrap;
  };
  const render=()=>{
    const list=filteredSorted();
    const tb=$('tblBody');const cards=$('mobileCards');
    if(tb){
      tb.textContent='';
      if(list.length===0){
        const tr=mk('tr');const td=mk('td','empty','No gateways match the active filter.');td.colSpan=9;tr.appendChild(td);tb.appendChild(tr);
      }else{
        for(const r of list){
          const tr=mk('tr',selected.includes(r.id)?'selected':'');
          tr.setAttribute('data-id',r.id);
          const tdRank=mk('td','mono');
          const cb=mk('input','selbox');cb.type='checkbox';cb.checked=selected.includes(r.id);cb.setAttribute('aria-label','Select '+r.label+' for comparison');
          cb.addEventListener('change',()=>toggleSelect(r.id));
          const rw=mk('div','gw-cell');rw.appendChild(cb);rw.appendChild(mk('span',null,'#'+r.rank));tdRank.appendChild(rw);
          const tdGw=mk('td');
          const nm=mk('strong',null,r.label);tdGw.appendChild(nm);
          tdGw.appendChild(mk('div','sub mono',r.model+' · '+r.host));
          const tdGrade=mk('td');tdGrade.appendChild(makeGradeBadge(r));
          const tdHit=mk('td','mono');tdHit.appendChild(mk('div',null,pct(r.hitRate)));
          const bar=mk('div','bar');const fill=mk('i',r.hitRate>=0.85?'':r.hitRate>=0.4?'mid':'low');fill.style.width=Math.max(0,Math.min(100,r.hitRate*100)).toFixed(1)+'%';bar.appendChild(fill);tdHit.appendChild(bar);
          const tdPre=mk('td');tdPre.appendChild(makePill(r.prefixTampered?'bad':'ok',r.prefixTampered?'FLAGGED':'Clean'));
          if(r.streamTruncated){tdPre.appendChild(mk('div','sub ink-bad','stream truncated'));}
          const tdSw=mk('td','mono '+(r.swallowingFlagged?'ink-bad':''),r.swallowingFlagged?'-'+(r.swallowingDelta*100).toFixed(1)+'%':'0.0%');
          const tdDg=mk('td');tdDg.appendChild(makePill(r.downgradeFlagged?'bad':'ok',r.downgradeFlagged?r.downgradeRisk.toUpperCase():'None'));
          const tdLat=mk('td','mono '+(r.throttled?'ink-warn':''),ms(r.p50Ms)+' / '+ms(r.p95Ms));
          tdLat.appendChild(mk('div','sub mono','T1 '+ms(r.t1Ms)+' -> T2 '+ms(r.t2Ms)));
          const tdRec=mk('td');tdRec.appendChild(makePill(r.receiptStatus==='verified'?'ok':r.receiptStatus==='invalid'?'bad':'mut',r.receiptStatus.toUpperCase()));
          tr.append(tdRank,tdGw,tdGrade,tdHit,tdPre,tdSw,tdDg,tdLat,tdRec);
          tb.appendChild(tr);
        }
      }
    }
    if(cards){
      cards.textContent='';
      if(list.length===0){cards.appendChild(mk('div','empty','No gateways match the active filter.'));}
      for(const r of list){
        const c=mk('div','mcard'+(selected.includes(r.id)?' selected':''));
        const top=mk('div','mcard-top');
        const left=mk('div','gw-cell');
        const cb=mk('input','selbox');cb.type='checkbox';cb.checked=selected.includes(r.id);cb.setAttribute('aria-label','Select '+r.label);
        cb.addEventListener('change',()=>toggleSelect(r.id));
        const info=mk('div');info.appendChild(mk('strong',null,'#'+r.rank+' '+r.label));info.appendChild(mk('div','sub mono',r.model));
        left.append(cb,info);
        top.append(left,makeGradeBadge(r));
        const g=mk('div','mcard-grid');
        const item=(l,node)=>{const d=mk('div');d.appendChild(mk('div','lbl',l));d.appendChild(node);return d;};
        g.append(
          item('Cache Hit',mk('div','mono',pct(r.hitRate))),
          item('Latency p50/p95',mk('div','mono',ms(r.p50Ms)+' / '+ms(r.p95Ms))),
          item('Prefix Tamper',makePill(r.prefixTampered?'bad':'ok',r.prefixTampered?'FLAGGED':'Clean')),
          item('Swallow Delta',mk('div','mono '+(r.swallowingFlagged?'ink-bad':''),r.swallowingFlagged?'-'+(r.swallowingDelta*100).toFixed(1)+'%':'0.0%')),
          item('Downgrade Risk',makePill(r.downgradeFlagged?'bad':'ok',r.downgradeFlagged?r.downgradeRisk.toUpperCase():'None')),
          item('Receipt',makePill(r.receiptStatus==='verified'?'ok':r.receiptStatus==='invalid'?'bad':'mut',r.receiptStatus.toUpperCase()))
        );
        c.append(top,g);cards.appendChild(c);
      }
    }
    document.querySelectorAll('thead th[data-sort]').forEach((th)=>{
      const k=th.getAttribute('data-sort');
      th.classList.toggle('sorted',k===sortKey);
      const arr=th.querySelector('.arr');
      if(arr)arr.textContent=k===sortKey?(sortDir==='asc'?'▲':'▼'):'↕';
    });
  };
  document.querySelectorAll('thead th[data-sort]').forEach((th)=>{
    th.addEventListener('click',()=>{
      const k=th.getAttribute('data-sort');
      if(sortKey===k)sortDir=sortDir==='asc'?'desc':'asc';
      else{sortKey=k;sortDir=(k==='hitRate'||k==='score')?'desc':'asc';}
      render();
    });
  });
  const searchEl=$('searchInput');
  if(searchEl)searchEl.addEventListener('input',(e)=>{query=e.target.value||'';render();});
  document.querySelectorAll('.chip[data-filter]').forEach((ch)=>{
    ch.addEventListener('click',()=>{
      filter=ch.getAttribute('data-filter')||'all';
      document.querySelectorAll('.chip[data-filter]').forEach((x)=>x.classList.toggle('active',x===ch));
      render();
    });
  });
  const openDrawer=()=>{
    if(selected.length!==2)return;
    const a=rows.find((x)=>x.id===selected[0]);
    const b=rows.find((x)=>x.id===selected[1]);
    if(!a||!b)return;
    const body=$('drawerBody');body.textContent='';
    body.appendChild(mk('p','dnote','Side-by-side audit comparison of selected gateways. Higher cache hit and score are better; lower latency and swallowing delta are better.'));
    const tbl=mk('table','diff-grid');
    const thead=mk('thead');const hr=mk('tr');
    hr.append(mk('th',null,'Metric'),mk('th',null,a.label),mk('th',null,b.label));
    thead.appendChild(hr);tbl.appendChild(thead);
    const tb=mk('tbody');
    const addRow=(label,av,bv,aw,bw)=>{
      const tr=mk('tr');
      tr.append(mk('td',null,label),mk('td','mono '+(aw||''),av),mk('td','mono '+(bw||''),bv));
      tb.appendChild(tr);
    };
    const cmp=(av,bv,higherBetter)=>typeof av==='number'&&typeof bv==='number'&&av!==bv?(higherBetter?(av>bv?['win','lose']:['lose','win']):(av<bv?['win','lose']:['lose','win'])):['',''];
    const scC=cmp(a.score,b.score,true);addRow('Trust Grade / Score',a.grade+' ('+a.score+'/100)',b.grade+' ('+b.score+'/100)',scC[0],scC[1]);
    const htC=cmp(a.hitRate,b.hitRate,true);addRow('Cache Hit Rate',pct(a.hitRate),pct(b.hitRate),htC[0],htC[1]);
    addRow('Effective Multiplier',a.multiplier.toFixed(2)+'x',b.multiplier.toFixed(2)+'x',...(cmp(a.multiplier,b.multiplier,false)));
    addRow('Archetype',a.archetype,b.archetype);
    addRow('Prefix Tampering',a.prefixTampered?'FLAGGED ('+(a.prefixReason||'yes')+')':'Clean',b.prefixTampered?'FLAGGED ('+(b.prefixReason||'yes')+')':'Clean',a.prefixTampered?'lose':'win',b.prefixTampered?'lose':'win');
    const swC=cmp(a.swallowingDelta,b.swallowingDelta,false);addRow('Cache Swallow Delta',(a.swallowingDelta*100).toFixed(1)+'%',(b.swallowingDelta*100).toFixed(1)+'%',swC[0],swC[1]);
    addRow('Silent Downgrade',a.downgradeFlagged?a.downgradeRisk.toUpperCase()+' ('+(a.downgradeReason||'mismatch')+')':'None',b.downgradeFlagged?b.downgradeRisk.toUpperCase()+' ('+(b.downgradeReason||'mismatch')+')':'None',a.downgradeFlagged?'lose':'win',b.downgradeFlagged?'lose':'win');
    const tdReqA=mk('td','mono');tdReqA.appendChild(mk('div',null,a.requestedModel));tdReqA.appendChild(mk('div','sub','-> '+a.resolvedModel));
    const tdReqB=mk('td','mono');tdReqB.appendChild(mk('div',null,b.requestedModel));tdReqB.appendChild(mk('div','sub','-> '+b.resolvedModel));
    const trReq=mk('tr');trReq.append(mk('td',null,'Requested -> Resolved'),tdReqA,tdReqB);tb.appendChild(trReq);
    addRow('Stream Integrity',a.streamTruncated?'TRUNCATED':'Complete',b.streamTruncated?'TRUNCATED':'Complete',a.streamTruncated?'lose':'win',b.streamTruncated?'lose':'win');
    addRow('Latency p50 / p95',ms(a.p50Ms)+' / '+ms(a.p95Ms),ms(b.p50Ms)+' / '+ms(b.p95Ms),...(cmp(a.p95Ms,b.p95Ms,false)));
    addRow('TTFT (T1 -> T2)',ms(a.t1Ms)+' -> '+ms(a.t2Ms),ms(b.t1Ms)+' -> '+ms(b.t2Ms));
    addRow('Ed25519 Receipt',a.receiptStatus.toUpperCase()+(a.receiptKeyId?' ('+a.receiptKeyId+')':''),b.receiptStatus.toUpperCase()+(b.receiptKeyId?' ('+b.receiptKeyId+')':''));
    tbl.appendChild(tb);body.appendChild(tbl);
    for(const g of [a,b]){
      const h=mk('h3',null,g.label+' Score Deductions');h.style.fontSize='13px';h.style.margin='16px 0 4px';body.appendChild(h);
      if(!g.deductions.length){body.appendChild(mk('p','dnote','No deductions — clean pass-through telemetry.'));}
      else{const ul=mk('ul','dlist');for(const d of g.deductions){ul.appendChild(mk('li',null,'-'+d.points+' ['+d.code+'] '+d.detail));}body.appendChild(ul);}
    }
    $('drawer').classList.add('open');$('backdrop').classList.add('open');
  };
  const closeDrawer=()=>{$('drawer').classList.remove('open');$('backdrop').classList.remove('open');};
  if($('cmpBtn'))$('cmpBtn').addEventListener('click',openDrawer);
  if($('closeDrawer'))$('closeDrawer').addEventListener('click',closeDrawer);
  if($('backdrop'))$('backdrop').addEventListener('click',closeDrawer);
  document.addEventListener('keydown',(e)=>{if(e.key==='Escape')closeDrawer();});
  if (rows.length>=2){selected=[rows[0].id,rows[rows.length-1].id];}
  updateCmpBtn();
  render();
})();
`;

const CLIENT_JS_SHA256 = createHash('sha256').update(CLIENT_JS, 'utf8').digest('base64');

/**
 * Render a self-contained, zero-CDN, dark/light responsive HTML leaderboard
 * with sortable columns, filters, and a side-by-side diff drawer.
 * All untrusted fields are strictly HTML/JSON-escaped and secret-redacted.
 */
export function renderLeaderboardHtml(report, options = {}) {
  if (!report || typeof report !== 'object' || Array.isArray(report) || report.mode !== 'compare') {
    throw new Error('renderLeaderboardHtml requires a valid compare report');
  }
  const theme = normalizeCardTheme(options.theme);
  const secrets = compileSecretSanitizer(
    Array.isArray(options.secrets) ? options.secrets : []
  );
  const ts = fmtAuditTimestamp(report.timestamp);
  const title = cleanSingleLine(
    options.title || 'cacheaudit · Multi-Gateway Trust Leaderboard',
    80,
    secrets
  );
  const rows = buildSafeRows(report, secrets, options);
  let worstIdx = -1;
  let worstColor = '#64748b';
  let sumScore = 0;
  let tamperCount = 0;
  let bestHit = rows.length > 0 ? -Infinity : null;
  let verifiedCount = 0;
  const p50Samples = [];
  const p95Samples = [];
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const rank = r.gradeRank;
    if (rank > worstIdx) {
      worstIdx = rank;
      worstColor = r.color || '#64748b';
    }
    sumScore += r.score;
    if (r.tamperDetected) tamperCount += 1;
    if (r.hitRate > bestHit) bestHit = r.hitRate;
    if (r.receiptStatus === 'verified') verifiedCount += 1;
    if (r.p50Ms !== null) p50Samples.push(r.p50Ms);
    if (r.p95Ms !== null) p95Samples.push(r.p95Ms);
  }
  const worstGrade = worstIdx >= 0 ? TRUST_GRADES[worstIdx] : null;
  const averageScore = rows.length > 0 ? Math.round(sumScore / rows.length) : null;
  const trustSummary = { worstGrade, averageScore, tamperCount };
  const defaultSub = `${rows.length} gateway${rows.length === 1 ? '' : 's'} · zero-CDN offline report · audited ${ts.display}`;
  const subtitle = cleanSingleLine(options.label || defaultSub, 110, secrets);

  const p50Cohort = computePercentile(p50Samples, 50);
  const p95Cohort = computePercentile(p95Samples, 95);

  const payload = { title, subtitle, auditedAt: ts.iso, rows };
  const toggleText = theme === 'dark' ? 'Light Theme' : 'Dark Theme';

  return `<!DOCTYPE html>
<html lang="en" data-theme="${theme}">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; object-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-${CLIENT_JS_SHA256}'; img-src data:; base-uri 'none'; form-action 'none'"/>
<title>${escapeHtml(title)}</title>
<style>${CSS}</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="emblem" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"><path d="M12 3l8 3.2v6c0 4.6-3.2 7.8-8 9.3-4.8-1.5-8-4.7-8-9.3v-6L12 3z"/><path d="M8.5 12.2l2.4 2.4 4.8-4.8"/></svg>
      </div>
      <div>
        <h1>${escapeHtml(title)}</h1>
        <div class="subtitle mono">${escapeHtml(subtitle)}</div>
      </div>
    </div>
    <div class="hdr-actions">
      <button id="cmpBtn" class="btn-primary" type="button" disabled>Compare (0/2)</button>
      <button id="themeBtn" type="button">${toggleText}</button>
    </div>
  </header>

  <section class="kpis" aria-label="Summary metrics">
    <div class="kpi"><div class="k">Gateways Audited</div><div class="v mono">${rows.length}</div><div class="s">${verifiedCount} Ed25519 verified</div></div>
    <div class="kpi"><div class="k">Best Cache Hit</div><div class="v mono ink-ok">${fmtPct(bestHit)}</div><div class="s">Effective pass-through</div></div>
    <div class="kpi"><div class="k">Worst Trust Grade</div><div class="v mono" style="color:${escapeHtml(worstColor)}">${escapeHtml(trustSummary.worstGrade || 'N/A')}</div><div class="s">Avg score ${trustSummary.averageScore !== null ? `${trustSummary.averageScore}/100` : 'n/a'}</div></div>
    <div class="kpi"><div class="k">Tamper / Risk Flags</div><div class="v mono ${trustSummary.tamperCount > 0 ? 'ink-bad' : 'ink-ok'}">${trustSummary.tamperCount}</div><div class="s">Prefix · swallow · model · stream</div></div>
    <div class="kpi"><div class="k">Cohort Latency</div><div class="v mono">${fmtMs(p50Cohort)}</div><div class="s">p50 · p95 ${fmtMs(p95Cohort)}</div></div>
  </section>

  <div class="toolbar">
    <input id="searchInput" class="search" type="search" placeholder="Filter by gateway, model, host, or grade..." aria-label="Filter gateways"/>
    <div class="chips" role="group" aria-label="Quick filters">
      <button class="chip active" type="button" data-filter="all">All (${rows.length})</button>
      <button class="chip" type="button" data-filter="top">A+/A</button>
      <button class="chip" type="button" data-filter="mid">B/C</button>
      <button class="chip" type="button" data-filter="risk">Tamper / Risk</button>
      <button class="chip" type="button" data-filter="verified">Verified</button>
    </div>
  </div>

  <main class="table-wrap">
    <div class="scroll">
      <table>
        <thead>
          <tr>
            <th data-sort="rank"># <span class="arr">↕</span></th>
            <th data-sort="label">Gateway / Model <span class="arr">↕</span></th>
            <th data-sort="gradeRank" class="sorted">Trust Grade <span class="arr">▲</span></th>
            <th data-sort="hitRate">Cache Hit <span class="arr">↕</span></th>
            <th data-sort="prefixTampered">Prefix Tamper <span class="arr">↕</span></th>
            <th data-sort="swallowingDelta">Swallow Delta <span class="arr">↕</span></th>
            <th data-sort="downgradeRisk">Downgrade Risk <span class="arr">↕</span></th>
            <th data-sort="p95Ms">p50 / p95 <span class="arr">↕</span></th>
            <th data-sort="receiptStatus">Receipt <span class="arr">↕</span></th>
          </tr>
        </thead>
        <tbody id="tblBody">${renderSsrRows(rows)}</tbody>
      </table>
    </div>
    <div id="mobileCards" class="cards" aria-label="Gateway cards"></div>
  </main>

  <footer>
    <span>cacheaudit · self-contained zero-CDN report · secrets redacted</span>
    <span class="mono">AUDITED ${escapeHtml(ts.display)}</span>
  </footer>
</div>

<div id="backdrop" class="backdrop"></div>
<aside id="drawer" class="drawer" role="dialog" aria-modal="true" aria-labelledby="drawerTitle">
  <div class="drawer-hdr">
    <h2 id="drawerTitle">Side-by-Side Gateway Diff</h2>
    <button id="closeDrawer" type="button" aria-label="Close diff drawer">Close</button>
  </div>
  <div id="drawerBody" class="drawer-body"></div>
</aside>

<script id="ca-data" type="application/json">${safeJsonForScript(payload)}</script>
<script>${CLIENT_JS}</script>
</body>
</html>
`;
}
