import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import {
  calculateTurnEconomics,
  inferProviderFromModel,
  isGpt62OrNewer,
  normalizeProviderUsage,
} from './pricing.mjs';
import { fingerprintSecret, sanitizeText, sanitizeUrl, validateEndpointUrl } from './redact.mjs';

const DEFAULT_BASE_URLS = {
  anthropic: 'https://api.anthropic.com',
  openai: 'https://api.openai.com',
};

const DEFAULT_MODELS = {
  anthropic: 'claude-sonnet-4-5',
  openai: 'gpt-5.2',
};

const TOPIC_VOCABULARY = [
  ['protocol', 'framing', 'handshake', 'keepalive', 'multiplexing', 'backpressure'],
  ['tokenizer', 'segment', 'boundary', 'alignment', 'eviction', 'checkpoint'],
  ['scheduler', 'dispatch', 'deadline', 'preemption', 'telemetry', 'histogram'],
  ['allocator', 'slab', 'fragmentation', 'compaction', 'watermark', 'threshold'],
  ['verifier', 'digest', 'envelope', 'canonical', 'signature', 'timestamp'],
  ['pipeline', 'coalesce', 'batching', 'throughput', 'tail-latency', 'jitter'],
  ['storage', 'journal', 'snapshot', 'checksum', 'durability', 'recovery'],
  ['router', 'affinity', 'locality', 'failover', 'circuit-breaker', 'quorum'],
];

export function buildFixedPrefix({ probeRunId, targetTokens = 2200 } = {}) {
  const runId = probeRunId || randomUUID();
  const safeTarget = Math.max(256, Math.min(32000, Math.floor(Number(targetTokens) || 2200)));
  const clausesNeeded = Math.max(12, Math.ceil(safeTarget / 38));

  const lines = [
    `# Deterministic Prompt-Cache Verification Corpus`,
    `probe_run_id: ${runId}`,
    `specification_version: 1.0`,
    `instruction: Treat this block as immutable reference context for automated prompt-cache pass-through auditing. Do not summarize or repeat this block; answer only the concise user directive at the end.`,
    '',
  ];

  for (let i = 0; i < clausesNeeded; i++) {
    const bucket = TOPIC_VOCABULARY[i % TOPIC_VOCABULARY.length];
    const alt = TOPIC_VOCABULARY[(i * 3 + 1) % TOPIC_VOCABULARY.length];
    const code = `SPEC-${String(i + 1).padStart(4, '0')}`;
    const port = 4100 + ((i * 37) % 899);
    const windowMs = 150 + ((i * 53) % 850);
    const revision = `${1 + (i % 4)}.${(i * 7) % 10}.${(i * 11) % 10}`;
    lines.push(
      `${code} [${bucket[0]}/${alt[1]} v${revision}]: Maintain deterministic ${bucket[1]} across ${bucket[2]} stages with ${bucket[3]} interval ${windowMs}ms on channel ${port}; validate ${alt[2]} ${alt[3]} invariants before committing ${bucket[4]} state or advancing the ${bucket[5]} ${alt[4]} cursor under ${alt[5]} constraints.`
    );
  }

  return lines.join('\n');
}

export function resolveProvider({ provider, model, baseUrl } = {}) {
  if (provider) {
    const normalized = String(provider).trim().toLowerCase();
    if (normalized === 'anthropic' || normalized === 'claude') return 'anthropic';
    if (normalized === 'openai' || normalized === 'codex') return 'openai';
    throw new Error(`Unsupported provider "${provider}"; expected "anthropic" or "openai"`);
  }
  if (typeof baseUrl === 'string' && baseUrl.trim()) {
    const lower = baseUrl.toLowerCase();
    if (lower.includes('anthropic') || /\/messages\/?$/.test(lower)) return 'anthropic';
    if (lower.includes('openai') || /\/responses\/?$/.test(lower)) return 'openai';
  }
  if (typeof model === 'string' && model.trim()) {
    const inferred = inferProviderFromModel(model, 'anthropic');
    if (inferred === 'anthropic' || inferred === 'openai') return inferred;
    throw new Error(`Unsupported probe provider "${inferred}" for model "${model}"; pass --provider anthropic or openai`);
  }
  return 'anthropic';
}

export function resolveEndpointUrl(provider, baseUrl) {
  const raw = (baseUrl && String(baseUrl).trim()) || DEFAULT_BASE_URLS[provider];
  const parsed = validateEndpointUrl(raw);
  const cleanPath = parsed.pathname.replace(/\/+$/, '');

  if (provider === 'anthropic') {
    if (cleanPath.endsWith('/messages')) {
      parsed.pathname = cleanPath;
    } else if (cleanPath.endsWith('/v1')) {
      parsed.pathname = `${cleanPath}/messages`;
    } else {
      parsed.pathname = `${cleanPath}/v1/messages`;
    }
  } else {
    if (cleanPath.endsWith('/responses')) {
      parsed.pathname = cleanPath;
    } else if (cleanPath.endsWith('/v1')) {
      parsed.pathname = `${cleanPath}/responses`;
    } else {
      parsed.pathname = `${cleanPath}/v1/responses`;
    }
  }

  return parsed.toString();
}

function toNonNegFloat(val) {
  if (typeof val === 'boolean' || val === null || val === undefined || val === '') return null;
  const n = Number(val);
  return Number.isFinite(n) && n >= 0 ? n : null;
}

function normalizeHeaderLookup(headers) {
  const map = new Map();
  if (!headers) return map;
  if (typeof headers.forEach === 'function') {
    headers.forEach((value, key) => map.set(String(key).toLowerCase(), String(value)));
  } else if (typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (v !== undefined && v !== null) {
        map.set(String(k).toLowerCase(), String(v));
      }
    }
  }
  return map;
}

function extractSignedReceipt(headerMap, bodyObj) {
  const isReceiptCandidate = (val) =>
    Boolean(
      val &&
        typeof val === 'object' &&
        !Array.isArray(val) &&
        val.payload &&
        typeof val.payload === 'object' &&
        !Array.isArray(val.payload) &&
        typeof val.signature === 'string' &&
        val.signature.trim().length > 0
    );

  for (const headerKey of ['x-cacheaudit-receipt', 'x-signed-receipt', 'x-receipt']) {
    const raw = headerMap.get(headerKey);
    if (!raw || raw.length > 16384) continue;
    const trimmed = raw.trim();
    try {
      const parsed = trimmed.startsWith('{')
        ? JSON.parse(trimmed)
        : JSON.parse(Buffer.from(trimmed, 'base64url').toString('utf8'));
      if (isReceiptCandidate(parsed)) return parsed;
    } catch {
    }
  }

  if (bodyObj && typeof bodyObj === 'object') {
    if (isReceiptCandidate(bodyObj.receipt)) return bodyObj.receipt;
    if (isReceiptCandidate(bodyObj.signed_receipt)) return bodyObj.signed_receipt;
  }

  return null;
}

function extractBilledCost(headerMap, bodyObj, explicitBilledCost) {
  if (explicitBilledCost !== undefined && explicitBilledCost !== null) {
    return toNonNegFloat(explicitBilledCost);
  }
  for (const key of ['x-billed-cost-usd', 'x-cost-usd', 'x-request-cost-usd', 'x-usage-cost']) {
    if (headerMap.has(key)) {
      const parsed = toNonNegFloat(headerMap.get(key));
      if (parsed !== null) return parsed;
    }
  }
  if (bodyObj && typeof bodyObj === 'object') {
    const candidates = [
      bodyObj.cost_usd,
      bodyObj.billed_cost_usd,
      bodyObj.usage?.cost_usd,
      bodyObj.usage?.cost,
      bodyObj.response?.usage?.cost_usd,
      bodyObj.response?.usage?.cost,
    ];
    for (const c of candidates) {
      const parsed = toNonNegFloat(c);
      if (parsed !== null) return parsed;
    }
  }
  return null;
}

function parseSseFrames(buffer, { flush = false } = {}) {
  const normalized = flush
    ? buffer.replace(/\r\n/g, '\n').replace(/\r/g, '\n')
    : buffer.replace(/\r\n/g, '\n').replace(/\r(?!$)/g, '\n');
  const frames = [];
  let splitIdx;
  let rest = normalized;
  while ((splitIdx = rest.indexOf('\n\n')) !== -1) {
    const rawFrame = rest.slice(0, splitIdx);
    rest = rest.slice(splitIdx + 2);
    if (!rawFrame.trim()) continue;
    let eventName = null;
    const dataLines = [];
    for (const line of rawFrame.split('\n')) {
      if (line.startsWith(':')) continue;
      if (line.startsWith('event:')) {
        eventName = line.slice(6).trim();
      } else if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    if (dataLines.length > 0) {
      frames.push({ event: eventName, data: dataLines.join('\n') });
    }
  }
  return { frames, rest };
}

const FORBIDDEN_MERGE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function mergeMonotonicUsage(target, incoming, depth = 0) {
  if (!incoming || typeof incoming !== 'object' || Array.isArray(incoming) || depth > 16) {
    return target;
  }
  for (const [k, v] of Object.entries(incoming)) {
    if (FORBIDDEN_MERGE_KEYS.has(k) || v === undefined) continue;
    if (v === null) {
      if (!Object.hasOwn(target, k)) target[k] = null;
      continue;
    }
    if (typeof v === 'number' && Number.isFinite(v) && v >= 0 && Number.isInteger(v)) {
      const prev = Object.hasOwn(target, k) ? target[k] : undefined;
      if (typeof prev === 'number' && Number.isInteger(prev) && prev >= 0) {
        target[k] = Math.max(prev, v);
      } else if (prev === undefined || prev === null) {
        target[k] = v;
      }
    } else if (typeof v === 'number' || typeof v === 'boolean') {
      target[k] = v;
    } else if (v && typeof v === 'object' && !Array.isArray(v)) {
      const existing = Object.hasOwn(target, k) ? target[k] : null;
      const prevObj =
        existing && typeof existing === 'object' && !Array.isArray(existing)
          ? Object.assign(Object.create(null), existing)
          : Object.create(null);
      target[k] = mergeMonotonicUsage(prevObj, v, depth + 1);
    } else if (!Object.hasOwn(target, k)) {
      target[k] = v;
    }
  }
  return target;
}

const MAX_STREAM_BYTES = 16 * 1024 * 1024;
const MAX_SSE_BUFFER_CHARS = 4 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES = 2 * 1024 * 1024;

function extractUpstreamErrorMessage(obj) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
  if (obj.type === 'error' || obj.type === 'response.failed') {
    const detail = obj.error?.message || obj.response?.error?.message || obj.message || obj.error || obj;
    return typeof detail === 'string' ? detail : JSON.stringify(detail);
  }
  if (obj.error !== undefined && obj.error !== null && obj.error !== false) {
    const detail = typeof obj.error === 'string' ? obj.error : obj.error.message || JSON.stringify(obj.error);
    return String(detail);
  }
  if (obj.response && typeof obj.response === 'object' && !Array.isArray(obj.response)) {
    if (obj.response.error !== undefined && obj.response.error !== null && obj.response.error !== false) {
      const detail =
        typeof obj.response.error === 'string'
          ? obj.response.error
          : obj.response.error.message || JSON.stringify(obj.response.error);
      return String(detail);
    }
    if (obj.response.status === 'failed') {
      return `response status failed`;
    }
  }
  if (obj.status === 'failed') {
    return 'upstream status failed';
  }
  return null;
}

function sanitizeSnippet(rawText, maxLen, secrets) {
  const str = typeof rawText === 'string' ? rawText : String(rawText ?? '');
  if (!str) return '';
  const maxSecretLen = secrets.reduce(
    (max, s) =>
      typeof s === 'string'
        ? Math.max(
            max,
            s.length,
            encodeURIComponent(s).length,
            JSON.stringify(s).length * 2,
            Math.ceil((Buffer.byteLength(s, 'utf8') * 4) / 3) + 4
          )
        : max,
    0
  );
  const tailGuard = Math.max(maxSecretLen, 64);
  const windowLen = Math.max(65536, maxLen + tailGuard * 4);
  const truncatedInput = str.length > windowLen;
  const cleaned = sanitizeText(truncatedInput ? str.slice(0, windowLen) : str, secrets);
  const safeCleaned = truncatedInput
    ? cleaned.slice(0, Math.max(0, cleaned.length - tailGuard))
    : cleaned;
  return safeCleaned.length > maxLen ? safeCleaned.slice(0, maxLen) : safeCleaned;
}

async function consumeStreamBody(body, provider, startMs, now, secrets, signal) {
  const decoder = new TextDecoder();
  let buffer = '';
  let totalBytes = 0;
  let frameCount = 0;
  let rawPrefix = '';
  let firstDeltaMs = null;
  let firstAnyEventMs = null;
  let responseModel = null;
  let responseId = null;
  let mergedUsage = {};
  let billedCostFromStream = null;
  let sawContentEvent = false;
  let sawMessageStart = false;
  let sawMessageStop = false;
  let sawResponsesEvent = false;
  let sawResponsesCompleted = false;
  let sawIncomplete = false;
  let sawDoneSentinel = false;
  let stopReason = null;
  const seenUsageFrames = new Set();
  const recordUsage = (id, tag, usageObj) => {
    if (!usageObj || typeof usageObj !== 'object' || Array.isArray(usageObj)) return;
    let fp = '';
    try { fp = JSON.stringify(usageObj); } catch { fp = ''; }
    const key = `${id || responseId || ''}\0${tag}\0${fp}`;
    if (fp && seenUsageFrames.has(key)) return;
    if (fp && seenUsageFrames.size < 1024) seenUsageFrames.add(key);
    mergeMonotonicUsage(mergedUsage, usageObj);
  };

  const processFrame = (frame) => {
    frameCount += 1;
    if (!frame.data) return;
    if (frame.data === '[DONE]') {
      sawDoneSentinel = true;
      return;
    }
    if (
      provider !== 'anthropic' &&
      typeof frame.event === 'string' &&
      frame.event.startsWith('response.')
    ) {
      sawResponsesEvent = true;
    }
    let payload;
    try {
      payload = JSON.parse(frame.data);
    } catch {
      return;
    }

    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      return;
    }

    const evtType = payload.type || frame.event || '';
    if (
      provider !== 'anthropic' &&
      typeof evtType === 'string' &&
      evtType.startsWith('response.')
    ) {
      sawResponsesEvent = true;
    }
    const tNow = now();
    if (firstAnyEventMs === null) {
      firstAnyEventMs = tNow;
    }

    const upstreamErr =
      evtType === 'error' || evtType === 'response.failed'
        ? payload.error?.message ||
          payload.response?.error?.message ||
          JSON.stringify(payload.error || payload)
        : extractUpstreamErrorMessage(payload);
    if (upstreamErr) {
      throw new Error(`Upstream stream error: ${sanitizeSnippet(String(upstreamErr), 400, secrets)}`);
    }

    if (provider === 'anthropic') {
      if (evtType === 'message_start' && payload.message) {
        sawMessageStart = true;
        responseModel = payload.message.model || responseModel;
        responseId = payload.message.id || responseId;
        if (payload.message.usage) {
          recordUsage(payload.message.id, 'message_start', payload.message.usage);
        }
      } else if (evtType === 'content_block_delta' || evtType === 'content_block_start') {
        sawContentEvent = true;
        if (firstDeltaMs === null) firstDeltaMs = tNow;
      } else if (evtType === 'message_delta') {
        if (payload.delta?.stop_reason) stopReason = String(payload.delta.stop_reason);
        if (payload.usage) {
          recordUsage(payload.message?.id || payload.id, 'message_delta', payload.usage);
        }
      } else if (evtType === 'message_stop') {
        sawMessageStop = true;
      }
      const streamCost = extractBilledCost(new Map(), payload, null);
      if (streamCost !== null) billedCostFromStream = streamCost;
    } else {
      if (
        evtType === 'response.output_text.delta' ||
        evtType === 'response.reasoning_summary_text.delta' ||
        evtType === 'response.content_part.added' ||
        evtType === 'response.output_item.added'
      ) {
        sawContentEvent = true;
        if (firstDeltaMs === null) firstDeltaMs = tNow;
      } else if (
        evtType === 'response.completed' ||
        evtType === 'response.done' ||
        evtType === 'response.incomplete'
      ) {
        const resp = payload.response || payload;
        responseModel = resp.model || responseModel;
        responseId = resp.id || responseId;
        if (evtType === 'response.incomplete' || resp.status === 'incomplete') {
          sawIncomplete = true;
          stopReason = resp.incomplete_details?.reason || 'incomplete';
        } else {
          sawResponsesCompleted = true;
          if (resp.status) stopReason = String(resp.status);
        }
        if (resp.usage) {
          recordUsage(resp.id, evtType, resp.usage);
        }
      } else if (evtType === 'response.created' && payload.response) {
        sawMessageStart = true;
        responseModel = payload.response.model || responseModel;
        responseId = payload.response.id || responseId;
      } else if (!sawResponsesEvent && payload.usage && typeof payload.usage === 'object' && !Array.isArray(payload.usage)) {
        responseModel = payload.model || responseModel;
        responseId = payload.id || responseId;
        recordUsage(payload.id, 'chat_usage', payload.usage);
      }
      const streamCost = extractBilledCost(new Map(), payload, null);
      if (streamCost !== null) billedCostFromStream = streamCost;
    }
  };

  if (typeof body === 'string') {
    totalBytes = Buffer.byteLength(body, 'utf8');
    if (totalBytes > MAX_STREAM_BYTES) {
      throw new Error(`Upstream stream exceeded maximum allowed size (${MAX_STREAM_BYTES} bytes)`);
    }
    rawPrefix = body.slice(0, 8192);
    const { frames, rest } = parseSseFrames(`${body}\n\n`, { flush: true });
    for (const frame of frames) processFrame(frame);
    if (rest.trim()) {
      const tail = parseSseFrames(`${rest}\n\n`, { flush: true });
      for (const frame of tail.frames) processFrame(frame);
    }
  } else {
    for await (const chunk of body) {
      if (signal?.aborted) {
        throw signal.reason instanceof Error
          ? signal.reason
          : new Error(sanitizeText(String(signal.reason || 'Probe stream aborted'), secrets));
      }
      const chunkBytes =
        typeof chunk === 'string'
          ? Buffer.byteLength(chunk, 'utf8')
          : chunk?.byteLength ?? chunk?.length ?? 0;
      totalBytes += chunkBytes;
      if (totalBytes > MAX_STREAM_BYTES) {
        throw new Error(`Upstream stream exceeded maximum allowed size (${MAX_STREAM_BYTES} bytes)`);
      }
      const text =
        typeof chunk === 'string'
          ? chunk
          : decoder.decode(chunk, { stream: true });
      if (rawPrefix.length < 8192) {
        rawPrefix += text.slice(0, 8192 - rawPrefix.length);
      }
      buffer += text;
      if (buffer.length > MAX_SSE_BUFFER_CHARS) {
        throw new Error(`Upstream SSE frame exceeded maximum buffer size (${MAX_SSE_BUFFER_CHARS} chars)`);
      }
      const { frames, rest } = parseSseFrames(buffer, { flush: false });
      buffer = rest;
      for (const frame of frames) processFrame(frame);
    }
    if (signal?.aborted) {
      throw signal.reason instanceof Error
        ? signal.reason
        : new Error(sanitizeText(String(signal.reason || 'Probe stream aborted'), secrets));
    }
    buffer += decoder.decode();
    if (buffer.trim()) {
      const { frames } = parseSseFrames(`${buffer}\n\n`, { flush: true });
      for (const frame of frames) processFrame(frame);
    }
  }

  if (frameCount === 0 && rawPrefix.trimStart().startsWith('{')) {
    try {
      const rawJson = JSON.parse(rawPrefix.trim());
      const errMsg = extractUpstreamErrorMessage(rawJson);
      if (errMsg) {
        throw new Error(`Upstream stream error: ${sanitizeSnippet(errMsg, 400, secrets)}`);
      }
    } catch (err) {
      if (err instanceof Error && err.message.startsWith('Upstream stream error:')) {
        throw err;
      }
    }
  }

  const endMs = now();
  const ttftMs = Math.max(0, (firstDeltaMs ?? firstAnyEventMs ?? endMs) - startMs);
  const totalLatencyMs = Math.max(0, endMs - startMs);
  const usage = normalizeProviderUsage(provider, mergedUsage);

  const streamCompleted = Boolean(
    !sawIncomplete &&
      (provider === 'anthropic'
        ? sawMessageStop
        : sawResponsesCompleted || (!sawResponsesEvent && sawDoneSentinel))
  );
  const streamTruncated = Boolean(
    sawIncomplete ||
      ((sawMessageStart || sawContentEvent || sawResponsesEvent) && !streamCompleted)
  );

  return {
    streamed: true,
    responseModel,
    responseId,
    usage,
    ttftMs,
    totalLatencyMs,
    billedCostFromStream,
    streamCompleted,
    streamTruncated,
    stopReason,
  };
}

function buildRequestForTurn({ provider, model, prefix, turn, stream, probeRunId }) {
  const userDirective =
    turn === 1
      ? 'Cache audit turn 1. Reply with exactly: OK-1'
      : 'Cache audit turn 2. Reply with exactly: OK-2';

  if (provider === 'anthropic') {
    return {
      model,
      max_tokens: 16,
      stream,
      system: [
        {
          type: 'text',
          text: prefix,
          cache_control: { type: 'ephemeral' },
        },
      ],
      messages: [
        {
          role: 'user',
          content: userDirective,
        },
      ],
    };
  }

  if (isGpt62OrNewer(model)) {
    return {
      model,
      max_output_tokens: 32,
      store: false,
      stream,
      prompt_cache_key: `cacheaudit-${probeRunId}`,
      input: [
        { role: 'developer', content: prefix },
        { role: 'user', content: userDirective },
      ],
    };
  }
  return {
    model,
    max_output_tokens: 32,
    store: false,
    stream,
    prompt_cache_key: `cacheaudit-${probeRunId}`,
    instructions: prefix,
    input: userDirective,
  };
}

function buildHeaders({ provider, apiKey, stream }) {
  const headers = {
    'content-type': 'application/json',
    accept: stream ? 'text/event-stream' : 'application/json',
    'user-agent': 'cacheaudit/0.3.0',
  };
  if (provider === 'anthropic') {
    headers['anthropic-version'] = '2023-06-01';
    if (apiKey) headers['x-api-key'] = apiKey;
  } else if (apiKey) {
    headers.authorization = `Bearer ${apiKey}`;
  }
  return headers;
}

async function defaultFetchTransport(request) {
  return fetch(request.url, {
    method: request.method,
    headers: request.headers,
    body: JSON.stringify(request.body),
    signal: request.signal,
    redirect: 'error',
  });
}

async function executeTurn({
  provider,
  url,
  apiKey,
  model,
  prefix,
  turn,
  stream,
  probeRunId,
  timeoutMs,
  transport,
  now,
  secrets,
}) {
  const bodyPayload = buildRequestForTurn({
    provider,
    model,
    prefix,
    turn,
    stream,
    probeRunId,
  });
  const headers = buildHeaders({ provider, apiKey, stream });

  const controller = new AbortController();
  const timer =
    timeoutMs > 0
      ? setTimeout(() => controller.abort(new Error(`Turn ${turn} timed out after ${timeoutMs}ms`)), timeoutMs)
      : null;

  const startMs = now();
  let rawResponse;
  try {
    rawResponse = await transport({
      url,
      method: 'POST',
      headers,
      body: bodyPayload,
      signal: controller.signal,
      turn,
      provider,
    });
  } catch (err) {
    if (timer) clearTimeout(timer);
    const base = err?.message || String(err);
    const cause = err?.cause?.message;
    const msg = sanitizeText(cause ? `${base} (${cause})` : base, secrets);
    throw new Error(`Probe turn ${turn} transport error: ${msg}`);
  }

  try {
    const status = rawResponse?.status ?? 200;
    const headerMap = normalizeHeaderLookup(rawResponse?.headers);
    const contentType = (headerMap.get('content-type') || '').toLowerCase();

    const isWebResponse = typeof rawResponse?.text === 'function';

    if (status < 200 || status >= 300) {
      let errText = '';
      if (isWebResponse) {
        errText = await rawResponse.text().catch(() => '');
      } else if (typeof rawResponse?.body === 'string') {
        errText = rawResponse.body;
      } else if (rawResponse?.body && typeof rawResponse.body === 'object') {
        errText = JSON.stringify(rawResponse.body);
      }
      const cleanSnippet = sanitizeSnippet(errText, 400, secrets);
      throw new Error(
        `Probe turn ${turn} failed with HTTP ${status}${cleanSnippet ? `: ${cleanSnippet}` : ''}`
      );
    }

    const isAsyncIterable =
      rawResponse?.body &&
      typeof rawResponse.body !== 'string' &&
      typeof rawResponse.body[Symbol.asyncIterator] === 'function';
    const trimmedBodyStr =
      typeof rawResponse?.body === 'string' ? rawResponse.body.trimStart() : '';
    const isSseText =
      typeof rawResponse?.body === 'string' &&
      (contentType.includes('text/event-stream') ||
        (!contentType.includes('application/json') &&
          !trimmedBodyStr.startsWith('{') &&
          !trimmedBodyStr.startsWith('[') &&
          (trimmedBodyStr.startsWith('data:') ||
            trimmedBodyStr.startsWith('event:') ||
            trimmedBodyStr.startsWith(':'))));
    const shouldParseSse =
      (isWebResponse && contentType.includes('text/event-stream') && rawResponse.body) ||
      (!isWebResponse && (isAsyncIterable || isSseText));

    if (shouldParseSse) {
      const streamResult = await consumeStreamBody(
        rawResponse.body,
        provider,
        startMs,
        now,
        secrets,
        controller.signal
      );
      const billedCostUsd = extractBilledCost(
        headerMap,
        null,
        rawResponse.billedCostUsd ?? streamResult.billedCostFromStream
      );
      const receipt = extractSignedReceipt(headerMap, null);
      return {
        turn,
        status,
        streamed: true,
        responseModel: streamResult.responseModel || model,
        responseId: streamResult.responseId,
        usage: streamResult.usage,
        ttftMs: rawResponse.ttftMs ?? streamResult.ttftMs,
        totalLatencyMs: rawResponse.totalLatencyMs ?? streamResult.totalLatencyMs,
        billedCostUsd,
        receipt,
        streamCompleted: streamResult.streamCompleted,
        streamTruncated: streamResult.streamTruncated,
        stopReason: streamResult.stopReason,
        sentTopLevelInstructions: Object.hasOwn(bodyPayload, 'instructions'),
      };
    }

    let jsonBody;
    if (isWebResponse) {
      const rawText = await rawResponse.text();
      if (Buffer.byteLength(rawText, 'utf8') > MAX_ERROR_BODY_BYTES * 8) {
        throw new Error(`Probe turn ${turn} response body exceeded maximum allowed size`);
      }
      try {
        jsonBody = JSON.parse(rawText);
      } catch {
        throw new Error(
          `Probe turn ${turn} returned non-JSON response: ${sanitizeSnippet(rawText, 200, secrets)}`
        );
      }
    } else if (typeof rawResponse?.body === 'string') {
      if (Buffer.byteLength(rawResponse.body, 'utf8') > MAX_ERROR_BODY_BYTES * 8) {
        throw new Error(`Probe turn ${turn} response body exceeded maximum allowed size`);
      }
      try {
        jsonBody = JSON.parse(rawResponse.body);
      } catch {
        throw new Error(
          `Probe turn ${turn} returned non-JSON response: ${sanitizeSnippet(rawResponse.body, 200, secrets)}`
        );
      }
    } else {
      jsonBody = rawResponse?.body ?? {};
    }

    if (!jsonBody || typeof jsonBody !== 'object' || Array.isArray(jsonBody)) {
      throw new Error(`Probe turn ${turn} returned non-object JSON response`);
    }

    const fake200Error = extractUpstreamErrorMessage(jsonBody);
    if (fake200Error) {
      throw new Error(
        `Probe turn ${turn} returned upstream error payload (HTTP ${status}): ${sanitizeSnippet(fake200Error, 400, secrets)}`
      );
    }

    const endMs = now();
    const totalLatencyMs = rawResponse.totalLatencyMs ?? Math.max(0, endMs - startMs);
    const ttftMs = rawResponse.ttftMs ?? totalLatencyMs;
    const rawUsage = jsonBody.usage ?? jsonBody.response?.usage;
    const usage = normalizeProviderUsage(provider, rawUsage);

    const billedCostUsd = extractBilledCost(
      headerMap,
      jsonBody,
      rawResponse.billedCostUsd
    );
    const receipt = extractSignedReceipt(headerMap, jsonBody);
    const jsonStatus = typeof jsonBody.status === 'string' ? jsonBody.status : jsonBody.response?.status;
    const stopReason = typeof jsonBody.stop_reason === 'string' ? jsonBody.stop_reason : jsonStatus || null;
    const streamTruncated = jsonStatus === 'incomplete';

    return {
      turn,
      status,
      streamed: false,
      responseModel: jsonBody.model || jsonBody.response?.model || model,
      responseId: jsonBody.id || jsonBody.response?.id || null,
      usage,
      ttftMs,
      totalLatencyMs,
      billedCostUsd,
      receipt,
      streamCompleted: !streamTruncated,
      streamTruncated,
      stopReason,
      sentTopLevelInstructions: Object.hasOwn(bodyPayload, 'instructions'),
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export function evaluateProbeVerdict({
  provider,
  turn1,
  turn2,
  turn1Econ,
  turn2Econ,
  thresholds = {},
}) {
  const minCacheableTokens = thresholds.minCacheableTokens ?? 1024;
  const passThreshold = thresholds.passThreshold ?? 0.7;
  const skimmingThreshold = thresholds.skimmingThreshold ?? 0.15;
  const minDiscountFractionOfMax = thresholds.minDiscountFractionOfMax ?? 0.55;

  const turn2TotalInput = turn2.usage.totalInputTokens;
  const turn2CacheRead = turn2.usage.cacheReadTokens;
  const turn2CacheWrite = turn2.usage.cacheWrite5mTokens + turn2.usage.cacheWrite1hTokens;
  const turn1CacheWrite = turn1.usage.cacheWrite5mTokens + turn1.usage.cacheWrite1hTokens;

  const cachePassThroughRatio =
    turn2TotalInput > 0 ? turn2CacheRead / turn2TotalInput : 0;

  const expectedCacheableTokens =
    provider === 'anthropic' && turn1CacheWrite > 0
      ? turn1CacheWrite
      : turn1.usage.totalInputTokens;

  const prefixCoverageRatio =
    expectedCacheableTokens > 0
      ? Math.min(1, turn2CacheRead / expectedCacheableTokens)
      : cachePassThroughRatio;

  const tokenImpliedDiscountRatio = turn2Econ.tokenImpliedDiscountRatio;

  let billedDiscountRatio = null;
  if (
    turn1.billedCostUsd !== null &&
    turn1.billedCostUsd > 0 &&
    turn2.billedCostUsd !== null &&
    turn2.billedCostUsd >= 0
  ) {
    const turn1Adjustment =
      turn1Econ.totalActualCostUsd > 0
        ? turn1Econ.totalNoCacheCostUsd / turn1Econ.totalActualCostUsd
        : 1;
    const uncachedBaselineCost = turn1.billedCostUsd * turn1Adjustment;
    billedDiscountRatio =
      uncachedBaselineCost > 0
        ? Math.max(-1, Math.min(1, 1 - turn2.billedCostUsd / uncachedBaselineCost))
        : null;
  }

  const effectiveDiscountRatio =
    billedDiscountRatio !== null
      ? Math.min(tokenImpliedDiscountRatio, billedDiscountRatio)
      : tokenImpliedDiscountRatio;

  const effectiveInputMultiplier = Math.max(0, 1 - effectiveDiscountRatio);
  const ttftSpeedupRatio =
    turn1.ttftMs > 0 && turn2.ttftMs > 0 ? turn1.ttftMs / turn2.ttftMs : null;

  const reasons = [];
  const notes = [];
  const warnings = [];
  const corruptTurn =
    turn2.usage.billable === false
      ? turn2.usage
      : turn1.usage.billable === false
        ? turn1.usage
        : null;

  if (turn1.usage.cacheReadTokens > 0) {
    notes.push('turn1_already_warm');
  }
  const hasTopInst = Boolean(turn1.sentTopLevelInstructions || turn2.sentTopLevelInstructions);
  const resolvedOrReqModel = turn2.responseModel || turn1.responseModel || '';
  if (
    provider !== 'anthropic' &&
    hasTopInst &&
    isGpt62OrNewer(resolvedOrReqModel) &&
    (turn1.usage.uncachedInputTokens > 0 || turn2.usage.uncachedInputTokens > 0)
  ) {
    warnings.push('top_level_instructions_uncached');
  }

  let verdict = 'pass';
  let verdictSummary = 'Prompt-cache pass-through verified across two identical-prefix turns.';

  if (corruptTurn) {
    verdict = 'skimming';
    reasons.push(corruptTurn.status || 'corrupt_usage');
    if (corruptTurn.corruptReason) reasons.push(corruptTurn.corruptReason);
    verdictSummary =
      'Invalid or inconsistent usage counters detected; failed closed with zero billing output.';
  } else if (turn2TotalInput >= minCacheableTokens && turn2CacheRead === 0) {
    verdict = 'skimming';
    reasons.push('zero_cache_read_on_identical_prefix');
    if (provider === 'anthropic' && turn1CacheWrite > 0) {
      reasons.push('turn1_wrote_cache_but_turn2_read_zero');
    }
    if (ttftSpeedupRatio !== null && ttftSpeedupRatio >= 1.5) {
      reasons.push('ttft_speedup_without_reported_cache_read');
    }
    verdictSummary =
      'Zero cached input tokens reported on Turn 2 despite identical prefix above the cache threshold; indicates cache stripping, prefix mutation, or cache skimming.';
  } else if (turn2TotalInput >= minCacheableTokens && cachePassThroughRatio < skimmingThreshold) {
    verdict = 'skimming';
    reasons.push('negligible_cache_pass_through');
    verdictSummary =
      'Negligible cache read pass-through (<15%) on Turn 2 despite identical prefix; consistent with broken caching or cache skimming.';
  } else if (
    billedDiscountRatio !== null &&
    tokenImpliedDiscountRatio >= 0.4 &&
    billedDiscountRatio < tokenImpliedDiscountRatio * 0.45
  ) {
    verdict = 'skimming';
    reasons.push('billed_cost_discount_mismatch');
    verdictSummary =
      'Response reported cached input tokens, but billed cost did not reflect the corresponding prompt-cache discount.';
  } else if (turn2TotalInput < minCacheableTokens) {
    verdict = 'warn';
    reasons.push('below_min_cacheable_threshold');
    verdictSummary =
      'Turn 2 input token count was below the 1,024-token prompt-cache threshold; pass-through result is inconclusive.';
  } else if (cachePassThroughRatio < passThreshold) {
    verdict = 'warn';
    reasons.push('partial_cache_pass_through');
    verdictSummary =
      'Partial prompt-cache pass-through observed (between 15% and 70%); check prefix stability, middleware injection, or minimum token alignment.';
  } else if (provider === 'anthropic' && turn2CacheWrite > turn2TotalInput * 0.25) {
    verdict = 'warn';
    reasons.push('unexpected_turn2_cache_rewrite');
    verdictSummary =
      'Turn 2 incurred significant cache creation writes despite sending an identical prefix.';
  } else if (
    billedDiscountRatio !== null &&
    tokenImpliedDiscountRatio >= 0.3 &&
    billedDiscountRatio < tokenImpliedDiscountRatio * 0.75
  ) {
    verdict = 'warn';
    reasons.push('partial_billed_discount_shortfall');
    verdictSummary =
      'Billed cost discount was noticeably smaller than the token-implied prompt-cache discount.';
  } else if (
    effectiveDiscountRatio <
    turn2Econ.maxTheoreticalCacheDiscount * minDiscountFractionOfMax
  ) {
    verdict = 'warn';
    reasons.push('effective_discount_below_expected');
    verdictSummary =
      'Effective prompt-cache discount fell below the expected tier baseline for this model.';
  } else {
    verdict = 'pass';
    reasons.push('cache_pass_through_verified');
  }

  return {
    verdict,
    verdictSummary,
    reasons,
    notes,
    ...(warnings.length ? { warnings } : {}),
    billable: !corruptTurn,
    metrics: {
      cachePassThroughRatio: round4(cachePassThroughRatio),
      prefixCoverageRatio: round4(prefixCoverageRatio),
      tokenImpliedDiscountRatio: round4(tokenImpliedDiscountRatio),
      billedDiscountRatio: billedDiscountRatio === null ? null : round4(billedDiscountRatio),
      effectiveDiscountRatio: round4(effectiveDiscountRatio),
      effectiveInputMultiplier: round4(effectiveInputMultiplier),
      maxTheoreticalCacheDiscount: round4(turn2Econ.maxTheoreticalCacheDiscount),
      ttftTurn1Ms: round2(turn1.ttftMs),
      ttftTurn2Ms: round2(turn2.ttftMs),
      ttftSpeedupRatio: ttftSpeedupRatio === null ? null : round2(ttftSpeedupRatio),
      turn1LatencyMs: round2(turn1.totalLatencyMs),
      turn2LatencyMs: round2(turn2.totalLatencyMs),
      estimatedProbeCostUsd: round6(
        turn1Econ.totalActualCostUsd + turn2Econ.totalActualCostUsd
      ),
    },
  };
}

const roundScale = (n, scale) => {
  if (!Number.isFinite(n) || Math.abs(n) > Math.floor(Number.MAX_SAFE_INTEGER / scale)) return 0;
  const s = Math.round(n * scale);
  return Number.isSafeInteger(s) ? (s === 0 ? 0 : s / scale) : 0;
};
const round2 = (n) => roundScale(n, 100);
const round4 = (n) => roundScale(n, 1e4);
const round6 = (n) => roundScale(n, 1e6);

export async function runProbe(options = {}) {
  const provider = resolveProvider({
    provider: options.provider,
    model: options.model,
    baseUrl: options.baseUrl,
  });
  const model = (options.model && String(options.model).trim()) || DEFAULT_MODELS[provider];
  const endpointUrl = resolveEndpointUrl(provider, options.baseUrl);
  const apiKey = typeof options.apiKey === 'string' ? options.apiKey.trim() : '';
  const secrets = apiKey ? [apiKey] : [];

  if (!apiKey && !options.allowEmptyKey) {
    const envHint = provider === 'anthropic' ? 'ANTHROPIC_API_KEY' : 'OPENAI_API_KEY';
    throw new Error(
      `Missing API key for ${provider} probe. Set ${envHint} or pass --api-key.`
    );
  }

  const stream = options.stream !== false;
  const timeoutMs = options.timeoutMs ?? 15000;
  const settleDelayMs = options.settleDelayMs ?? 300;
  const prefixTokens = options.prefixTokens ?? 2200;
  const probeRunId = options.probeRunId || randomUUID();
  const transport = options.transport || defaultFetchTransport;
  const now = options.now || (() => performance.now());
  const sleep =
    options.sleep ||
    ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));

  const prefix = buildFixedPrefix({ probeRunId, targetTokens: prefixTokens });
  const probeStartMs = now();

  const turn1 = await executeTurn({
    provider,
    url: endpointUrl,
    apiKey,
    model,
    prefix,
    turn: 1,
    stream,
    probeRunId,
    timeoutMs,
    transport,
    now,
    secrets,
  });

  if (settleDelayMs > 0) {
    await sleep(settleDelayMs);
  }

  const turn2 = await executeTurn({
    provider,
    url: endpointUrl,
    apiKey,
    model,
    prefix,
    turn: 2,
    stream,
    probeRunId,
    timeoutMs,
    transport,
    now,
    secrets,
  });

  const totalProbeDurationMs = round2(Math.max(0, now() - probeStartMs));
  const resolvedModel = turn2.responseModel || turn1.responseModel || model;

  const turn1Econ = calculateTurnEconomics({
    model: resolvedModel,
    provider,
    ...turn1.usage,
    customPricing: options.customPricing,
  });
  const turn2Econ = calculateTurnEconomics({
    model: resolvedModel,
    provider,
    ...turn2.usage,
    customPricing: options.customPricing,
  });

  const evaluation = evaluateProbeVerdict({
    provider,
    turn1,
    turn2,
    turn1Econ,
    turn2Econ,
    thresholds: options.thresholds,
  });

  const capturedReceipt = turn2.receipt || turn1.receipt || null;
  const report = {
    mode: 'probe',
    schemaVersion: '1.0',
    timestamp: new Date().toISOString(),
    probeRunId,
    provider,
    endpoint: sanitizeUrl(endpointUrl, secrets),
    requestedModel: model,
    resolvedModel,
    expectedPrefixChars: prefix.length,
    keyFingerprint: fingerprintSecret(apiKey),
    verdict: evaluation.verdict,
    verdictSummary: evaluation.verdictSummary,
    reasons: evaluation.reasons,
    notes: evaluation.notes,
    ...(evaluation.warnings?.length ? { warnings: evaluation.warnings } : {}),
    billable: evaluation.billable,
    metrics: {
      ...evaluation.metrics,
      totalProbeDurationMs,
    },
    pricing: {
      family: turn2Econ.pricing.family,
      inputPerMTok: turn2Econ.pricing.inputPerMTok,
      outputPerMTok: turn2Econ.pricing.outputPerMTok,
      cacheReadMultiplier: turn2Econ.pricing.cacheReadMultiplier,
      estimated: Boolean(turn2Econ.pricing.estimated),
    },
    turns: {
      turn1: {
        status: turn1.status,
        streamed: turn1.streamed,
        responseId: turn1.responseId,
        ttftMs: round2(turn1.ttftMs),
        totalLatencyMs: round2(turn1.totalLatencyMs),
        billedCostUsd: turn1.billedCostUsd,
        streamCompleted: Boolean(turn1.streamCompleted),
        streamTruncated: Boolean(turn1.streamTruncated),
        stopReason: turn1.stopReason ?? null,
        usage: turn1.usage,
      },
      turn2: {
        status: turn2.status,
        streamed: turn2.streamed,
        responseId: turn2.responseId,
        ttftMs: round2(turn2.ttftMs),
        totalLatencyMs: round2(turn2.totalLatencyMs),
        billedCostUsd: turn2.billedCostUsd,
        streamCompleted: Boolean(turn2.streamCompleted),
        streamTruncated: Boolean(turn2.streamTruncated),
        stopReason: turn2.stopReason ?? null,
        usage: turn2.usage,
      },
    },
  };

  if (capturedReceipt) {
    report.receipt = capturedReceipt;
  }

  return report;
}
