/*
 * Modified ProxyIP Worker based on CMLiu/CF-Workers-CheckProxyIP and ToiCF/CF-Workers-CheckProxyIP.
 * Modified by CloudflareBestIP on 2026-12-09: API-only routing, bounded concurrency,
 * detailed stage diagnostics, and integration with the project's resolve/check contract.
 * SPDX-License-Identifier: GPL-3.0-only
 */
import { connect } from "cloudflare:sockets";
import { CertificateCheckingTlsClient } from "./tls-client.js";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-API-Token",
  "Access-Control-Max-Age": "86400",
};

const CHECK_BATCH_LIMIT = 12;
// Keep each invocation at six outbound sockets at most (3 candidates x 2 probes).
const CHECK_CONCURRENCY = 3;
const RESOLVE_BATCH_LIMIT = 15;
const MAX_BODY_BYTES = 64 * 1024;
const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_READ_LIMIT = 64 * 1024;
const DNS_ENDPOINT = "https://cloudflare-dns.com/dns-query";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const HEADER_SEPARATOR = "\r\n\r\n";

// Both endpoints are tested independently. A successful result requires a
// real TCP connection to the candidate IP, a TLS handshake with explicit SNI,
// and valid JSON containing the observed exit IP.
const PROBE_TARGETS = [
  ["ipv4", "ipv4.090227.xyz", "/"],
  ["ipv6", "ipv6.090227.xyz", "/"],
].map(([name, host, path]) => ({
  name,
  host,
  request: encoder.encode(
    `GET ${path} HTTP/1.1\r\nHost: ${host}\r\nAccept: application/json, text/plain, */*\r\nAccept-Language: en-US,en;q=0.9\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n`,
  ),
}));

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...CORS_HEADERS,
      ...headers,
    },
  });
}

function readToken(request, url) {
  const authorization = request.headers.get("Authorization") || "";
  const bearer = authorization.match(/^Bearer\s+(.+)$/i);
  return (bearer?.[1] || request.headers.get("X-API-Token") || url.searchParams.get("token") || "").trim();
}

async function readBoundedJSON(request) {
  const reader = request.body?.getReader();
  if (!reader) return { body: {} };

  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_BODY_BYTES) {
        await reader.cancel();
        return { error: `request body exceeds ${MAX_BODY_BYTES / 1024} KiB` };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    return { body: bytes.length ? JSON.parse(decoder.decode(bytes)) : {} };
  } catch {
    return { error: "Invalid JSON body" };
  }
}

function parseIPv4(address) {
  const parts = address.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map(part => /^(0|[1-9]\d{0,2})$/.test(part) ? Number(part) : -1);
  return octets.some(value => value < 0 || value > 255) ? null : octets;
}

function parseIPv6(address) {
  let value = address.toLowerCase();
  if (!value.includes(":") || value.includes("%")) return null;

  if (value.includes(".")) {
    const lastColon = value.lastIndexOf(":");
    if (lastColon < 0) return null;
    const ipv4 = parseIPv4(value.slice(lastColon + 1));
    if (!ipv4) return null;
    value = `${value.slice(0, lastColon)}:${((ipv4[0] << 8) | ipv4[1]).toString(16)}:${((ipv4[2] << 8) | ipv4[3]).toString(16)}`;
  }

  if ((value.match(/::/g) || []).length > 1) return null;
  const compressed = value.includes("::");
  const [leftText, rightText = ""] = compressed ? value.split("::") : [value, ""];
  const left = leftText ? leftText.split(":") : [];
  const right = rightText ? rightText.split(":") : [];
  const missing = 8 - left.length - right.length;
  if (compressed ? missing < 1 : missing !== 0) return null;

  const parts = compressed ? [...left, ...Array(missing).fill("0"), ...right] : left;
  if (parts.length !== 8) return null;
  const groups = parts.map(part => /^[0-9a-f]{1,4}$/.test(part) ? Number.parseInt(part, 16) : -1);
  return groups.some(group => group < 0) ? null : groups;
}

function parseCandidate(input) {
  const value = String(input || "").trim();
  if (!value || value.length > 128) return null;

  if (value.startsWith("[")) {
    const match = /^\[([0-9a-fA-F:.]+)\]:(\d{1,5})$/.exec(value);
    if (!match || !parseIPv6(match[1])) return null;
    const port = Number(match[2]);
    return port >= 1 && port <= 65535 ? { raw: value, host: match[1], port } : null;
  }

  const separator = value.lastIndexOf(":");
  if (separator <= 0 || value.indexOf(":") !== separator) return null;
  const host = value.slice(0, separator);
  const portText = value.slice(separator + 1);
  if (!/^\d{1,5}$/.test(portText) || !parseIPv4(host)) return null;
  const port = Number(portText);
  return port >= 1 && port <= 65535 ? { raw: value, host, port } : null;
}

function isGloballyRoutableCandidate(input) {
  const candidate = parseCandidate(input);
  if (!candidate) return false;

  const ipv4 = parseIPv4(candidate.host);
  if (ipv4) {
    const [a, b, c, d] = ipv4;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99))) return false;
    if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    if (a === 255 && b === 255 && c === 255 && d === 255) return false;
    return true;
  }

  const ipv6 = parseIPv6(candidate.host);
  if (!ipv6) return false;
  const [first, second, third] = ipv6;
  if (first < 0x2000 || first > 0x3fff) return false;
  if (first === 0x2002 || first === 0x3fff) return false;
  if (first === 0x2001) {
    if (second <= 0x01ff) return false;
    if (second === 0x0002 && third === 0x0000) return false;
    if ((second & 0xfff0) === 0x0010 || (second & 0xfff0) === 0x0020) return false;
    if (second === 0x0db8) return false;
  }
  return true;
}

function parseTarget(input) {
  let value = String(input || "").split("#", 1)[0].trim();
  if (!value) return null;

  if (value.startsWith("[")) {
    const match = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(value);
    if (!match || !parseIPv6(match[1])) return null;
    const port = match[2] ? Number(match[2]) : 443;
    return port >= 1 && port <= 65535 ? { host: match[1], port, ipv6: true } : null;
  }

  if (parseIPv6(value)) return { host: value, port: 443, ipv6: true };

  const colon = value.lastIndexOf(":");
  if (colon > 0 && value.indexOf(":") === colon) {
    const portText = value.slice(colon + 1);
    if (/^\d{1,5}$/.test(portText)) {
      const port = Number(portText);
      if (port < 1 || port > 65535) return null;
      value = value.slice(0, colon);
      if (parseIPv4(value)) return { host: value, port, ipv6: false };
      if (!isValidHostname(value)) return null;
      return { host: value, port, ipv6: false };
    }
  }

  if (parseIPv4(value)) return { host: value, port: 443, ipv6: false };
  if (!isValidHostname(value)) return null;
  return { host: value, port: 443, ipv6: false };
}

function isValidHostname(value) {
  if (value.endsWith(".")) value = value.slice(0, -1);
  if (!value || value.length > 253 || value.includes("..")) return false;
  return value.split(".").every(label =>
    label.length > 0 && label.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label)
  );
}

function formatCandidate(host, port, ipv6 = false) {
  return `${ipv6 ? `[${host}]` : host}:${port}`;
}

function uniqueStrings(values) {
  const seen = new Set();
  return values.filter(value => {
    if (seen.has(value)) return false;
    seen.add(value);
    return true;
  });
}

function normalizeTXT(value) {
  const text = String(value || "").trim();
  return text.startsWith('"') && text.endsWith('"')
    ? text.slice(1, -1).replace(/\\"/g, '"')
    : text.replace(/\\"/g, '"');
}

async function dohQuery(name, type) {
  const url = `${DNS_ENDPOINT}?name=${encodeURIComponent(name)}&type=${type}`;
  const response = await fetch(url, { headers: { Accept: "application/dns-json" } });
  if (!response.ok) return [];
  const payload = await response.json();
  return Array.isArray(payload.Answer) ? payload.Answer : [];
}

async function resolveTarget(input) {
  const target = parseTarget(input);
  if (!target) throw new Error("invalid target; expected IP, hostname, or IP:PORT");

  if (parseIPv4(target.host) || parseIPv6(target.host)) {
    const candidate = formatCandidate(target.host, target.port, target.ipv6);
    return isGloballyRoutableCandidate(candidate) ? [candidate] : [];
  }

  const [txtRecords, aRecords, aaaaRecords] = await Promise.all([
    dohQuery(target.host, "TXT").catch(() => []),
    dohQuery(target.host, "A").catch(() => []),
    dohQuery(target.host, "AAAA").catch(() => []),
  ]);

  const candidates = [];
  for (const record of txtRecords) {
    if (record.type !== 16 || typeof record.data !== "string") continue;
    for (const value of normalizeTXT(record.data).split(/[\s,]+/)) {
      const resolved = parseTarget(value);
      if (!resolved) continue;
      const candidate = formatCandidate(resolved.host, resolved.port, resolved.ipv6);
      if (isGloballyRoutableCandidate(candidate)) candidates.push(candidate);
    }
  }
  for (const record of aRecords) {
    if (record.type !== 1 || !parseIPv4(String(record.data || ""))) continue;
    const candidate = `${record.data}:${target.port}`;
    if (isGloballyRoutableCandidate(candidate)) candidates.push(candidate);
  }
  for (const record of aaaaRecords) {
    if (record.type !== 28 || !parseIPv6(String(record.data || ""))) continue;
    const candidate = `[${record.data}]:${target.port}`;
    if (isGloballyRoutableCandidate(candidate)) candidates.push(candidate);
  }

  const results = uniqueStrings(candidates);
  if (!results.length) throw new Error("could not resolve public IP candidates");
  return results;
}

function withTimeout(promise, timeoutMs, label) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`${label} timeout after ${timeoutMs}ms`)), timeoutMs);
    }),
  ]).finally(() => clearTimeout(timer));
}

function concatBytes(chunks) {
  const length = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const result = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.length;
  }
  return result;
}

function indexOfBytes(bytes, needle, start = 0) {
  outer: for (let i = start; i <= bytes.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (bytes[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function decodeChunkedBody(body) {
  const chunks = [];
  let offset = 0;
  while (offset < body.length) {
    const lineEnd = indexOfBytes(body, Uint8Array.of(13, 10), offset);
    if (lineEnd < 0) return null;
    const sizeText = decoder.decode(body.subarray(offset, lineEnd)).split(";", 1)[0].trim();
    const size = Number.parseInt(sizeText, 16);
    if (!Number.isFinite(size) || size < 0) return null;
    const bodyStart = lineEnd + 2;
    if (size === 0) return concatBytes(chunks);
    const bodyEnd = bodyStart + size;
    if (bodyEnd + 2 > body.length) return null;
    chunks.push(body.subarray(bodyStart, bodyEnd));
    offset = bodyEnd + 2;
  }
  return null;
}

function hasCompleteHTTPResponse(raw) {
  const separator = indexOfBytes(raw, encoder.encode(HEADER_SEPARATOR));
  if (separator < 0) return false;
  const headerText = decoder.decode(raw.subarray(0, separator));
  const headers = {};
  for (const line of headerText.split("\r\n").slice(1)) {
    const colon = line.indexOf(":");
    if (colon > 0) headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
  }
  const body = raw.subarray(separator + HEADER_SEPARATOR.length);
  if (headers["content-length"] !== undefined) {
    const length = Number(headers["content-length"]);
    return Number.isSafeInteger(length) && length >= 0 && body.length >= length;
  }
  if (/\bchunked\b/i.test(headers["transfer-encoding"] || "")) {
    return indexOfBytes(body, encoder.encode("0\r\n\r\n")) >= 0;
  }
  return false;
}

function parseHTTPResponse(raw) {
  const separator = indexOfBytes(raw, encoder.encode(HEADER_SEPARATOR));
  if (separator < 0) throw new Error("invalid HTTP response headers");

  const headerText = decoder.decode(raw.subarray(0, separator));
  const lines = headerText.split("\r\n");
  const statusMatch = /^HTTP\/\d(?:\.\d)?\s+(\d{3})/.exec(lines[0] || "");
  const statusCode = statusMatch ? Number(statusMatch[1]) : 0;
  if (!statusCode) throw new Error("invalid HTTP status line");

  const headers = {};
  for (const line of lines.slice(1)) {
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
  }

  let body = raw.subarray(separator + HEADER_SEPARATOR.length);
  if (/\bchunked\b/i.test(headers["transfer-encoding"] || "")) {
    body = decodeChunkedBody(body);
    if (!body) throw new Error("incomplete chunked HTTP response");
  } else if (headers["content-length"] !== undefined) {
    const length = Number(headers["content-length"]);
    if (!Number.isSafeInteger(length) || length < 0 || body.length < length) {
      throw new Error("incomplete HTTP response body");
    }
    body = body.subarray(0, length);
  }

  return { statusCode, body: decoder.decode(body) };
}

function getExitIP(payload) {
  const value = payload?.ip ?? payload?.ipAddress;
  if (typeof value !== "string") return "";
  const ip = value.trim();
  return isGloballyRoutableIP(ip) ? ip : "";
}

function getIPFamily(ip) {
  if (parseIPv4(ip)) return "ipv4";
  if (parseIPv6(ip)) return "ipv6";
  return "";
}

function isGloballyRoutableIP(ip) {
  if (parseIPv4(ip)) return isGloballyRoutableCandidate(`${ip}:443`);
  if (parseIPv6(ip)) return isGloballyRoutableCandidate(`[${ip}]:443`);
  return false;
}

async function probeTarget(candidate, target, timeoutMs, readLimit) {
  let socket = null;
  let tlsClient = null;
  let stage = "tcp_connect";
  let connectMs = null;
  let tlsMs = null;
  let httpMs = null;
  let statusCode = null;
  let stageStartedAt = performance.now();
  const result = (ok, error = null, exit = null) => ({
    candidate: candidate.raw,
    stage,
    connect_ms: connectMs,
    tls_ms: tlsMs,
    http_ms: httpMs,
    status_code: statusCode,
    ok,
    error,
    exit,
  });

  try {
    // Same transport as CMLiu: raw Cloudflare Socket + userland TLSClient.
    // This preserves explicit SNI and avoids node:tls / startTls differences.
    const hostAddr = candidate.host.includes(":") ? `[${candidate.host}]` : candidate.host;
    socket = connect({ hostname: hostAddr, port: candidate.port });
    await withTimeout(socket.opened, timeoutMs, "tcp connect");
    connectMs = Math.round(performance.now() - stageStartedAt);

    stage = "tls_handshake";
    stageStartedAt = performance.now();
    tlsClient = new CertificateCheckingTlsClient(socket, {
      serverName: target.host,
      timeout: timeoutMs,
    });
    await withTimeout(tlsClient.handshake(), timeoutMs, "tls handshake");
    tlsMs = Math.round(performance.now() - stageStartedAt);

    stage = "http_write";
    stageStartedAt = performance.now();
    await withTimeout(tlsClient.write(target.request), timeoutMs, "http write");

    stage = "http_read";
    const chunks = [];
    let total = 0;
    for (; total < readLimit;) {
      const chunk = (await withTimeout(tlsClient.read(), timeoutMs, "http read"))
        ?.subarray(0, readLimit - total);
      if (!chunk?.length) break;
      chunks.push(chunk);
      total += chunk.length;
      if (hasCompleteHTTPResponse(concatBytes(chunks))) break;
    }
    const raw = concatBytes(chunks);
    httpMs = Math.round(performance.now() - stageStartedAt);
    if (!raw.length) return result(false, "empty HTTP response");

    stage = "http_parse";
    const response = parseHTTPResponse(raw);
    statusCode = response.statusCode;
    if (statusCode !== 200) {
      const bodyPreview = response.body ? ` body: ${response.body.slice(0, 120)}` : "";
      return result(false, `unexpected HTTP status: ${statusCode}${bodyPreview}`);
    }

    let payload;
    try {
      payload = JSON.parse(response.body);
    } catch (error) {
      return result(false, `invalid JSON response: ${String(error?.message || error)}`);
    }
    const exitIP = getExitIP(payload);
    if (!exitIP) return result(false, "probe JSON missing a valid exit IP");

    stage = "complete";
    return result(true, null, payload);
  } catch (error) {
    const elapsed = Math.round(performance.now() - stageStartedAt);
    if (stage === "tcp_connect" && connectMs === null) connectMs = elapsed;
    if (stage === "tls_handshake" && tlsMs === null) tlsMs = elapsed;
    if ((stage === "http_write" || stage === "http_read") && httpMs === null) httpMs = elapsed;
    return result(false, String(error?.message || error));
  } finally {
    try {
      if (tlsClient) tlsClient.close();
      else socket?.close();
    } catch { }
  }
}

async function probeCandidate(rawCandidate, env, colo) {
  const candidate = parseCandidate(rawCandidate);
  const timeoutMs = parsePositiveInt(env.PROBE_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, 20000);
  const readLimit = parsePositiveInt(env.PROBE_READ_LIMIT, DEFAULT_READ_LIMIT, 256 * 1024);
  const [ipv4, ipv6] = await Promise.all(
    PROBE_TARGETS.map(target => probeTarget(candidate, target, timeoutMs, readLimit)),
  );

  const supportsIPv4 = ipv4.ok && getIPFamily(getExitIP(ipv4.exit)) === "ipv4";
  const supportsIPv6 = ipv6.ok && getIPFamily(getExitIP(ipv6.exit)) === "ipv6";
  const inferredStack = supportsIPv4 && supportsIPv6
    ? "dual_stack"
    : supportsIPv4 ? "ipv4_only" : supportsIPv6 ? "ipv6_only" : "unknown";
  // responseTime represents mean TCP setup time for successful family probes.
  // Failed-family timeouts must not inflate the displayed latency of a usable relay.
  const connectTimes = [ipv4, ipv6]
    .filter(probe => probe.ok && Number.isFinite(probe.connect_ms))
    .map(probe => probe.connect_ms);
  const responseTime = connectTimes.length
    ? Math.ceil(connectTimes.reduce((sum, value) => sum + value, 0) / connectTimes.length)
    : 0;

  // Keep both family failures in probe_results; the Go client groups these by
  // stage (TCP / TLS / HTTP) instead of collapsing every failure to "invalid".
  const probeErrors = [ipv4.error, ipv6.error].filter(Boolean);
  const runtimeError = supportsIPv4 || supportsIPv6 ? "" : (
    probeErrors.find(error =>
      /not implemented|not available|is not a function|unsupported .*option|module .*not found|connect\(\) is not available|proxy request failed|cannot connect to the specified address|trying to connect to a HTTP-based/i.test(error),
    ) || ""
  );

  return {
    candidate: rawCandidate,
    success: ipv4.ok || ipv6.ok,
    proxyIP: candidate.host,
    portRemote: candidate.port,
    inferred_stack: inferredStack,
    supports_ipv4: supportsIPv4,
    supports_ipv6: supportsIPv6,
    dual_stack: supportsIPv4 && supportsIPv6,
    responseTime,
    colo: colo || "CF",
    timeStamp: new Date().toISOString(),
    probe_results: { ipv4, ipv6 },
    runtime_error: runtimeError,
    message: probeErrors.join("; "),
  };
}

function parsePositiveInt(value, fallback, max = Number.MAX_SAFE_INTEGER) {
  const parsed = Number.parseInt(String(value ?? ""), 10);
  return Number.isInteger(parsed) && parsed > 0 ? Math.min(parsed, max) : fallback;
}

async function mapWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let nextIndex = 0;
  async function run() {
    while (true) {
      const index = nextIndex++;
      if (index >= items.length) return;
      results[index] = await worker(items[index], index);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run));
  return results;
}

function getCheckInputs(request, body, url) {
  const source = request.method === "GET"
    ? (url.searchParams.get("proxyips") || url.searchParams.get("proxyip") || "")
    : (body.proxyips ?? body.proxyip ?? "");
  const values = Array.isArray(source) ? source : String(source).split(/[\s,]+/);
  return uniqueStrings(values.map(value => String(value || "").trim()).filter(Boolean));
}

function getResolveInputs(body) {
  const values = Array.isArray(body.targets)
    ? body.targets
    : Array.isArray(body.proxyips) ? body.proxyips : [];
  return uniqueStrings(values.map(value => String(value || "").trim()).filter(Boolean));
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const route = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "OPTIONS") {
      if (["/", "/health", "/check", "/resolve", "/resolve-batch"].includes(route)) {
        return new Response(null, { status: 204, headers: CORS_HEADERS });
      }
      return json({ ok: false, error: "not found" }, 404);
    }

    if (route === "/" || route === "/health") {
      return json({
        ok: true,
        service: "CloudflareBestIP ProxyIP API",
        provider: "cloudflarebestip",
        api_version: 4,
        capabilities: ["tcp", "tls", "sni", "http", "ipv4", "ipv6", "dns", "txt", "probe_diagnostics", "certificate_san_cn", "public_exit_ip"],
        tls_transport: "cloudflare:sockets + TLSClientMini (CMLiu-compatible)",
        probe_concurrency: CHECK_CONCURRENCY,
        check_batch_limit: CHECK_BATCH_LIMIT,
        endpoints: ["/resolve", "/resolve-batch", "/check"],
      });
    }

    if (!["/check", "/resolve", "/resolve-batch"].includes(route)) {
      return json({ ok: false, error: "not found" }, 404);
    }

    if (route === "/check" && !["GET", "POST"].includes(request.method)) {
      return json({ ok: false, error: "method not allowed" }, 405, { Allow: "GET, POST, OPTIONS" });
    }
    if (route === "/resolve" && request.method !== "GET") {
      return json({ ok: false, error: "method not allowed" }, 405, { Allow: "GET, OPTIONS" });
    }
    if (route === "/resolve-batch" && request.method !== "POST") {
      return json({ ok: false, error: "method not allowed" }, 405, { Allow: "POST, OPTIONS" });
    }

    if (env.API_TOKEN && readToken(request, url) !== env.API_TOKEN) {
      return json({ ok: false, error: "unauthorized" }, 401, { "WWW-Authenticate": "Bearer" });
    }

    if (route === "/check") {
      let body = {};
      if (request.method === "POST") {
        const parsed = await readBoundedJSON(request);
        if (parsed.error) return json({ ok: false, error: parsed.error }, 400);
        body = parsed.body;
      }

      const candidates = getCheckInputs(request, body, url);
      if (!candidates.length) return json({ ok: false, error: "missing proxyip" }, 400);
      if (candidates.length > CHECK_BATCH_LIMIT) {
        return json({ ok: false, error: `check batch limit is ${CHECK_BATCH_LIMIT}` }, 413);
      }
      if (candidates.some(value => !isGloballyRoutableCandidate(value))) {
        return json({ ok: false, error: "all candidates must be globally routable IPv4:PORT or [IPv6]:PORT addresses" }, 400);
      }

      try {
        const results = await mapWithConcurrency(
          candidates,
          CHECK_CONCURRENCY,
          candidate => probeCandidate(candidate, env, request.cf?.colo),
        );
        return json(results.length === 1 ? results[0] : results);
      } catch (error) {
        return json({ ok: false, error: String(error?.message || error) }, 502);
      }
    }

    if (route === "/resolve") {
      const input = url.searchParams.get("proxyip") || "";
      if (!input.trim()) return json({ ok: false, error: "missing proxyip" }, 400);
      try {
        return json(await resolveTarget(input));
      } catch (error) {
        return json({ ok: false, error: String(error?.message || error) }, 400);
      }
    }

    const parsed = await readBoundedJSON(request);
    if (parsed.error) return json({ ok: false, error: parsed.error }, 400);
    const inputs = getResolveInputs(parsed.body);
    if (!inputs.length) return json({ ok: false, error: "targets must be a non-empty array" }, 400);
    if (inputs.length > RESOLVE_BATCH_LIMIT) {
      return json({ ok: false, error: `resolve batch limit is ${RESOLVE_BATCH_LIMIT}` }, 413);
    }

    const results = await Promise.all(inputs.map(async input => {
      try {
        return { input, targets: await resolveTarget(input) };
      } catch (error) {
        return { input, targets: [], error: String(error?.message || error) };
      }
    }));
    return json({ results });
  },
};
