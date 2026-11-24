import upstream from "./_worker.upstream.js";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-API-Token",
  "Access-Control-Max-Age": "86400",
};
const CHECK_BATCH_LIMIT = 12;
const RESOLVE_BATCH_LIMIT = 15;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...CORS_HEADERS, ...headers },
  });
}

function readToken(request, url) {
  const authorization = request.headers.get("Authorization") || "";
  const bearer = authorization.match(/^Bearer\s+(.+)$/i);
  return (bearer?.[1] || request.headers.get("X-API-Token") || url.searchParams.get("token") || "").trim();
}

async function readBoundedJSON(request, maxBytes = 64 * 1024) {
  const clone = request.clone();
  const reader = clone.body?.getReader();
  if (!reader) return { error: "request body is empty" };
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) {
        await reader.cancel();
        return { error: `request body exceeds ${maxBytes / 1024} KiB` };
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
    return { body: JSON.parse(new TextDecoder().decode(bytes)) };
  } catch {
    return { error: "Invalid JSON body" };
  }
}


function parseCandidateHost(input) {
  const value = String(input || "").trim();
  if (!value || value.length > 128) return "";

  // The upstream /check API probes an IP literal and a port. Do not accept
  // arbitrary hostnames here: the public API must not become an open scanner.
  if (value.startsWith("[")) {
    const match = /^\[([0-9a-fA-F:.]+)\]:(\d{1,5})$/.exec(value);
    if (!match) return "";
    const port = Number(match[2]);
    return port >= 1 && port <= 65535 ? match[1] : "";
  }

  const split = value.lastIndexOf(":");
  if (split <= 0 || value.indexOf(":") !== split) return ""; // IPv6 must be bracketed.
  const portText = value.slice(split + 1);
  if (!/^\d{1,5}$/.test(portText)) return "";
  const port = Number(portText);
  if (port < 1 || port > 65535) return "";
  return value.slice(0, split);
}

function parseIPv4(address) {
  const parts = address.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map(part => /^(0|[1-9]\d{0,2})$/.test(part) ? Number(part) : -1);
  if (octets.some(value => value < 0 || value > 255)) return null;
  return octets;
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

function isGloballyRoutableCandidate(input) {
  const host = parseCandidateHost(input);
  if (!host) return false;
  const ipv4 = parseIPv4(host);
  if (ipv4) {
    const [a, b, c, d] = ipv4;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && ((b === 0 && c === 0) || (b === 0 && c === 2) || (b === 88 && c === 99) || b === 168)) return false;
    if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    if (a === 255 && b === 255 && c === 255 && d === 255) return false;
    return true;
  }

  const ipv6 = parseIPv6(host);
  if (!ipv6) return false; // /check accepts public IP literals only, never arbitrary hostnames.
  const [first, second, third] = ipv6;
  // Global unicast is 2000::/3. This also excludes unspecified, loopback,
  // ULA, link-local, IPv4-mapped, multicast and other non-global ranges.
  if (first < 0x2000 || first > 0x3fff) return false;
  if (first === 0x2002) return false; // Deprecated 6to4 transition range.
  if (first === 0x3fff) return false; // Documentation prefix 3fff::/20.
  if (first === 0x2001) {
    if (second <= 0x01ff) return false; // 2001::/23 special-purpose / Teredo.
    if (second === 0x0002 && third === 0x0000) return false; // Benchmarking 2001:2::/48.
    if ((second & 0xfff0) === 0x0010 || (second & 0xfff0) === 0x0020) return false; // ORCHID ranges.
    if (second === 0x0db8) return false; // Documentation 2001:db8::/32.
  }
  return true;
}

async function checkLimit(request) {
  if (request.method === "GET") {
    const value = new URL(request.url).searchParams.get("proxyip") || "";
    if (!value.trim()) return { error: "missing proxyip" };
    if (!isGloballyRoutableCandidate(value)) return { error: "candidate must be a globally routable IPv4:PORT or [IPv6]:PORT address" };
    return { count: 1 };
  }
  const parsed = await readBoundedJSON(request);
  if (parsed.error) return parsed;
  const values = Array.isArray(parsed.body?.proxyips) ? parsed.body.proxyips : parsed.body?.proxyip ? [parsed.body.proxyip] : [];
  if (values.some(value => typeof value !== "string" || !isGloballyRoutableCandidate(value))) return { error: "all candidates must be globally routable IPv4:PORT or [IPv6]:PORT addresses" };
  return { count: values.length };
}

async function resolveLimit(request) {
  if (request.method === "GET") {
    const value = new URL(request.url).searchParams.get("proxyip") || "";
    if (!value.trim()) return { error: "missing proxyip" };
    if (value.length > 253) return { error: "target value exceeds 253 characters" };
    return { count: 1 };
  }
  const parsed = await readBoundedJSON(request);
  if (parsed.error) return parsed;
  if (!Array.isArray(parsed.body?.targets)) return { error: "targets must be an array" };
  const values = parsed.body.targets;
  if (values.some(value => typeof value !== "string" || !value.trim())) return { error: "all targets must be non-empty strings" };
  if (values.some(value => value.length > 253)) return { error: "target value exceeds 253 characters" };
  return { count: values.length };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const route = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "OPTIONS") {
      if (["/check", "/resolve", "/resolve-batch", "/health"].includes(route)) {
        return new Response(null, { status: 204, headers: CORS_HEADERS });
      }
      return json({ ok: false, error: "not found" }, 404);
    }

    if (route === "/" || route === "/health") {
      return json({ ok: true, service: "CloudflareBestIP ProxyIP API", provider: "cmliu-compatible", endpoints: ["/resolve", "/resolve-batch", "/check"] });
    }

    if (!["/check", "/resolve", "/resolve-batch"].includes(route)) {
      return json({ ok: false, error: "not found", allowed: ["/health", "/resolve", "/resolve-batch", "/check"] }, 404);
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

    // Optional secret. Leave API_TOKEN unset for a public deployment.
    if (env.API_TOKEN && readToken(request, url) !== env.API_TOKEN) {
      return json({ ok: false, error: "unauthorized" }, 401, { "WWW-Authenticate": "Bearer" });
    }

    if (route === "/check") {
      const limit = await checkLimit(request, CHECK_BATCH_LIMIT);
      if (limit.error) return json({ ok: false, error: limit.error }, 400);
      if (limit.count < 1) return json({ ok: false, error: "missing proxyip" }, 400);
      if (limit.count > CHECK_BATCH_LIMIT) return json({ ok: false, error: `check batch limit is ${CHECK_BATCH_LIMIT}` }, 413);
    }
    if (route === "/resolve-batch") {
      const limit = await resolveLimit(request);
      if (limit.error) return json({ ok: false, error: limit.error }, 400);
      if (limit.count < 1) return json({ ok: false, error: "missing targets" }, 400);
      if (limit.count > RESOLVE_BATCH_LIMIT) return json({ ok: false, error: `resolve batch limit is ${RESOLVE_BATCH_LIMIT}` }, 413);
    }

    try {
      // The gateway token is only for this API layer. Do not pass a legacy
      // query-string token through to the upstream probe implementation.
      const upstreamURL = new URL(request.url);
      upstreamURL.searchParams.delete("token");
      const upstreamRequest = new Request(upstreamURL, request);
      const response = await upstream.fetch(upstreamRequest, env);
      const headers = new Headers(response.headers);
      for (const [key, value] of Object.entries(CORS_HEADERS)) headers.set(key, value);
      headers.set("Cache-Control", "no-store");
      return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
    } catch (error) {
      return json({ ok: false, error: "upstream probe failed", detail: String(error?.message || error) }, 502);
    }
  },
};
