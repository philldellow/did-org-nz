import http from "node:http";
import https from "node:https";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { readFile } from "node:fs/promises";
import { extname, resolve, sep } from "node:path";
const REQUEST_ERROR_CODES = new Set(["request_used", "request_expired", "request_unknown", "confirmation_wrong", "confirmation_locked"]);
export const fail = (status, message, errorCode) =>
  Object.assign(new Error(message), { status,
    ...(REQUEST_ERROR_CODES.has(errorCode) ? { errorCode } : {}),
  });
const normalAddress = (value) => String(value || "").replace(/^::ffff:/i, "");
export function clientAddress(
  req,
  trustedProxies = (process.env.TRUSTED_PROXY_IPS || "")
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean),
) {
  const peer = normalAddress(req.socket.remoteAddress);
  if (!trustedProxies.map(normalAddress).includes(peer))
    return peer || "unknown";
  const forwarded = req.headers["cf-connecting-ip"];
  return typeof forwarded === "string" && isIP(forwarded) ? forwarded : peer;
}
/** One key per network for limits: a whole IPv6 /64 is one customer, not 2^64 of them. */
export function clientNetwork(req, trustedProxies) {
  const address = trustedProxies ? clientAddress(req, trustedProxies) : clientAddress(req);
  if (isIP(address) !== 6) return address;
  const [head, tail = ""] = address.toLowerCase().split("::");
  const left = head ? head.split(":") : [], right = tail ? tail.split(":") : [];
  const groups = address.includes("::") ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right] : left;
  return groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, "")).join(":") + "::/64";
}
export const auditRoute = (req) =>
  [
    "/credential",
    "/response",
    "/protected",
    "/api/records",
    "/api/admin",
    "/api/admin/apply",
    "/api/admin/prepare",
    "/api/login",
    "/api/register",
    "/api/enroll",
    "/api/presentation",
  ].includes(String(req.url).split("?")[0])
    ? String(req.url).split("?")[0]
    : "other-route";
export async function json(req) {
  let b = "";
  for await (const c of req) {
    b += c;
    if (Buffer.byteLength(b) > 150000) throw fail(413, "Request too large");
  }
  if (!b) return {};
  try {
    if (
      req.headers["content-type"]?.includes("application/x-www-form-urlencoded")
    )
      return Object.fromEntries(new URLSearchParams(b));
    return JSON.parse(b);
  } catch {
    throw fail(400, "Invalid request body");
  }
}
export const cookies = (req) =>
  Object.fromEntries(
    (req.headers.cookie || "")
      .split(";")
      .filter(Boolean)
      .map((x) => {
        let i = x.indexOf("=");
        return [x.slice(0, i).trim(), x.slice(i + 1)];
      }),
  );
export function reply(res, status, data, headers = {}) {
  res.writeHead(status, {
    "content-type": "application/json",
    "cache-control": "no-store",
    ...headers,
  });
  res.end(typeof data === "string" ? data : JSON.stringify(data));
}
export function serve(
  handler,
  { port, host = "127.0.0.1", origins = [], onError },
) {
  const rates = new Map();
  const metrics = {
    requests: 0,
    errors: 0,
    rateLimited: 0,
    totalMilliseconds: 0,
    maxMilliseconds: 0,
  };
  let active = 0;
  const server = http.createServer(async (req, res) => {
    const started = performance.now();
    metrics.requests++;
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self' " +
        origins.join(" ") +
        "; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    );
    let admitted = false;
    try {
      const minute = Math.floor(Date.now() / 60000),
        path = new URL(req.url, "http://local").pathname;
      for (const [key, v] of rates) if (v.minute < minute) rates.delete(key);
      const bucket =
        req.method === "POST"
          ? path === "/api/register"
            ? "register"
            : path === "/api/login"
              ? "login"
              : "write"
          : "read";
      const limit = { register: 10, login: 30, write: 120, read: 600 }[bucket];
      const key = clientAddress(req) + ":" + bucket;
      const current = rates.get(key) || { minute, count: 0 };
      if (rates.size > 10000 || current.count >= limit || active >= 16)
        throw fail(429, "Service busy; retry after one minute");
      current.count++;
      rates.set(key, current);
      active++;
      admitted = true;
      const origin = req.headers.origin;
      if (origin) {
        if (!origins.includes(origin))
          throw fail(403, "Untrusted browser origin");
        res.setHeader("Access-Control-Allow-Origin", origin);
        res.setHeader("Access-Control-Allow-Credentials", "true");
        res.setHeader("Vary", "Origin");
        res.setHeader(
          "Access-Control-Allow-Headers",
          "content-type,authorization,x-csrf-token",
        );
        res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
      }
      if (req.method === "OPTIONS") {
        res.writeHead(204);
        res.end();
        return;
      }
      await handler(req, res, new URL(req.url, "http://local"));
    } catch (e) {
      metrics.errors++;
      if (e.status === 429) metrics.rateLimited++;
      try {
        onError?.(req, e);
      } catch {}
      if (e.status === 429) res.setHeader("Retry-After", "60");
      reply(res, e.status || 400, {
        error: e.status ? e.message : "Request rejected: " + e.message,
        ...(REQUEST_ERROR_CODES.has(e.errorCode) ? { errorCode: e.errorCode } : {}),
      });
    } finally {
      if (admitted) active--;
      const elapsed = performance.now() - started;
      metrics.totalMilliseconds += elapsed;
      metrics.maxMilliseconds = Math.max(metrics.maxMilliseconds, elapsed);
    }
  });
  server.requestTimeout = 15000;
  server.headersTimeout = 10000;
  server.maxHeadersCount = 50;
  server.maxConnections = 64;
  server.metrics = metrics;
  server.listen(port, host);
  return server;
}
export async function asset(res, root, path) {
  const p = resolve(root, "." + path);
  if (!p.startsWith(resolve(root) + sep)) throw fail(404, "Not found");
  try {
    const data = await readFile(p);
    res.writeHead(200, {
      "content-type":
        {
          ".html": "text/html; charset=utf-8",
          ".js": "text/javascript",
          ".css": "text/css",
          ".json": "application/json",
          ".svg": "image/svg+xml",
          ".txt": "text/plain; charset=utf-8",
        }[extname(p)] || "application/octet-stream",
      "cache-control": "no-store",
    });
    res.end(data);
  } catch {
    throw fail(404, "Not found");
  }
}
const dnsPins = new Map();
export async function pinnedFetch(url, allowed) {
  if (!allowed.includes(url))
    throw fail(403, "URL is not configured for this purpose");
  const u = new URL(url);
  if (
    !["http:", "https:"].includes(u.protocol) ||
    u.username ||
    u.password ||
    u.hash ||
    u.search
  )
    throw fail(403, "Unsafe configured service URL");
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (
    /(^|\.)metadata\./i.test(host) ||
    [
      "metadata.google.internal",
      "instance-data",
      "169.254.169.254",
      "100.100.100.200",
    ].includes(host)
  )
    throw fail(403, "Cloud metadata resolution forbidden");
  const addresses = isIP(host)
    ? [{ address: host, family: isIP(host) }]
    : await lookup(host, { all: true, verbatim: true });
  if (
    !addresses.length ||
    addresses.some(
      (x) =>
        /^(169\.254\.|0\.|224\.|ff|fe80:)/i.test(x.address) ||
        x.address === "::" ||
        x.address === "100.100.100.200" ||
        x.address.toLowerCase() === "fd00:ec2::254" ||
        x.address.toLowerCase().startsWith("::ffff:"),
    )
  )
    throw fail(403, "Forbidden service address");
  const values = addresses
    .map((x) => x.address)
    .sort()
    .join(",");
  const old = dnsPins.get(u.origin);
  if (old && old !== values)
    throw fail(
      503,
      "Configured service DNS changed; explicit process restart required",
    );
  dnsPins.set(u.origin, values);
  const selected = addresses[0];
  return new Promise((resolve, reject) => {
    const request = (u.protocol === "https:" ? https : http).get(
      u,
      {
        lookup: (_hostname, options, cb) =>
          options?.all
            ? cb(null, [selected])
            : cb(null, selected.address, selected.family),
      },
      (response) => {
        if (response.statusCode !== 200) {
          response.resume();
          reject(Object.assign(fail(503, "Authenticated service unavailable or redirected"), { upstreamStatus: response.statusCode }));
          return;
        }
        if (Number(response.headers["content-length"]) > 500000) {
          response.destroy();
          reject(fail(503, "Response too large"));
          return;
        }
        const buffers = [];
        let bytes = 0;
        response.on("data", (chunk) => {
          bytes += chunk.length;
          if (bytes > 500000) {
            response.destroy();
            reject(fail(503, "Response too large"));
          } else buffers.push(chunk);
        });
        response.on("end", () =>
          resolve(Buffer.concat(buffers).toString("utf8")),
        );
        response.on("error", () =>
          reject(fail(503, "Authenticated service unavailable")),
        );
      },
    );
    request.setTimeout(3000, () => request.destroy());
    request.on("error", () =>
      reject(fail(503, "Authenticated service unavailable")),
    );
  });
}
