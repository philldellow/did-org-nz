export const $ = (id) => document.getElementById(id);
export const timestamp = (value) =>
  value
    ? new Date(
        typeof value === "number" ? value * 1000 : value,
      ).toLocaleString()
    : "Not available";
export function el(tag, text, attrs = {}) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  return node;
}
export function notice(message, error = false, target = "notice") {
  const node = $(target);
  if (!node) return;
  node.textContent = message;
  node.classList.toggle("error", error);
}
export async function api(
  url,
  { method = "GET", body, csrf, headers = {} } = {},
) {
  const r = await fetch(url, {
    method,
    credentials: "include",
    cache: "no-store",
    headers: {
      ...(body ? { "content-type": "application/json" } : {}),
      ...(csrf ? { "x-csrf-token": csrf } : {}),
      ...headers,
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  const raw = await r.text();
  let data;
  try {
    data = JSON.parse(raw);
  } catch {
    data = raw;
  }
  if (!r.ok)
    throw Object.assign(new Error(data?.error || `Request failed (${r.status})`), {
      status: r.status,
      errorCode: data?.errorCode,
    });
  return data;
}
export async function getConfig() {
  const c = await api("/api/config");
  if (c.syntheticDemo && !document.getElementById("lab-banner")) {
    const banner = el(
      "div",
      "Public test lab, not independently audited · Use test information only; this service does not establish government-verified identity.",
      { id: "lab-banner", class: "notice" },
    );
    const slot = document.getElementById("lab-banner-slot");
    if (slot) slot.replaceWith(banner);
    else document.querySelector("main")?.prepend(banner);
  }
  for (const key of ["issuer", "wallet", "rp"])
    if (typeof c[key] !== "string")
      throw new Error("Deployment configuration is incomplete");
  for (const [id, key, path] of [
    ["issuer-link", "issuer", "/"],
    ["wallet-link", "wallet", "/wallet.html"],
    ["rp-link", "rp", "/"],
  ])
    if ($(id)) $(id).href = c[key] + path;
  if ($("anchor-download"))
    $("anchor-download").href = c.issuer + "/public/owner-anchor.json";
  return c;
}
export function details(target, entries) {
  const dl = el("dl");
  for (const [key, val] of entries) {
    dl.append(
      el("dt", key),
      el(
        "dd",
        typeof val === "object"
          ? JSON.stringify(val)
          : String(val ?? "Not available"),
      ),
    );
  }
  target.append(dl);
}
export async function busy(button, fn) {
  button.disabled = true;
  try {
    return await fn();
  } catch (e) {
    notice(e.message, true);
  } finally {
    button.disabled = false;
  }
}
export function decodeJwt(token) {
  if (
    typeof token !== "string" ||
    token.length > 100000 ||
    token.split(".").length !== 3
  )
    throw new Error("Invalid signed object");
  return JSON.parse(new TextDecoder().decode(unbase64(token.split(".")[1])));
}
export function base64(bytes) {
  let raw = "";
  for (const b of new Uint8Array(bytes)) raw += String.fromCharCode(b);
  return btoa(raw).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
export function unbase64(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Invalid base64url");
  return Uint8Array.from(
    atob(value.replaceAll("-", "+").replaceAll("_", "/")),
    (c) => c.charCodeAt(0),
  );
}
