import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { once } from "node:events";
import { pinnedFetch } from "../src/http.mjs";
test("purpose-pinned resolution refuses unconfigured/metadata URLs, redirects, oversized and unavailable responses", async (t) => {
  const server = http.createServer((req, res) => {
    if (req.url === "/redirect") {
      res.writeHead(302, {
        location: "http://169.254.169.254/latest/meta-data",
      });
      res.end();
    } else if (req.url === "/large") {
      res.writeHead(200, { "content-length": "600001" });
      res.end();
    } else if (req.url === "/down") {
      res.writeHead(503);
      res.end();
    } else res.end("configured response");
  });
  server.listen(0);
  await once(server, "listening");
  t.after(() => new Promise((r) => server.close(r)));
  const base = "http://127.0.0.1:" + server.address().port;
  assert.equal(
    await pinnedFetch(base + "/ok", [base + "/ok"]),
    "configured response",
  );
  const hostnameEndpoint = "http://localhost:" + server.address().port + "/ok";
  assert.equal(
    await pinnedFetch(hostnameEndpoint, [hostnameEndpoint]),
    "configured response",
    "DNS hostname must use the pinned actual socket address with Node24 lookup all semantics",
  );
  await assert.rejects(
    pinnedFetch("http://169.254.169.254/latest", [
      "http://169.254.169.254/latest",
    ]),
  );
  await assert.rejects(
    pinnedFetch("http://metadata.google.internal/", [
      "http://metadata.google.internal/",
    ]),
  );
  for (const endpoint of [
    "http://[fd00:ec2::254]/",
    "http://[::ffff:6464:64c8]/",
    "http://[::ffff:169.254.169.254]/",
  ])
    await assert.rejects(pinnedFetch(endpoint, [endpoint]));
  await assert.rejects(pinnedFetch(base + "/unconfigured", [base + "/ok"]));
  await assert.rejects(pinnedFetch(base + "/redirect", [base + "/redirect"]));
  await assert.rejects(pinnedFetch(base + "/large", [base + "/large"]));
  await assert.rejects(pinnedFetch(base + "/down", [base + "/down"]));
});
