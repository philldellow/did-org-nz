import {
  $,
  api,
  getConfig,
  el,
  details,
  notice,
  timestamp,
  busy,
} from "./common.js";
let config, csrf, operation, authenticating = false;
async function refresh() {
  const me = await api(config.issuer + "/api/me");
  csrf = me.csrf;
  const account = me.account;
  $("account-form").hidden = true;
  $("account-heading").textContent = "Signed in";
  $("signed-in").hidden = false;
  $("signed-in").replaceChildren(
    el("h3", account.displayName || account.email),
    el("p", account.email),
  );
  $("wallet-return-card").hidden = false;
  $("operator-panel").hidden = !account.admin;
  const list = $("enrollments");
  list.replaceChildren();
  if (!me.enrollments?.length)
    list.append(
      el(
        "p",
        "No enrollment yet. Open your wallet to create a holder key and request approval.",
        { class: "empty" },
      ),
    );
  for (const e of me.enrollments || []) {
    const row = el("article", undefined, { class: "row" });
    row.append(
      el("h3", e.claims?.displayName || e.claims?.purpose || e.subject || e.id),
      el("span", e.status || "pending", {
        class:
          "tag " +
          (e.status === "approved"
            ? "good"
            : e.status === "revoked"
              ? "bad"
              : ""),
      }),
    );
    details(row, [
      ["Subject", e.subject],
      ["Kind", e.kind],
      ["Responsible owner", e.claims?.owner],
      ["Purpose", e.claims?.purpose],
      ["Profile", e.profile],
      ["Enrollment", e.id],
      ["Holder key", e.holderThumbprint],
      ["Scopes", (e.scopes || []).join(", ")],
      ["Assurance", e.approval?.assurance || "Operator review pending"],
    ]);
    list.append(row);
  }
  return me;
}
async function authenticate(register) {
  if (authenticating) return;
  authenticating = true;
  $("sign-in").disabled = true;
  $("register").disabled = true;
  $("account-feedback").hidden = false;
  notice(register ? "Creating your account…" : "Signing in…", false, "account-feedback");
  try {
  const body = Object.fromEntries(new FormData($("account-form")));
  if (register && !body.displayName)
    throw new Error("Enter your name to create an account");
  const result = await api(
    config.issuer + (register ? "/api/register" : "/api/login"),
    { method: "POST", body },
  );
  csrf = result.csrf;
  $("password").value = "";
  await refresh();
  notice(register ? "Account created. Continue to your wallet below." : "Signed in. Continue to your wallet below.", false, "account-feedback");
  notice("");
  $("wallet-return-card").scrollIntoView({block:"center", behavior:"smooth"});
  $("open-wallet").focus({preventScroll:true});
  } catch (e) {
    notice(e.message, true, "account-feedback");
    throw e;
  } finally {
    authenticating = false;
    $("sign-in").disabled = false;
    $("register").disabled = false;
  }
}
$("account-form").addEventListener("submit", (e) => {
  e.preventDefault();
  busy($("sign-in"), () => authenticate(false));
});
$("register").addEventListener("click", () => {
  if (!$("account-form").reportValidity()) return;
  busy($("register"), () => authenticate(true));
});
$("refresh").addEventListener("click", () => busy($("refresh"), refresh));
$("load-queue").addEventListener("click", () =>
  busy($("load-queue"), async () => {
    const data = await api(config.issuer + "/api/admin/queue");
    const queue = Array.isArray(data)
      ? data
      : data.enrollments || data.queue || [];
    $("queue").replaceChildren();
    if (!queue.length)
      $("queue").append(el("p", "No pending requests.", { class: "empty" }));
    for (const e of queue) {
      const row = el("article", undefined, { class: "row" });
      row.append(el("h3", e.claims?.displayName || e.claims?.purpose || e.id));
      details(row, [
        ["Enrollment", e.id],
        ["Subject", e.subject],
        ["Holder key", e.holderThumbprint],
        ["Kind", e.kind],
        ["Responsible owner", e.claims?.owner],
        ["Purpose", e.claims?.purpose],
        ["Profile", e.profile],
        ["Requested scopes", (e.scopes || []).join(", ")],
        ["Status", e.status],
      ]);
      const assurance = el("textarea", undefined, {
        placeholder:
          "Describe the exact assurance vouched for by this approval",
        "aria-label": "Recorded assurance",
      });
      row.append(assurance);
      const actions = el("div", undefined, { class: "actions" });
      for (const action of ["approve", "reject", "revoke"]) {
        const b = el("button", `Prepare ${action}`, {
          type: "button",
          class: action === "approve" ? "" : "secondary",
        });
        b.addEventListener("click", () =>
          busy(b, async () => {
            operation = await api(config.issuer + "/api/admin/prepare", {
              method: "POST",
              csrf,
              body: {
                id: e.id,
                action,
                assurance: assurance.value,
                scopes: e.scopes || [],
              },
            });
            $("operation").hidden = false;
            $("operation-json").textContent = JSON.stringify(
              operation,
              null,
              2,
            );
            $("operation").scrollIntoView({ behavior: "smooth" });
            notice(
              "Operation prepared. Review its target, claims, holder key and expiry before signing locally.",
            );
          }),
        );
        actions.append(b);
      }
      row.append(actions);
      $("queue").append(row);
    }
  }),
);
$("download-operation").addEventListener("click", () => {
  if (!operation) return;
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(operation, null, 2)], {
      type: "application/json",
    }),
  );
  const a = el("a", undefined, {
    href: url,
    download: "operator-operation.json",
  });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
async function status() {
  try {
    const s = await api(config.issuer + "/api/status");
    $("system-status").replaceChildren();
    details($("system-status"), Object.entries(s));
  } catch (e) {
    $("system-status").textContent = e.message;
  }
}
try {
  config = await getConfig();
  $("open-wallet").href = config.wallet + "/wallet.html";
  $("grants-link").href = config.rp + "/grants";
  await status();
  try {
    await refresh();
  } catch {}
} catch (e) {
  notice(e.message, true);
}
