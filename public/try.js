import { $, api, getConfig, notice, busy } from "./common.js";
let config, poll;
// A touch device with a narrow screen is treated as the phone itself.
const onPhone = matchMedia("(pointer: coarse)").matches && Math.min(screen.width, screen.height) < 700;
const say = (text) => {
  $("progress").textContent = text;
};
async function watch(ref, until) {
  clearInterval(poll);
  let last = "";
  poll = setInterval(async () => {
    if (Date.now() > until) {
      clearInterval(poll);
      if (last !== "issued") say("This QR has expired. Press Start again for a new one.");
      return;
    }
    try {
      const { state } = await api(config.issuer + "/api/visitor/status/" + encodeURIComponent(ref));
      if (state === last) return;
      last = state;
      if (state === "claimed") {
        // The wallet has up to an hour from the start to finish; keep watching past the QR's own expiry.
        until = Math.max(until, Date.now() + 15 * 60000);
        say("A phone has opened the wallet. On the phone, tap Get my demo token. If that was not your phone, press Start again.");
      }
      if (state === "issued") {
        clearInterval(poll);
        $("qr").hidden = true;
        say("Token saved on the phone. Now do step 2: open the hidden page on this computer.");
        $("step-unlock").classList.add("task-card");
        $("step-unlock").scrollIntoView({ block: "center", behavior: "smooth" });
      }
    } catch {
      /* a missed poll is retried */
    }
  }, 3000);
}
$("start").addEventListener("click", () =>
  busy($("start"), async () => {
    notice("");
    const made = await api(config.issuer + "/api/visitor/start", { method: "POST", body: {} });
    // On a phone there is nothing to scan: go straight to the wallet in this browser.
    if (onPhone) { location.assign(made.walletUrl); return; }
    $("ticket").hidden = false;
    $("handle").textContent = made.handle;
    $("qr").hidden = false;
    $("qr").src = made.qr;
    $("same-device").href = made.walletUrl;
    $("start").textContent = "Start again";
    say("Waiting for your phone to scan this code. It works once and lasts ten minutes.");
    watch(made.ref, Date.now() + 10 * 60000);
  }),
);
try {
  config = await getConfig();
  if (typeof config.demoUnlockUrl === "string" && config.demoUnlockUrl.startsWith("https://")) {
    $("unlock-link").href = config.demoUnlockUrl;
    $("unlock-link").hidden = onPhone;
    $("unlock-name").textContent = config.demoUnlockUrl.replace(/^https:\/\//, "");
    if (onPhone) $("start-how").textContent = "Press the button below. The wallet opens in this browser.";
  } else $("unlock-pending").hidden = false;
} catch (e) {
  notice(e.message, true);
}
