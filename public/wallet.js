import {
  $,
  api,
  getConfig,
  el,
  details,
  notice,
  timestamp,
} from "./common.js";
import {
  SignJWT,
  jwtVerify,
  importJWK,
  calculateJwkThumbprint,
  decodeJwt,
  decodeProtectedHeader,
} from "./jose.js";
import { publicAnchor, parseOwnerSetup, loadOwnerSetup } from "./trust-setup.js";
import { makeAuthority } from "./authority-core.js";

const ALG = "ML-DSA-87",
  PROFILE = "pq-strict-v1",
  VISITOR_TYPE = "DemoVisitor",
  VISITOR_CONFIGURATION = "demo-visitor-pq",
  // Seconds this phone's clock may differ from the server's. Zero made every step fail on any
  // phone a second ahead of or behind the server (found in the first attended demo, 10 Dec 2026).
  CLOCK_SKEW = 30;
let config,
  db,
  holder,
  me,
  csrf,
  request,
  enrollmentSubmitting = false,
  collectionSubmitting = false,
  storedCredentialApproval = null,
  storedCredentialExpiry = 0,
  storedDemoName = "",
  ownerAnchorPinned = false,
  managing = false,
  presentationMode = false,
  presentationState = "idle",
  presentationSubmitting = false,
  // Guided demo (visitor token): see syncDemo.
  demoMode = false,
  demoStarting = false,
  demoUnsupported = false,
  demoReused = false,
  scanning = false,
  scanStream = null,
  scanTimer,
  lastCode = null,
  lastPresentationMessage = "",
  requestTimer,
  browserChecked = false,
  pendingRequestUri = new URLSearchParams(location.search).get("request_uri"),
  trustReady = false,
  trustBundle;
const seconds = () => Math.floor(Date.now() / 1000);
const text = new TextEncoder();
function holderEnrollments() {
  return (me?.enrollments || []).filter(e =>
    e.holderThumbprint === holder?.thumbprint && e.profile === PROFILE);
}
function collectableEnrollment() {
  return holderEnrollments().find(e => e.status === "approved" &&
    !(me?.credentials || []).some(c => c.enrollmentId === e.id));
}
function hasSavedCredential() { return storedCredentialExpiry > seconds(); }
function syncWalletView() {
  if (!browserChecked) return;
  const pending = holderEnrollments().some(e => e.status === "pending");
  const stage = !holder ? "unsupported" : !trustReady ? "setup" : hasSavedCredential() ? "ready" :
    !me ? "account" : collectableEnrollment() ? "collect" : "approval";
  document.querySelector("main").dataset.walletStage = stage;
  const presenting = presentationMode && stage === "ready";
  const titles = {
    unsupported:["Browser support needed", "Update this browser or open the wallet in a supported browser. Your saved key has not been replaced.", "Unavailable"],
    setup:[ownerAnchorPinned ? "Check your wallet connection" : "Set up your wallet", ownerAnchorPinned ? "The issuer could not be checked. Check your connection and try again." : "Start with the setup QR shared directly by your issuer.", "Step 1 of 4"],
    account:["Sign in", "Your issuer is set up. Sign in or create an account to request your credential.", "Step 2 of 4"],
    approval:[pending ? "Request sent" : "Request your credential", pending ? "The issuer is reviewing your request. This page checks automatically while it is open." : "Confirm your name and send one approval request to the issuer.", pending ? "Waiting for approval" : "Step 3 of 4"],
    collect:["You're approved", "Save your credential on this phone to finish setting up.", "Step 4 of 4"],
    ready:["Your wallet", "Your credential is saved here. Scan a sign-in QR to use it.", "Ready"],
  };
  const presentationTitles = {
    loading:["Checking sign-in", "Checking the request. Nothing has been shared.", "Please wait"],
    review:["Confirm sign-in", "Check the service and details before you choose to share.", "Review request"],
    sent:["Sign-in sent", "Return to the computer tab that created this QR to continue.", "Sent"],
    used:["QR already used", "Check the computer that created it, or create a fresh QR for another sign-in.", "Request closed"],
    expired:["QR expired", "Create a fresh QR on your computer, then scan it with this phone.", "Expired"],
    unknown:["Start a new sign-in", "This request is no longer available. Create a fresh QR on your computer.", "Request closed"],
    cancelled:["Sharing cancelled", "Nothing was sent. You can review another sign-in request when you're ready.", "Cancelled"],
    error:["Can't open this request", "Check the message below. Your saved credential is unchanged.", "Check request"],
    idle:["Review a sign-in", "Scan a service's QR or enter its request link below.", "Ready"],
  };
  const [heading, summary, badge] = presenting ? presentationTitles[presentationState] : titles[stage];
  $("wallet-heading").textContent = heading;
  $("wallet-summary").textContent = summary;
  $("wallet-badge").textContent = badge;
  $("manage-wallet").hidden = stage !== "ready" || presenting;
  $("manage-wallet").textContent = managing ? "Back to wallet" : "Manage wallet";
  $("wallet-progress").hidden = stage === "ready" || stage === "unsupported";
  const index = ["setup","account","approval","collect"].indexOf(stage);
  document.querySelectorAll("[data-wallet-step]").forEach((node, i) => {
    if (i === index) node.setAttribute("aria-current", "step"); else node.removeAttribute("aria-current");
    node.classList.toggle("is-complete", i < index);
  });
  $("setup-card").hidden = stage !== "setup";
  $("account-card").hidden = stage !== "account" && !(managing && trustReady);
  $("enrollment-card").hidden = stage !== "approval" && !(managing && trustReady && me);
  $("credential-card").hidden = !["collect","ready"].includes(stage) || presenting;
  $("credential-heading").textContent = collectableEnrollment() ? (hasSavedCredential() ? "Save your new credential" : "Save your credential") : stage === "ready" ? "Your credential" : "Save your credential";
  $("credential-step").hidden = stage === "ready";
  $("ready-help").hidden = stage !== "ready";
  $("presentation-card").hidden = !presenting;
  const requestHeadings = {idle:"Open a sign-in request",loading:"Checking the request",review:"Review before sharing",sent:"Sign-in accepted",used:"This QR is already used",expired:"This QR has expired",unknown:"Create a new sign-in QR",cancelled:"Sharing cancelled",error:"Could not open this request"};
  $("presentation-heading").textContent = requestHeadings[presentationState];
  $("presentation-intro").hidden = !["idle","review"].includes(presentationState);
  $("back-to-wallet").hidden = ["idle","loading","review"].includes(presentationState);
  if (presentationMode && stage !== "ready")
    $("wallet-summary").textContent += " Finish this wallet step first; then create a fresh sign-in QR on your computer.";
  if (stage === "unsupported") $("wallet-details").open = true;
  syncDemo(stage, presenting);
}
// The demonstration is walked through one instruction and one button at a time. Everything the
// ordinary wallet shows is hidden while it runs; no check is skipped, only the wording changes.
function syncDemo(stage, presenting) {
  const on = demoMode || demoUnsupported;
  document.body.classList.toggle("demo-mode", on);
  $("demo-card").hidden = !on;
  if (!on) return;
  const unlockUrl = typeof config?.demoUnlockUrl === "string" && config.demoUnlockUrl.startsWith("https://") ? config.demoUnlockUrl : null;
  const unlockName = unlockUrl ? unlockUrl.replace(/^https:\/\//, "") : "the hidden page";
  let step = "", heading, body, action = null, code = null, note = false;
  if (stage === "unsupported") {
    heading = "This browser can't do the demo";
    body = "It cannot make post-quantum signatures, and this wallet never falls back to an older kind. Use current Chrome or Edge on Android or on a computer. iPhone browsers cannot do this yet.";
  } else if (stage !== "ready") {
    step = "Step 1 of 3";
    if (visitorRunning || demoStarting) {
      heading = "Getting your demo token…";
      body = "Making a signing key in this browser and saving your token. This takes a few seconds.";
    } else if (visitorTicket) {
      heading = "Get your demo token";
      body = "One tap makes a signing key that stays in this browser and saves a throwaway token signed by did.org.nz. Only continue if you started this yourself on did.org.nz.";
      action = ["Get my demo token", "get"];
    } else {
      step = "";
      heading = "Start the demo again";
      body = "This wallet has no demo token: it expired, or the last try did not finish. Start again and you will be back here in a moment.";
      action = ["Start again on did.org.nz", "restart"];
    }
  } else if (scanning) {
    step = "Step 2 of 3";
    heading = "Point this phone at the QR code";
    body = "Hold the phone so the QR code on the computer screen fills the square below.";
    action = ["Stop scanning", "stop"];
  } else if (presenting && presentationState === "loading") {
    step = "Step 3 of 3";
    heading = "Checking the request…";
    body = "Nothing has been shared yet.";
  } else if (presenting && presentationState === "review") {
    step = "Step 3 of 3";
    heading = "Share your demo token?";
    body = "Tick the box below, then tap Share and sign in.";
  } else if (presenting && presentationState === "sent" && lastCode) {
    step = "Last step";
    heading = "Type this code on the computer";
    code = lastCode.code.slice(0, 3) + " " + lastCode.code.slice(3);
    body = "The computer is now asking for this 6-digit code. Type it there and the hidden page opens. Only type it into the screen where you started yourself.";
    action = ["Scan another QR", "scan"];
  } else if (presenting && presentationState !== "idle") {
    heading = { sent: "Sent, but no code came back", used: "That QR was already used", expired: "That QR has expired", unknown: "That QR is no longer valid", cancelled: "Cancelled. Nothing was shared", error: "That did not work" }[presentationState] || "Try again";
    body = (lastPresentationMessage ? lastPresentationMessage + " " : "") + "On the computer choose Create new QR if it is not showing a fresh one, then scan again.";
    action = ["Scan the QR again", "scan"];
  } else {
    step = "Step 2 of 3";
    heading = "Token saved. Now open the hidden page";
    body = (demoReused ? "This phone already has a demo token, so no new one was made. " : "") + "You are " + (me?.account?.displayName || storedDemoName || "a demo visitor") + ". On a computer, open " + unlockName + ". It shows a QR code. Then tap the button below and point this phone at that code.";
    action = ["Scan the QR on the computer", "scan"];
    note = !!unlockUrl;
  }
  $("demo-step").textContent = step;
  $("demo-step").hidden = !step;
  if ($("demo-heading").textContent !== heading) {
    $("demo-heading").textContent = heading;
    $("demo-card").scrollIntoView({ block: "start" });
  }
  $("demo-text").textContent = body;
  $("demo-code").hidden = !code;
  $("demo-code").textContent = code || "";
  $("demo-video").hidden = !scanning;
  $("demo-action").hidden = !action;
  if (action) {
    $("demo-action").textContent = action[0];
    $("demo-action").dataset.kind = action[1];
    $("demo-action").classList.toggle("secondary", ["stop", "restart"].includes(action[1]) || !!code);
  }
  $("demo-note").hidden = !note;
  if (unlockUrl) $("demo-same-device").href = unlockUrl;
  // The ordinary request card is used only for the review itself (details, tick box, Share).
  $("presentation-card").hidden = !(presenting && ["loading", "review"].includes(presentationState));
  $("presentation-feedback").hidden = true;
}
function stopScan() {
  clearInterval(scanTimer);
  scanStream?.getTracks().forEach((track) => track.stop());
  scanStream = null;
  $("demo-video").srcObject = null;
  scanning = false;
}
// What a scanned QR means to this wallet. Only this wallet's own sign-in links are followed, and
// the request inside is still checked against the pinned verifier before anything is shown.
function scannedRequest(value) {
  try {
    const u = new URL(value);
    if (u.origin !== location.origin) return {};
    const uri = u.searchParams.get("request_uri");
    if (uri) return { uri };
    if (u.hash.includes("visitor=")) return { hint: "That QR is for getting a token, which you already have. Scan the QR on the hidden page instead." };
  } catch { /* not a link */ }
  return {};
}
async function startScan() {
  notice("");
  if (!("BarcodeDetector" in window) || !navigator.mediaDevices?.getUserMedia)
    throw new Error("This browser cannot scan from inside the page. Scan the QR with the phone's camera app instead, and open the link in this same browser.");
  const detector = new BarcodeDetector({ formats: ["qr_code"] });
  try {
    scanStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: "environment" } }, audio: false });
  } catch {
    throw new Error("The camera could not be opened. Allow camera access for this site and tap the button again, or scan the QR with the phone's camera app and open the link in this same browser.");
  }
  request = null;
  clearInterval(requestTimer);
  $("consent").hidden = true;
  presentationMode = false;
  presentationState = "idle";
  lastCode = null;
  const video = $("demo-video");
  video.srcObject = scanStream;
  scanning = true;
  syncButtons();
  await video.play();
  scanTimer = setInterval(async () => {
    if (!scanning || video.readyState < 2) return;
    let found;
    try { found = await detector.detect(video); } catch { return; }
    for (const item of found) {
      const outcome = scannedRequest(item.rawValue);
      if (outcome.uri && scanning) {
        stopScan();
        pendingRequestUri = outcome.uri;
        presentationMode = true;
        syncButtons();
        await resumeIncomingRequest();
        return;
      }
      if (outcome.hint) notice(outcome.hint, true);
    }
  }, 250);
}
addEventListener("pagehide", stopScan);
function focusTask(node) {
  const heading = node.querySelector("h2") || node;
  heading.tabIndex = -1;
  heading.focus({preventScroll:true});
  node.scrollIntoView({block:"start", behavior:matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth"});
}
function showPresentationFeedback(message, error = false, neutral = false) {
  lastPresentationMessage = error ? message : "";
  $("presentation-feedback").hidden = false;
  notice(message, error, "presentation-feedback");
  $("presentation-feedback").classList.toggle("neutral", neutral);
}
function showEnrollmentFeedback(message, error = false) {
  $("enrollment-feedback").hidden = false;
  notice(message, error, "enrollment-feedback");
}
function showCollectionFeedback(message, error = false) {
  $("collection-feedback").hidden = false;
  notice(message, error, "collection-feedback");
}
function collectedCurrentApproval() {
  return storedCredentialExpiry > seconds() && holderEnrollments().some(e =>
    e.status === "approved" && e.approval?.nonce === storedCredentialApproval);
}
function renderEnrollmentFeedback() {
  const owned = holderEnrollments();
  if (owned.some(e => e.status === "pending"))
    showEnrollmentFeedback("Request received — waiting for operator approval. You do not need to submit again. Tap Refresh to check.");
  else if (collectedCurrentApproval())
    showEnrollmentFeedback("Your credential is ready. Open a presentation request to continue.");
  else if (owned.some(e => e.status === "approved"))
    showEnrollmentFeedback("Approved — save your credential in the next step.");
  else if (owned.some(e => e.status === "revoked"))
    showEnrollmentFeedback("Your previous enrollment was revoked. A new request needs fresh operator approval.");
  else if (owned.some(e => e.status === "rejected"))
    showEnrollmentFeedback("Your request was not approved. Contact the operator if you need help.");
}
function syncButtons() {
  const capable = !!holder && trustReady;
  const pending = holderEnrollments().some(e => e.status === "pending");
  const setupReady = !!$("anchor-json").value.trim() && /^[A-Za-z0-9_-]{43}$/.test($("anchor-fingerprint").value.trim());
  $("pin-anchor").disabled = !holder || !setupReady || !$("anchor-confirm").checked;
  $("setup-help").textContent = !setupReady ? "Scan the issuer's setup QR first, or use manual setup below." : !$("anchor-confirm").checked ? "Confirm that this setup code came directly from your issuer, then finish setup." : "Ready to finish setup. No details are shared by this step.";
  $("enroll").disabled = !capable || !me || pending || enrollmentSubmitting;
  $("enroll").textContent = enrollmentSubmitting ? "Sending request…" : pending ? "Request sent" : "Request approval";
  $("collect").disabled =
    !capable ||
    collectionSubmitting || !collectableEnrollment();
  $("collect").textContent = collectionSubmitting ? "Saving credential…" : "Save credential";
  $("collect").hidden = hasSavedCredential() && !collectableEnrollment() && !collectionSubmitting;
  $("inspect").disabled = !capable || presentationSubmitting || presentationState === "loading";
  $("present").disabled =
    !capable || !request || request.exp <= seconds() || presentationSubmitting || !$("consent-checkbox").checked;
  $("present").textContent = presentationSubmitting ? "Sharing…" : "Share and sign in";
  $("decline").disabled = presentationSubmitting;
  $("consent-checkbox").disabled = presentationSubmitting;
  syncWalletView();
}
async function busy(button, fn) {
  const before = document.querySelector("main").dataset.walletStage;
  button.disabled = true;
  try {
    return await fn();
  } catch (e) {
    notice(e.message, true);
    if (["inspect", "present", "decline"].includes(button.id)) {
      presentationState = "error";
      showPresentationFeedback(e.message, true);
      focusTask($("presentation-card"));
    } else if (button.id === "pin-anchor" || button.id === "retry-trust") {
      $("setup-status").hidden = false;
      notice(e.message, true, "setup-status");
    } else if (button.id === "login") {
      $("account-feedback").hidden = false;
      notice(e.message, true, "account-feedback");
    }
  } finally {
    button.disabled = false;
    if (button.id === "pin-anchor") demoStarting = false;
    syncButtons();
    const after = document.querySelector("main").dataset.walletStage;
    if (before !== after && ["pin-anchor","login","collect"].includes(button.id)) {
      const next = {setup:"setup-card",account:"account-card",approval:"enrollment-card",collect:"credential-card",ready:"credential-card"}[after];
      if (next && !$(next).hidden) focusTask($(next));
    }
    if (["pin-anchor","login","collect"].includes(button.id)) await resumeIncomingRequest();
  }
}
async function resumeIncomingRequest() {
  if (!pendingRequestUri || !holder || !trustReady || !hasSavedCredential() || presentationState !== "idle") return;
  $("request-uri").value = pendingRequestUri;
  pendingRequestUri = null;
  try { await inspect(); }
  catch (e) {
    request = null;
    $("consent").hidden = true;
    $("consent-checkbox").checked = false;
    presentationState = "error";
    showPresentationFeedback(e.message, true);
    syncButtons();
    focusTask($("presentation-card"));
  }
}
const openDb = () =>
  new Promise((resolve, reject) => {
    const r = indexedDB.open("did-org-nz-holder-v1", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("custody");
    r.onerror = () => reject(r.error);
    r.onsuccess = () => resolve(r.result);
  });
function saved(key) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction("custody", "readonly"),
      r = tx.objectStore("custody").get(key);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
function save(key, value) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction("custody", "readwrite");
    tx.objectStore("custody").put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}
async function signed(payload, typ, embedded = false) {
  if (!holder) throw new Error("This browser has no supported holder key");
  return new SignJWT(payload)
    .setProtectedHeader({
      alg: ALG,
      typ,
      ...(embedded ? { jwk: holder.publicJwk } : {}),
    })
    .sign(holder.privateKey);
}
async function verifySigned(jwt, jwk, typ, issuer) {
  publicAnchor(jwk);
  if (typeof jwt !== "string" || jwt.length > 100000)
    throw new Error("Invalid signed object");
  const h = decodeProtectedHeader(jwt);
  if (h.alg !== ALG || h.typ !== typ || h.crit || h.jku || h.x5u || h.x5c)
    throw new Error(
      "Unsupported signature algorithm, key source or signed-object type",
    );
  return (
    await jwtVerify(jwt, await importJWK(publicAnchor(jwk), ALG), {
      algorithms: [ALG],
      typ,
      ...(issuer ? { issuer } : {}),
      // Phone and server clocks differ by seconds; see CLOCK_SKEW.
      clockTolerance: CLOCK_SKEW,
    })
  ).payload;
}
function disableAuthority() {
  trustReady = false;
  for (const id of ["enroll", "collect", "inspect", "present"])
    $(id).disabled = true;
}
// One refresh at a time in this tab. Another tab is handled by the compare-and-swap on the stored
// authority inside each write below.
let trustRun;
function refreshTrust() {
  return (trustRun ||= runTrustRefresh().finally(() => (trustRun = undefined)));
}
/** Runs writes in one custody transaction; rejects on error OR abort. */
function custodyWrite(work) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction("custody", "readwrite");
    let refused;
    work(tx.objectStore("custody"), (error) => {
      refused = error;
      tx.abort();
    });
    tx.oncomplete = resolve;
    tx.onabort = tx.onerror = () => reject(refused || tx.error || new Error("Wallet storage refused the write"));
  });
}
async function runTrustRefresh() {
  disableAuthority();
  if (!db || !config.deploymentId) return false;
  let anchor = await saved("trust-anchor:" + config.deploymentId);
  ownerAnchorPinned = !!anchor;
  if (!anchor) {
    $("trust-form").hidden = false;
    $("trust-status").textContent =
      "No owner anchor pinned. Enrollment, collection and presentation stay disabled until trust is established.";
    return false;
  }
  try {
    const published = async (path) => {
      const r = await fetch(config.issuer + path, {
        redirect: "error",
        credentials: "omit",
        cache: "no-store",
        signal: AbortSignal.timeout(5000),
      });
      if (r.status === 404) return undefined;
      if (!r.ok) throw new Error("Signed trust material unavailable");
      // The issuer origin is untrusted transport: stop reading at the limit, do not buffer first.
      const reader = r.body.getReader(), chunks = [];
      let size = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > 400000) {
          await reader.cancel();
          throw new Error("Signed trust material is too large");
        }
        chunks.push(value);
      }
      const bytes = new Uint8Array(size);
      let offset = 0;
      for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    };
    const token = await published("/trust.jws");
    if (token === undefined) throw new Error("Signed trust bundle unavailable");
    if (token.length > 100000)
      throw new Error("Signed trust bundle is too large");
    // Owner-anchor continuity. The anchor imported at setup is the root; a replacement is
    // accepted only through the recovery key this wallet pinned while that anchor was trusted.
    const pinnedAuthority = await saved("authority:" + config.deploymentId);
    const history = await published("/anchor-succession.json");
    let successions;
    try {
      successions = history === undefined ? [] : JSON.parse(history);
    } catch {
      throw new Error("Signed trust material unavailable");
    }
    const advanced = await authority.advanceAuthority(
      pinnedAuthority || authority.initialAuthority(anchor, config.deploymentId),
      { commitment: await published("/recovery-commitment.jws"), successions },
    );
    if (advanced.stranded)
      throw new Error(
        "The owner key has been replaced and this wallet cannot verify the change, because it had not recorded the recovery key beforehand. This wallet cannot be moved to the new owner key: it has to be set up again from empty and its credential reissued. Contact the owner.",
      );
    const authorityState = advanced.state,
      succeeded = authorityState.adopted.length !== (pinnedAuthority?.adopted.length ?? 0);
    anchor = authorityState.anchor;
    // Record what was just authenticated BEFORE judging the trust bundle: a recovery-key pin or
    // a succession must not be forgotten because the bundle served alongside it was unusable.
    const unchangedElsewhere = (current) =>
      JSON.stringify(current ?? null) === JSON.stringify(pinnedAuthority ?? null);
    const authorityKey = "authority:" + config.deploymentId;
    if (advanced.changed || !pinnedAuthority)
      await custodyWrite((store, refuse) => {
        const read = store.get(authorityKey);
        read.onsuccess = () => {
          if (!unchangedElsewhere(read.result))
            return refuse(new Error("Trust changed in another tab; try again"));
          store.put(authorityState, authorityKey);
          store.put(anchor, "trust-anchor:" + config.deploymentId);
          // Versions shown under a retired anchor do not bind its successor; the succession's
          // own minimum trust version (checked below) is the floor across the change.
          if (succeeded) store.delete("trust-checkpoint:" + config.deploymentId);
        };
      });
    const b = await verifySigned(
      token,
      anchor,
      "trust-bundle+jwt",
      config.deploymentId,
    );
    if (b.version < authorityState.minTrustVersion)
      throw new Error("Signed trust bundle predates the owner anchor succession");
    const t = seconds();
    if (
      b.deploymentId !== config.deploymentId ||
      b.issuer !== config.issuer ||
      b.profile !== PROFILE ||
      !Number.isSafeInteger(b.version) ||
      b.version < 1 ||
      !Number.isSafeInteger(b.iat) ||
      b.iat > t + CLOCK_SKEW ||
      !Number.isSafeInteger(b.exp) ||
      b.exp <= t ||
      !Array.isArray(b.algorithms) ||
      !b.algorithms.includes(ALG) ||
      b.enabled === false ||
      b.verifier?.id !== config.rp ||
      !Array.isArray(b.keys)
    )
      throw new Error(
        "Signed trust bundle does not authorise this deployment, profile or verifier",
      );
    publicAnchor(b.verifier.publicKey);
    const issuerKeys = b.keys.filter(
      (k) =>
        k.compromised === false &&
        k.disabled !== true &&
        k.purposes?.includes("credential"),
    );
    if (!issuerKeys.length)
      throw new Error(
        "No uncompromised strict issuer credential key is authorised",
      );
    for (const key of issuerKeys) {
      if (typeof key.id !== "string")
        throw new Error("Invalid issuer key identifier");
      publicAnchor(key.publicKey);
    }
    const digest =
      (await calculateJwkThumbprint(anchor)) + ":" + (await sha256(token));
    await custodyWrite((store, refuse) => {
      // Only while the stored authority is still the one this run verified under.
      const pinnedNow = store.get(authorityKey);
      pinnedNow.onsuccess = () => {
        if (JSON.stringify(pinnedNow.result ?? null) !== JSON.stringify(authorityState))
          return refuse(new Error("Trust changed in another tab; try again"));
        const read = store.get("trust-checkpoint:" + config.deploymentId);
        read.onsuccess = () => {
          const previous = read.result;
          if (
            previous &&
            (b.version < previous.version ||
              (b.version === previous.version && digest !== previous.digest))
          )
            return refuse(new Error("Trust rollback or conflicting version rejected"));
          store.put(
            { version: b.version, digest },
            "trust-checkpoint:" + config.deploymentId,
          );
        };
      };
    });
    trustBundle = b;
    config.verifierKey = b.verifier.publicKey;
    config.verifierClientId = b.verifier.id;
    trustReady = true;
    $("trust-form").hidden = true;
    $("trust-status").classList.remove("error");
    $("trust-status").textContent =
      `Owner anchor pinned: ${await calculateJwkThumbprint(anchor)}. Signed trust version ${b.version} verified; issuer and verifier keys come only from this bundle.`;
    $("inspect").disabled = !holder;
    return true;
  } catch (e) {
    $("trust-status").classList.add("error");
    $("trust-status").textContent = "Strict trust unavailable: " + e.message;
    throw e;
  }
}
const authority = makeAuthority({
  decodeJwt,
  publicOnly: publicAnchor,
  thumbprint: (key) => calculateJwkThumbprint(publicAnchor(key)),
  verify: (token, key, { typ, issuer }) => verifySigned(token, key, typ, issuer),
  hash: (value) => sha256(value),
  now: () => seconds(),
});
async function sha256(value) {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", text.encode(value)),
  );
  let raw = "";
  for (const byte of digest) raw += String.fromCharCode(byte);
  return btoa(raw).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
async function initHolder() {
  if (!isSecureContext || !crypto?.subtle)
    throw new Error("A secure context with native WebCrypto is required");
  db = await openDb();
  holder = await saved("holder");
  const generationStart = performance.now();
  const probe = await crypto.subtle.generateKey({ name: ALG }, false, [
    "sign",
    "verify",
  ]);
  const generationMs = performance.now() - generationStart;
  if (!holder) {
    const jwk = await crypto.subtle.exportKey("jwk", probe.publicKey);
    holder = {
      privateKey: probe.privateKey,
      publicKey: probe.publicKey,
      publicJwk: { kty: jwk.kty, alg: ALG, pub: jwk.pub },
      createdAt: seconds(),
    };
    await save("holder", holder);
  }
  if (holder.privateKey.extractable || holder.privateKey.algorithm.name !== ALG)
    throw new Error("Stored key does not satisfy the strict custody profile");
  const sample = text.encode("did.org.nz native holder capability test");
  const start = performance.now();
  const signature = await crypto.subtle.sign(
    { name: ALG },
    holder.privateKey,
    sample,
  );
  const signingMs = performance.now() - start;
  const verificationStart = performance.now();
  if (
    !(await crypto.subtle.verify(
      { name: ALG },
      holder.publicKey,
      signature,
      sample,
    ))
  )
    throw new Error("Native signature self-check failed");
  const verificationMs = performance.now() - verificationStart;
  holder.thumbprint = await calculateJwkThumbprint(holder.publicJwk);
  $("capability").textContent =
    `Native ML-DSA-87 works in this browser. Key generation ${generationMs.toFixed(1)} ms; signing ${signingMs.toFixed(1)} ms; verification ${verificationMs.toFixed(1)} ms; signature ${signature.byteLength.toLocaleString()} bytes. Private key is non-exportable and stored in IndexedDB.`;
  $("capability").classList.remove("error");
  $("key-details").replaceChildren();
  details($("key-details"), [
    ["Profile", PROFILE],
    ["Holder key", holder.thumbprint],
    ["Created", timestamp(holder.createdAt)],
    ["Custody", "Non-exportable browser CryptoKey · IndexedDB"],
    ["Measured client", navigator.userAgent],
  ]);
  $("pin-anchor").disabled = false;
}
async function verifyCredential(credential, enrollment) {
  const header = decodeProtectedHeader(credential);
  const key = trustBundle.keys.find(
    (k) =>
      k.id === header.kid &&
      k.compromised === false &&
      k.disabled !== true &&
      k.purposes?.includes("credential"),
  );
  if (!key)
    throw new Error("Credential signing key is not authorised by pinned trust");
  const c = await verifySigned(
    credential,
    key.publicKey,
    "vc+jwt",
    config.issuer,
  );
  const vc = c.vc || c,
    subject = vc.credentialSubject;
  if (vc.issuer !== config.issuer)
    throw new Error("Credential issuer mismatch");
  if (
    !Number.isSafeInteger(c.exp) ||
    c.exp <= seconds() ||
    !Number.isSafeInteger(c.nbf) ||
    c.nbf > seconds() + CLOCK_SKEW ||
    !subject ||
    subject.profile !== PROFILE ||
    // The type must be the one this request was admitted as: a visitor token is never an approved person.
    !vc.type?.includes(enrollment.credentialType === VISITOR_TYPE ? VISITOR_TYPE : "ApprovedPerson") ||
    vc.type.includes(VISITOR_TYPE) !== (enrollment.credentialType === VISITOR_TYPE)
  )
    throw new Error(
      "Credential profile, type or validity does not satisfy strict policy",
    );
  if (
    c.sub !== enrollment.subject ||
    subject.id !== enrollment.subject ||
    !c.cnf?.jwk ||
    (await calculateJwkThumbprint(publicAnchor(c.cnf.jwk))) !==
      holder.thumbprint
  )
    throw new Error(
      "Credential does not bind the approved subject and this holder key",
    );
  return c;
}
async function renderCredentials() {
  if (!db) return;
  const credential = await saved("credential");
  $("credentials").replaceChildren();
  if (!credential) {
    storedCredentialApproval = null;
    storedCredentialExpiry = 0;
    $("credentials").append(
      el("p", "No credential stored in this browser.", { class: "empty" }),
    );
    return;
  }
  const c = decodeJwt(credential),
    vc = c.vc || c,
    subject = vc.credentialSubject || {};
  storedCredentialApproval = subject.approvalRecord || null;
  storedCredentialExpiry = c.exp || 0;
  storedDemoName = typeof subject.displayName === "string" ? subject.displayName : "";
  const row = el("article", undefined, { class: "row" });
  row.append(
    el("h3", subject.displayName || "Approved person credential"),
    el("span", !hasSavedCredential() ? "Expired" : (vc.type || []).includes(VISITOR_TYPE) ? "Demo visitor token · saved on this phone" : "Saved on this phone", { class: "tag" }),
  );
  row.classList.add("credential-summary");
  details(row, [["Issuer", c.iss || vc.issuer], ["Expires", timestamp(c.exp || vc.validUntil)]]);
  const expanded = el("details");
  expanded.append(el("summary", "View credential details"));
  details(expanded, [
    ["Issuer", c.iss || vc.issuer],
    ["Subject", c.sub || subject.id],
    ["Credential type", (vc.type || []).join(", ")],
    ["Issued", timestamp(c.iat || vc.validFrom)],
    ["Expires", timestamp(c.exp || vc.validUntil)],
    ["Assurance", subject.assurance || vc.assurance],
    [
      "Status",
      "Online verifier checks authenticated current status for every protected action",
    ],
    ["Holder key", holder?.thumbprint],
  ]);
  expanded.append(
    el(
      "p",
      "Stored claims are displayed here. A protected resource independently checks signature, trust, holder binding, policy and current status before granting access.",
      { class: "muted" },
    ),
  );
  row.append(expanded);
  $("credentials").append(row);
}
async function refresh() {
  if (!config) return;
  try {
    await refreshTrust();
  } catch (e) {
    notice(e.message, true);
  }
  try {
    me = await api(config.issuer + "/api/me");
    csrf = me.csrf;
    $("login-form").hidden = true;
    $("account-summary").hidden = false;
    $("account-summary").replaceChildren(
      el("h3", me.account.displayName || me.account.email),
      el("p", me.account.email),
    );
    if (!$("holder-name").value)
      $("holder-name").value = me.account.displayName || "";
    $("enroll").disabled = !holder || !trustReady;
    const owned = (me.enrollments || []).filter(
      (e) => e.holderThumbprint === holder?.thumbprint && e.profile === PROFILE,
    );
    $("enrollment-state").textContent =
      owned.map((e) => `${e.id}: ${e.status}`).join(" · ") ||
      "No enrollment bound to this holder key.";
    $("collect").disabled =
      !holder || !trustReady || !owned.some((e) => e.status === "approved");
  } catch {
    me = null;
    csrf = null;
    $("login-form").hidden = false;
    $("account-summary").hidden = true;
    $("enroll").disabled = true;
    $("collect").disabled = true;
  }
  await renderCredentials();
  renderEnrollmentFeedback();
  if (!collectionSubmitting) {
    if (collectableEnrollment())
      showCollectionFeedback("You're approved. Save your credential on this phone to continue.");
    else if (hasSavedCredential())
      showCollectionFeedback("Saved here. Ready to review sign-in requests; each service checks current status when you use it.");
    else if (holderEnrollments().some(e => e.status === "pending"))
      showCollectionFeedback("Waiting for operator approval. This page checks automatically while it is open.");
  }
  syncButtons();
}
async function requireTrust() {
  if (!holder || !(await refreshTrust()))
    throw new Error(
      "Import and pin the owner-provided public trust anchor before strict operations",
    );
}

$("anchor-file").addEventListener("change", () =>
  busy($("pin-anchor"), async () => {
    const file = $("anchor-file").files[0];
    if (!file) return;
    if (file.size > 20000) throw new Error("Public anchor file is too large");
    const anchor = publicAnchor(JSON.parse(await file.text()));
    $("anchor-json").value = JSON.stringify(anchor, null, 2);
    $("anchor-preview").textContent =
      "Imported anchor fingerprint: " + (await calculateJwkThumbprint(anchor));
  }),
);
$("anchor-json").addEventListener("change", async () => {
  try {
    $("anchor-preview").textContent =
      "Candidate fingerprint: " +
      (await calculateJwkThumbprint(
        publicAnchor(JSON.parse($("anchor-json").value)),
      ));
  } catch (e) {
    $("anchor-preview").textContent = e.message;
  }
  syncButtons();
});
$("anchor-fingerprint").addEventListener("input", syncButtons);
$("anchor-confirm").addEventListener("change", syncButtons);
$("retry-trust").addEventListener("click", () => busy($("retry-trust"), refresh));
// Keep connection recovery available even when a previously pinned setup form is hidden.
$("setup-card").append($("retry-trust"));
$("manage-wallet").addEventListener("click", () => {
  managing = !managing;
  syncButtons();
  if (managing) focusTask(me ? $("enrollment-card") : $("account-card"));
});
$("open-request-entry").addEventListener("click", () => {
  presentationMode = true;
  presentationState = "idle";
  $("request-entry").open = true;
  syncButtons();
  focusTask($("presentation-card"));
});
$("back-to-wallet").addEventListener("click", () => {
  request = null;
  pendingRequestUri = null;
  clearInterval(requestTimer);
  $("consent").hidden = true;
  $("consent-checkbox").checked = false;
  presentationMode = false;
  presentationState = "idle";
  syncButtons();
  focusTask($("credential-card"));
});
$("trust-form").addEventListener("submit", (e) => {
  e.preventDefault();
  busy($("pin-anchor"), async () => {
    if (!holder || !db) throw new Error("Native PQ support is required first");
    const anchor = publicAnchor(JSON.parse($("anchor-json").value));
    if ((await calculateJwkThumbprint(anchor)) !== $("anchor-fingerprint").value.trim())
      throw new Error(
        "The fingerprint does not match the imported public key. Scan the owner's setup QR or copy the exact fingerprint from the owner.",
      );
    if (!$("anchor-confirm").checked)
      throw new Error("Confirm that you received this setup QR or public key and fingerprint directly from the owner.");
    const existing = await saved("trust-anchor:" + config.deploymentId);
    if (
      existing &&
      (await calculateJwkThumbprint(existing)) !==
        (await calculateJwkThumbprint(anchor))
    )
      throw new Error(
        "Existing pinned anchor cannot be replaced through an account or ordinary UI. Follow owner recovery procedures.",
      );
    await save("trust-anchor:" + config.deploymentId, anchor);
    await refresh();
    if (trustReady) {
      $("setup-status").hidden = false;
      $("setup-status").textContent = visitorTicket ? "Setup complete. Getting your demo token…" : "Setup complete. Sign in to continue.";
      notice("");
      visitorConfirmed = true;
      await runVisitor();
    }
  });
});
$("login-form").addEventListener("submit", (e) => {
  e.preventDefault();
  busy($("login"), async () => {
    await api(config.issuer + "/api/login", {
      method: "POST",
      body: {
        email: $("wallet-email").value,
        password: $("wallet-password").value,
      },
    });
    $("wallet-password").value = "";
    await refresh();
    notice("");
  });
});
$("refresh").addEventListener("click", () => busy($("refresh"), refresh));
$("enroll").addEventListener("click", () =>
  busy($("enroll"), async () => {
    if (enrollmentSubmitting || holderEnrollments().some(e => e.status === "pending")) return;
    enrollmentSubmitting = true;
    syncButtons();
    showEnrollmentFeedback("Sending your approval request…");
    $("enrollment-feedback").scrollIntoView({block:"nearest", behavior:"smooth"});
    try {
    await requireTrust();
    if (!me) throw new Error("Sign in first");
    const name = $("holder-name").value.trim();
    if (!name)
      throw new Error("Enter the display name you want the operator to review");
    const e = await api(config.issuer + "/api/enroll", {
      method: "POST",
      csrf,
      body: {
        kind: "human",
        profile: PROFILE,
        publicKey: holder.publicJwk,
        claims: { displayName: name },
        scopes: ["human:demo"],
      },
    });
    notice(
      `Enrollment ${e.id} submitted. The operator must review and approve this exact holder key before issuance.`,
    );
    showEnrollmentFeedback("Request received — waiting for operator approval. You do not need to submit again. Tap Refresh to check.");
    await refresh();
    } catch (e) {
      showEnrollmentFeedback("Request could not be confirmed: " + e.message + ". Tap Refresh to check before trying again.", true);
      throw e;
    } finally {
      enrollmentSubmitting = false;
      syncButtons();
    }
  }),
);
async function collectCredential() {
    if (collectionSubmitting || !collectableEnrollment()) return;
    collectionSubmitting = true;
    syncButtons();
    showCollectionFeedback("Collecting your credential…");
    $("collection-feedback").scrollIntoView({block:"nearest", behavior:"smooth"});
    try {
    await requireTrust();
    await refresh();
    const e = collectableEnrollment();
    if (!e) throw new Error("No approved enrollment for this holder key");
    const offer = await api(
      config.issuer + "/api/offer/" + encodeURIComponent(e.id),
      { method: "POST", csrf, body: {} },
    );
    const proof = await signed(
      {
        iss: holder.thumbprint,
        aud: config.issuer,
        iat: seconds(),
        nonce: offer.nonce,
      },
      "openid4vci-proof+jwt",
      true,
    );
    try {
      await verifySigned(proof, e.publicKey, "openid4vci-proof+jwt", holder.thumbprint);
    } catch {
      throw new Error("This browser's proof does not match the approved phone key (local_proof_signature). Keep the same browser/profile and contact the operator; your key has not been replaced.");
    }
    const result = await api(config.issuer + "/credential", {
      method: "POST",
      headers: { authorization: "Bearer " + offer.accessToken },
      body: {
        credential_configuration_id:
          e.credentialType === VISITOR_TYPE
            ? VISITOR_CONFIGURATION
            : config.credentialConfigurationId || "approved-human-pq",
        proofs: { jwt: [proof] },
      },
    });
    const credential = result.credentials?.[0]?.credential || result.credential;
    if (typeof credential !== "string")
      throw new Error("Issuer did not return a supported credential");
    await verifyCredential(credential, e);
    await save("credential", credential);
    await refresh();
    showCollectionFeedback("Credential saved on this phone. You're ready to scan sign-in QRs.");
    notice("");
    } catch (e) {
      showCollectionFeedback("Could not collect credential: " + e.message, true);
      throw e;
    } finally {
      collectionSubmitting = false;
      syncButtons();
    }
}
$("collect").addEventListener("click", () => busy($("collect"), collectCredential));
$("visitor-go").addEventListener("click", () => busy($("visitor-go"), async () => { visitorConfirmed = true; await runVisitor(); }));
$("demo-action").addEventListener("click", () => busy($("demo-action"), async () => {
  const kind = $("demo-action").dataset.kind;
  if (kind === "restart") { location.assign(config.issuer + "/try"); return; }
  if (kind === "stop") { stopScan(); return; }
  if (kind === "scan") { await startScan(); return; }
  if (kind !== "get") return;
  // This tap is the person's confirmation that they started the demo themselves; the wording
  // beside the button says so. Trusting the issuer named by the link is the same step as before.
  demoStarting = true;
  syncButtons();
  if (trustReady) {
    try { visitorConfirmed = true; await runVisitor(); } finally { demoStarting = false; }
    return;
  }
  $("anchor-confirm").checked = true;
  syncButtons();
  if ($("pin-anchor").disabled) {
    demoStarting = false;
    throw new Error("This demo link is incomplete. Start again on did.org.nz/try.");
  }
  $("trust-form").requestSubmit();
}));
// Demonstration visitor: a one-time ticket from did.org.nz stands in for an account sign-in, and
// the issuer's standing signed policy stands in for an operator's approval. The key is made and
// kept here exactly as for any other credential.
let visitorRunning = false, visitorConfirmed = false, demoRefused = false;
const DEMO_NEEDS_EMPTY_WALLET = "The demo needs an unused wallet, and this browser's wallet is already in use, so nothing was changed. Open the demo link in a private window or another browser.";
async function runVisitor() {
  if (!visitorTicket || !holder || !trustReady || visitorRunning) return;
  // Only after the person tapped for it in this page: a link alone never starts anything.
  if (!visitorConfirmed) return;
  const ticket = visitorTicket;
  visitorTicket = null;
  $("visitor-go").hidden = true;
  if (hasSavedCredential() || (me && !me.account?.visitor)) {
    notice(DEMO_NEEDS_EMPTY_WALLET, true);
    return;
  }
  visitorRunning = true;
  try {
    notice("Setting up your demo token…");
    await save("demo-wallet", true);
    await api(config.issuer + "/api/visitor/claim", { method: "POST", body: { ticket } });
    await refresh();
    if (!me?.account?.visitor) throw new Error("The demo account could not be opened. Start again on did.org.nz.");
    await api(config.issuer + "/api/enroll", {
      method: "POST",
      csrf,
      body: { kind: "human", profile: PROFILE, publicKey: holder.publicJwk },
    });
    await refresh();
    await collectCredential();
    notice("");
    showCollectionFeedback("Demo token saved in this wallet as " + (me?.account?.displayName || "your demo account") + ". Now go to the page you want to unlock and scan its QR with this phone.");
  } catch (e) {
    notice("The demo token could not be collected: " + e.message + " Start again on did.org.nz.", true);
  } finally {
    visitorRunning = false;
    syncButtons();
  }
}
function pinnedRequestUri(value) {
  const u = new URL(value),
    rp = new URL(config.rp);
  if (
    u.origin !== rp.origin ||
    u.username ||
    u.password ||
    u.hash ||
    u.search ||
    !/^\/request\/[A-Za-z0-9_-]+$/.test(u.pathname)
  )
    throw new Error(
      "This request URL is not an explicitly configured verifier endpoint",
    );
  return u.href;
}
async function inspect() {
  if (presentationState === "loading") return;
  if (presentationSubmitting) throw new Error("Wait for the current share to finish.");
  request = null;
  clearInterval(requestTimer);
  $("consent").hidden = true;
  $("consent-checkbox").checked = false;
  $("present").disabled = true;
  $("request-details").replaceChildren();
  presentationMode = true;
  presentationState = "loading";
  showPresentationFeedback("Checking the sign-in request… Nothing has been shared.", false, true);
  syncButtons();
  focusTask($("presentation-card"));
  await requireTrust();
  const uri = pinnedRequestUri($("request-uri").value);
  const response = await fetch(uri, {
    redirect: "error",
    credentials: "omit",
    cache: "no-store",
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) {
    let code;
    try { code = (await response.json()).errorCode; } catch {}
    const states = {request_used:"used",request_expired:"expired",request_unknown:"unknown"};
    if (states[code]) {
      presentationState = states[code];
      const text = {
        used:"This QR has already been used. Check the computer that created it, or create a fresh QR to sign in again. Your saved credential is still here.",
        expired:"This QR has expired. Create a fresh QR on your computer, then scan it with this phone.",
        unknown:"This sign-in request is no longer available. Create a fresh QR on your computer.",
      };
      showPresentationFeedback(text[presentationState], false, true);
      syncButtons();
      focusTask($("presentation-card"));
      return;
    }
    throw new Error("The sign-in request could not be loaded. Check your connection and create a fresh QR on your computer.");
  }
  let token = await response.text();
  if (token.length > 100000) throw new Error("Request object is too large");
  try {
    const data = JSON.parse(token);
    if (typeof data === "string") token = data;
    else if (data.request) token = data.request;
    else if (data.jwt) token = data.jwt;
  } catch {}
  const checked = await verifySigned(
    token,
    config.verifierKey,
    "oauth-authz-req+jwt",
  );
  const t = seconds();
  if (
    checked.client_id !== config.verifierClientId ||
    checked.response_uri !== config.rp + "/response" ||
    checked.response_type !== "vp_token" ||
    checked.response_mode !== "direct_post" ||
    !checked.nonce ||
    !checked.state ||
    !Number.isSafeInteger(checked.exp) ||
    // This phone's clock and the server's are rarely equal to the second; allow 30 seconds either way.
    checked.exp <= t - CLOCK_SKEW ||
    checked.exp > t + 120 + CLOCK_SKEW ||
    checked.iat > t + CLOCK_SKEW
  )
    throw new Error(
      "Request fails verifier, destination, binding or expiry policy",
    );
  const credential = await saved("credential");
  if (!credential)
    throw new Error("Save your approved credential on this phone before sharing.");
  request = checked;
  presentationState = "review";
  $("consent").hidden = false;
  $("consent-checkbox").checked = false;
  $("present").disabled = true;
  $("request-details").replaceChildren();
  const c = decodeJwt(credential), vc = c.vc || c, isVisitorToken = (vc.type || []).includes(VISITOR_TYPE);
  details($("request-details"), [["Service", request.client_id], ["Action", "Sign in"], ["Name", vc.credentialSubject?.displayName || (isVisitorToken ? "Demo visitor" : "Approved person")], ["Issuer", c.iss || vc.issuer]]);
  const disclosure = el("details");
  disclosure.append(el("summary", "Everything shared with this service"), el("p", (isVisitorToken ? "Your complete demo token" : "Your complete approved credential") + " and a proof that you control it are shared. Your private key stays here."));
  details(disclosure, [["Credential", vc], ["Request expires", timestamp(request.exp)], ["Response destination", request.response_uri]]);
  $("request-details").append(disclosure);
  $("request-entry").open = false;
  $("presentation-feedback").hidden = true;
  notice("");
  const updateCountdown = () => {
    if (!request || presentationState !== "review") { clearInterval(requestTimer); return; }
    const remaining = request.exp - seconds();
    $("request-countdown").textContent = `Time to respond: ${Math.max(0, remaining)} seconds`;
    if (remaining <= 0 && !presentationSubmitting) {
      request = null;
      $("consent").hidden = true;
      $("consent-checkbox").checked = false;
      presentationState = "expired";
      showPresentationFeedback("This QR has expired. Create a fresh QR on your computer, then scan it.", false, true);
      syncButtons();
      clearInterval(requestTimer);
    }
  };
  updateCountdown();
  requestTimer = setInterval(updateCountdown, 1000);
  syncButtons();
  focusTask($("presentation-card"));
}
$("request-form").addEventListener("submit", (e) => {
  e.preventDefault();
  busy($("inspect"), inspect);
});
$("consent-checkbox").addEventListener("change", syncButtons);
$("decline").addEventListener("click", () => {
  if (presentationSubmitting) return;
  request = null;
  clearInterval(requestTimer);
  $("consent").hidden = true;
  $("consent-checkbox").checked = false;
  presentationState = "cancelled";
  showPresentationFeedback("Sharing cancelled. Nothing was sent.", false, true);
  syncButtons();
  focusTask($("presentation-card"));
});
$("present").addEventListener("click", () =>
  busy($("present"), async () => {
    if (presentationSubmitting) return;
    if (!request || !$("consent-checkbox").checked)
      throw new Error("Explicit consent is required");
    presentationSubmitting = true;
    syncButtons();
    showPresentationFeedback("Sharing securely… Keep this page open.", false, true);
    try {
    await requireTrust();
    if (request.exp <= seconds())
      throw new Error("This request has expired; start a new request");
    const credential = await saved("credential"),
      c = decodeJwt(credential),
      vc = c.vc || c;
    const vp = await signed(
      {
        iss: holder.thumbprint,
        aud: request.client_id,
        nonce: request.nonce,
        iat: seconds(),
        exp: Math.min(seconds() + 90, request.exp),
        vp: {
          "@context": ["https://www.w3.org/ns/credentials/v2"],
          type: ["VerifiablePresentation"],
          holder: c.sub || vc.credentialSubject?.id,
          verifiableCredential: [credential],
        },
      },
      "vp+jwt",
    );
    const accepted = await api(config.rp + "/response", {
      method: "POST",
      body: { state: request.state, vp_token: { identity: [vp] } },
    });
    const confirm = accepted?.confirmation;
    const confirmCode = confirm && /^[0-9]{6}$/.test(confirm.code) && typeof confirm.application === "string" ? confirm : null;
    lastCode = confirmCode;
    request = null;
    clearInterval(requestTimer);
    $("consent").hidden = true;
    $("consent-checkbox").checked = false;
    presentationState = "sent";
    showPresentationFeedback(confirmCode
      ? "Code: " + confirmCode.code.slice(0, 3) + " " + confirmCode.code.slice(3) + ". Signing in to: \u201c" + confirmCode.application.replace(/[^\p{L}\p{N} ._-]/gu, "?").slice(0, 80) + "\u201d. Type this code on the screen where YOU started signing in. Never tell it to anyone or type it anywhere else. If you did not start this, ignore it."
      : confirm
        ? "The sign-in was sent but no usable code came back. Create a new QR and try again."
        : "Sign-in accepted. Return to the computer tab that created this QR and choose Continue to protected page. Your credential stays saved on this phone.");
    notice("");
    syncButtons();
    focusTask($("presentation-card"));
    } catch (e) {
      request = null;
      clearInterval(requestTimer);
      $("consent").hidden = true;
      $("consent-checkbox").checked = false;
      throw e;
    } finally { presentationSubmitting = false; syncButtons(); }
  }),
);

// Capture and remove setup material from the address before any network awaits.
const arrivedWith = new URLSearchParams(location.hash.slice(1));
let visitorTicket = /^[A-Za-z0-9_-]{43}$/.test(arrivedWith.get("visitor") || "") ? arrivedWith.get("visitor") : null;
arrivedWith.delete("visitor");
const ownerSetupFragment = arrivedWith.has("setup") ? "#" + arrivedWith.toString() : null;
if (ownerSetupFragment || visitorTicket) history.replaceState(null, "", location.pathname + location.search);
// A second setup or demo link opened in this same tab changes only the fragment, which does not
// load the page again. Start afresh so it is handled, and removed from the address, like the first.
addEventListener("hashchange", () => {
  const next = new URLSearchParams(location.hash.slice(1));
  if (next.has("setup") || next.has("visitor")) location.reload();
});
if (pendingRequestUri) {
  presentationMode = true;
  history.replaceState(null, "", location.pathname);
}
let backgroundRefreshInProgress = false;
setInterval(async () => {
  if (document.visibilityState !== "visible" || !me || !trustReady ||
      enrollmentSubmitting || collectionSubmitting || presentationSubmitting ||
      (presentationMode && hasSavedCredential()) || backgroundRefreshInProgress ||
      !holderEnrollments().some(e => e.status === "pending")) return;
  backgroundRefreshInProgress = true;
  try { await refresh(); } catch { /* Refresh reports failures; keep the current key and approval. */ }
  finally { backgroundRefreshInProgress = false; }
}, 10000);
try {
  config = await getConfig();
  if (typeof config.deploymentId !== "string")
    throw new Error("Deployment identity is missing");
  $("create-account").href = config.issuer + "/?from=wallet";
  // Configuration public keys are deliberately ignored. Keys must come from a verified signed trust bundle.
  delete config.issuerKey;
  delete config.verifierKey;
  try {
    await initHolder();
  } catch (e) {
    holder = null;
    $("capability").textContent =
      `Unsupported PQ client: ${e.message}. This wallet cannot enroll, issue or present strict credentials here. There is no classical fallback. Use a browser with native ML-DSA-87 support or the documented machine CLI.`;
    $("capability").classList.add("error");
  }
  browserChecked = true;
  await refresh();
  if (visitorTicket) {
    // A demo link is honoured only by a wallet that was empty when this page opened, or one that
    // has only ever been a demo wallet. Anything else (a pinned issuer, any stored credential,
    // a signed-in account) is somebody's real wallet, and a link must not touch it.
    const pinnedBefore = !!(db && await saved("trust-anchor:" + config.deploymentId));
    const storedBefore = !!(db && await saved("credential"));
    const demoWallet = !!(db && await saved("demo-wallet"));
    let heldDemoToken = false;
    if (demoWallet && hasSavedCredential() && (!me || me.account?.visitor)) {
      try { const held = decodeJwt(await saved("credential")); heldDemoToken = ((held.vc || held).type || []).includes(VISITOR_TYPE); } catch { /* not a demo token */ }
    }
    if (!holder) {
      visitorTicket = null;
      demoUnsupported = true;
    } else if (heldDemoToken) {
      // Someone pressing Try it again on a phone that already has a working demo token: keep it and
      // carry on from there. The new ticket is left unclaimed and its empty account is removed later.
      visitorTicket = null;
      demoReused = true;
    } else if ((me && !me.account?.visitor) || hasSavedCredential() || (!demoWallet && (pinnedBefore || storedBefore))) {
      visitorTicket = null;
      demoRefused = true;
      notice(DEMO_NEEDS_EMPTY_WALLET, true);
    } else if (pinnedBefore) {
      $("visitor-go").hidden = false;
    }
  }
  if (ownerSetupFragment) {
    const setup = parseOwnerSetup(ownerSetupFragment, config);
    const anchor = await loadOwnerSetup(setup, config);
    const existing = db && await saved("trust-anchor:" + config.deploymentId);
    if (existing && await calculateJwkThumbprint(existing) !== setup.fingerprint)
      throw new Error("This wallet already trusts a different owner key. A setup QR cannot replace it; follow owner recovery procedures.");
    if (existing && trustReady) {
      $("setup-status").hidden = false;
      $("setup-status").textContent = "This issuer is already set up in this browser.";
      if (!demoRefused) notice("");
    } else {
    $("trust-form").hidden = false;
    $("anchor-json").value = JSON.stringify(anchor, null, 2);
    $("anchor-fingerprint").value = setup.fingerprint;
    $("anchor-preview").textContent = "Owner setup fingerprint: " + setup.fingerprint;
    $("anchor-confirm").checked = false;
    if (visitorTicket) $("anchor-confirm").parentNode.lastChild.textContent = "I started this demo myself on did.org.nz and want this browser to trust that site's issuer.";
    $("manual-trust").open = false;
    $("setup-status").hidden = false;
    $("setup-status").textContent = visitorTicket
      ? "This demo link names the issuer below, and this wallet will trust it on the strength of the link alone. Only continue if you started this yourself on did.org.nz. Tick the box, then tap Finish setup to get your demo token."
      : "Setup QR checked. Confirm that it came directly from your issuer, then tap Finish setup.";
    notice("");
    $("anchor-confirm").focus({preventScroll:true});
    focusTask($("setup-card"));
    }
  }
  // Guided demo: a demo link this wallet accepted, or a wallet that has only ever been a demo wallet.
  demoMode = !!holder && !demoRefused && (!!visitorTicket ||
    (!!(db && await saved("demo-wallet")) && (!me || !!me.account?.visitor)));
  syncButtons();
  await runVisitor();
  await resumeIncomingRequest();
} catch (e) {
  notice(e.message, true);
  if (ownerSetupFragment) {
    $("setup-status").hidden = false;
    notice(e.message, true, "setup-status");
  }
  syncButtons();
}
