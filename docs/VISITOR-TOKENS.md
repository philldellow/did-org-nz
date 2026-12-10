# Demonstration visitor tokens (phase 2)

Owner request, 10 December 2026: a walk-up demonstration. A visitor presses a button on did.org.nz, scans a QR code, gets a token in a wallet on their phone, then uses it to unlock a hidden page on dellow.nz. Accounts are made on the spot with generated names.

Status: OPEN on the live site since 10 December 2026 20:12 NZDT; first attended phone run passed at 22:08 NZDT on 0.6.5 (Edge on Android, private tab, second QR read by the wallet's own scanner; relying-party audit shows presentation-accepted, oidc-login and oidc-consent for dellow-hidden-page). The owner's signed policy allows 24-hour tokens, 200 accounts a day and 2,000 in total, and expires 9 January 2027. Not tested: Chrome on a phone, a second phone, iPhone.

## What changed in the accepted rules, and what did not

SPEC.md says human credentials need administrator approval before issuance, and that strict issuance needs an owner-controlled post-quantum signature over the approved claims "or explicitly bounded issuance policy". Visitor tokens use the second form:

- A visitor token is a new credential type, `DemoVisitor`, with one scope, `visitor:demo`. Its assurance text says nobody vouched for the person. It is never an `ApprovedPerson` and is refused wherever one is required. No existing credential, scope or check was loosened.
- Nothing is issued unless a **visitor policy** signed by the owner anchor (ML-DSA-87, the same operator key and review-then-sign procedure as every other authority change) is installed. The policy fixes the type, scope, assurance text, token lifetime (at most 7 days), how many accounts per day and in total, and its own expiry (at most 90 days).
- The issuer checks the policy against the current owner anchor on every account creation, admission and issue. Removed, expired, signed by a retired anchor, or replaced by an older one: no issue. The relying party checks the same published policy against the anchor it has pinned itself before accepting any visitor token, so withdrawing the policy also ends acceptance.
- Operator approval of people and machines is unchanged. An operator can revoke a visitor token and can do nothing else to one.

## Flow

1. `POST /api/visitor/start` on the issuer (the "Try it" page, `/try`) makes an account named like `OtterPaintsNewLanterns#47` (no password, cannot be signed in to, never an administrator) and returns a QR code. The QR is a link to the browser wallet at `/visitor` carrying a one-time ticket (10 minutes) and the owner-anchor fingerprint.
2. The phone opens the wallet page. The person confirms setup once (a wallet that has only ever been a demo wallet taps "Get a new demo token" instead). A wallet that is already in use for anything else ignores the link and changes nothing. The wallet claims the ticket (single use; it is a bearer secret, so whoever scans the QR first gets the account), which signs that browser in as the visitor account, makes its own ML-DSA-87 key, asks for enrolment, and collects the token through the normal holder-proof issuance. What is issued is fixed by the policy, not by the request.
3. An application registered by the operator with `scripts/oidc.mjs client-add --credential visitor` signs people in through the OpenID Connect provider with a visitor token instead of an approved-person credential. Which kind a sign-in asks for comes from the application's registration; the browser cannot choose it. The wallet review, the six-digit confirmation code and consent are the same as for people.
4. Someone signed in with a visitor token does not exist for an application that needs an approved person, even in the same browser session.

## Operating it

In the one-off operator context (data directory mounted read-write, operator key available):

    node scripts/operator.mjs visitor-policy --out policy.json [--validity 86400] [--per-day 200] [--total 2000] [--days 30]
    node scripts/operator.mjs review --in policy.json
    node scripts/operator.mjs sign --in policy.json --out policy.jws --confirm-digest <digest printed by review>
    node scripts/operator.mjs visitor-policy-install --in policy.jws
    node scripts/operator.mjs visitor-policy-show
    node scripts/operator.mjs visitor-policy-remove        # closes the demonstration (see "Withdrawal" below)

Sign within ten minutes of preparing. The issuer reads the file on each use; no restart. `DEMO_UNLOCK_URL` on the issuer sets where the "Try it" page sends people for step 2; unset, the page says the hidden page is not open yet.

## Counts for the owner (from 0.6.2)

Each service keeps per-day counters (UTC days; numbers only, no names, keys or addresses) in its store under `demo-stat` and mirrors them within five seconds to `.state/public/demo-stats.json` (issuer) and `.state/public-verifier/demo-stats.json` (relying party). They are kept after the accounts they count are deleted. `pwsh -File scripts/demo-stats.ps1` prints both as one table.

- Steps: `started` (button pressed), `claimed` (a phone opened the wallet), `enrolled` (the wallet made its key), `issued` (token saved); then at the relying party `unlockRequested` (unlock QR shown), `walletApproved`, `unlocked` (code typed, application signed in).
- Throttles and refusals: `refusedNetworkLimit` (20 an hour per network), `refusedDailyAllowance`, `refusedTotalAllowance` (the signed policy), `busyRefusals` (the general per-address limiter, any route), `refusedClosed` (no valid policy), `ticketRejected`, `refusedRealAccount`, `refusedKnownKey`, `wrongCode`, `abandonedRemoved`.
- Not counted: anything the wallet decides on the phone without calling the server (an in-use wallet ignoring a demo link, an unsupported browser), and what happens on dellow.nz after the sign-in returns.

## Limits and what is not claimed

- **Trust on first use.** The setup fingerprint in the demo QR comes from this website. A visitor's wallet therefore trusts what the site told it. An approved person's wallet is meant to get the fingerprint from the owner by another route.
- **Signatures and encryption: what can be said.** Tokens and proofs are signed with ML-DSA-87. Encryption is in transit only: measured on 10 December 2026 with OpenSSL 3.5.9 from this host, did.org.nz, wallet.did.org.nz, verify.did.org.nz and dellow.nz each negotiated TLS 1.3 with the hybrid post-quantum group X25519MLKEM768 (ML-KEM-768). That is Cloudflare's edge, and it applies to a visitor whose browser offers the group. The tunnel from Cloudflare to this host lists X25519MLKEM768 first in its curve preferences (tunnel log); it is preferred, not enforced (`--post-quantum` would enforce it and needs a tunnel restart). So "post-quantum encryption in transit" is accurate. Not true, and not to be claimed: that the TLS certificates are post-quantum (they are classical), that Cloudflare cannot read the traffic (it terminates TLS), or that tokens, proofs or stored data are encrypted with post-quantum algorithms (they are not encrypted at the application layer at all). Encrypting the wallet's response to the relying party with ML-KEM would be new work.
- **Browser wallet only.** The demo uses the browser wallet, which is a development wallet with no unlock of its own (README, first paragraph). The native Android app (release 10) does not know the `DemoVisitor` type; a release that does has not been built. The `/visitor` address is deliberately one the app does not claim, so the QR opens a browser even on a phone that has the app.
- **Own wallets.** Not supported in this demo. No independent wallet tested here signs with ML-DSA; the classical compatibility profile is a separate stack that is not deployed publicly and has been run with one API-based wallet only.
- **Accounts are kept.** Visitor accounts are not deleted (owner: "I don't see the harm in leaving them there"). They hold a generated name and a public key, nothing personal. The policy's total limit bounds how many can exist; raising it needs a new signed policy.
- **Abuse.** Twenty accounts an hour per network (an IPv6 /64 counts as one), the policy's daily and total limits (the day is a UTC day), and the existing request limits. Policy bounds are at most 1,000 a day and 5,000 in total. Accounts with no token an hour after they were made are deleted and stop counting, and the totals are counted per signed policy, so a new policy is a new allowance. There is no CAPTCHA. Someone with a few dozen addresses can still keep the demo closed for as long as they keep at it; nothing else is affected. A Cloudflare rate-limiting rule or Turnstile on the button is the next step if that happens.
- **Withdrawal.** Removing the policy file stops issuing at once and the relying party refuses visitor tokens from its next check. That holds against an honest issuer host. The relying party learns of the policy from the issuer service, so an issuer process under someone else's control could keep serving an old, unexpired signed policy; it has no operator key and cannot make a new one. The owner's stop that does not depend on the issuer host is the trust-bundle key operation that marks the issuer key compromised. Putting any policy back lets tokens issued under THAT policy work again until they expire; a different policy does not revive them.
- **One sign-in at a time.** A new sign-in with a visitor token ends the earlier sessions, grants and tokens of that same visitor.
- **Rollback.** Issuer and relying party each remember the newest policy issue time they have seen and refuse an older one. That memory lives in their databases; restoring an old database restores an old floor.

## Adversarial review (10 December 2026)

Three independent read-only reviewers (issuer and operator tooling; relying party and provider; wallet and public pages) were asked to break commit 2474ef6. None found a way to get more than one visitor token, an approved credential, a token without a valid owner-signed policy, or a visitor into a person application. Nothing was rated critical or high. Fixed before deployment:

- A demo link opened in an existing real wallet with no current credential swapped that browser's issuer session and enrolled the person's real key under a demo account, without a tap. Now: the wallet ignores a demo link unless it was empty when the page opened or has only ever been a demo wallet, and always needs a tap; the issuer refuses a claim from a browser signed in to a real account; a wallet key known to a real account cannot be enrolled as a visitor, nor the reverse; revoking a visitor token revokes only that token.
- Limits counted every button press for ever. Now as under "Abuse" above.
- Whole-table reads on common requests, with the row count set by anonymous visitors. Lookups by owner now use indexed queries; the policy bounds were lowered; the operator queue leaves visitors out unless asked (`?visitors=1`).
- Visitor traffic pushed operator decisions out of the 1,000-event audit log. Anonymous events and authority events now have separate budgets.
- The relying party did not tie a token to the policy. It now requires the token's approval record, assurance text, single scope and lifetime to match the current policy.
- An approved person with a provider session was signed in to a visitor application without a wallet step. Each kind of application now accepts only its own kind.
- A failure to fetch the policy was treated as a refusal (sign-out). Only "no policy" or a failed check is; an outage is a retryable error.
- Unbounded sessions and grants for one visitor token; two people collecting at once could collide on a status-list entry; `visitor-policy-install` wrote through a predictable temporary name; raw direction-control characters in source; account names could end in "@" plus digits or in an unfortunate number. All changed.
- Public wording that was untrue for the demo flow (every credential approved by a person; fingerprint or PIN; "shows who is asking"; "Demo QR checked"; "in about a minute"; which browsers work) was corrected.

Known and left as documented limits: withdrawal against a dishonest issuer host (above); the policy's trust-version binding is checked when it is signed, not on each use; the QR is a bearer secret; a token issued but not saved because the page closed at that instant is lost (start again); the in-memory request limiter refuses everyone when it holds more than 10,000 addresses in one minute (existing behaviour).

## Clock allowance (0.6.3)

The first attended run failed because phone and server clocks were compared with no allowance and the server's clock was 3.9 seconds slow. From 0.6.3 the relying party allows 30 seconds either way on the times in a holder-signed presentation, and the browser wallet allows the same on the sign-in request, the trust bundle and a freshly issued token. Nothing else is loosened: a presentation is still bound to a one-use request by its nonce. The server PC's clock must still be kept in sync.

## Evidence (10 December 2026)

- `tests/visitor.test.mjs`, 2 tests, real issuer and relying-party handlers with synthetic keys: closed without a policy; forged, foreign-deployment, expired and rolled-back policies refused; operator review bounds; ticket single use and origin; request cannot choose type or scope; one key and one token per account; daily limit; replaced policy stops a pending issue; operator revocation; visitor token refused for a person application, the approved-person demo page and a browser-chosen kind; person credential refused for a visitor application; no silent sign-in across kinds; withdrawal ends userinfo and refresh for visitors only.
- Full suite 60/60 inside image 0.6.0 (`sha256:42c059d437a229cdf73aad37769d5f2f16c35352b0a6175b1d6bd78e5bd9eab1`), including the review fixes listed above.
- `research/browser-wallet/visitor.mjs` in headless Edge against the real issuer and wallet server on loopback behind a throwaway TLS listener: 6/6 after the review fixes (adds: a wallet set up for a real account ignores a demo link), `evidence/browser-visitor-flow.json`.
- Not done: any issuing on the live site (it is closed), any run on a phone or through a phone camera; a re-review of the fixes by someone other than their author; the provider sign-in with a visitor token in a real browser; an independent review of this change; the "Try it" page driven in a browser (seen only as a static render).
