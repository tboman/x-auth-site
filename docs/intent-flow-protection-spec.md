# X-Auth Intent Flow Protection — draft spec

**Status:** draft v0.1 (2026-12-10) · **Owner:** XentraNET
**Companions:** [`intent-flow-openapi.yaml`](intent-flow-openapi.yaml) (OpenAPI 3.1, Redocly-lint clean) · [`intent-flow-sdk.d.ts`](intent-flow-sdk.d.ts) (server + browser SDK types)
**Supersedes the positioning of:** [`step-up-gate-api-spec.md`](step-up-gate-api-spec.md). The gate is not thrown away. It becomes the *last stage* of an intent flow, and `POST /v1/gate` stays as a one-shot intent (§9).

> **One-line pitch:** **"What was approved is exactly what executes, and we watched how it was built."**
> X-Auth holds a sensitive action (a payment, a payee change, an agent's plan) in temporary encrypted storage while it is drafted. It scores risk throughout the build, freezes ("seals") the final version, gets the right person to approve *that* version, and hands the app the sealed payload to execute. Then it purges the payload.

---

## 0. Why reposition (gate → intent flow)

A step-up gate answers **who** is acting, at a single checkpoint. Most money-losing fraud today gets past that checkpoint:

| Threat | Why step-up alone misses it | What intent flow adds |
|---|---|---|
| **Social-engineering / APP fraud.** The real user is coached into paying a scammer. | The user passes the passkey check, because they *are* the user. | **Build-behaviour signals:** payee pasted and then changed, destination edited after the amount was set, a long idle gap followed by a rushed commit, a draft touched from a second device. |
| **Tampering between approve and execute** (man-in-the-browser, a modified client, a bug). | The grant binds to whatever params the client sends at gate time. A compromised client sends the attacker's version from the start. | X-Auth holds the authoritative draft. At consume time, **the app executes the payload X-Auth returns**, not the payload the client posted. |
| **Agent prompt injection that changes the plan mid-build.** | Step-up happens once. Edits made after the human reviewed are invisible. | Every edit is a version with an actor (`user` / `agent` / `staff`). Any edit after the seal **voids the approval**. |
| **Draft data sprawl.** Half-built payments sit in app databases, localStorage and logs. | Out of scope. | The draft lives in X-Auth's encrypted vault with a TTL. The app never has to persist it. The payload is purged after execution, and a hash-only receipt remains. |
| **Approving a moving target** (multi-party approval). | The approver approves "something". | Approvers see and sign the **sealed version hash**. A changed version needs a fresh approval. |

**Positioning shift:** from *"fraud check + re-auth in one API call"* (a checkpoint) to *"intent integrity from first keystroke to execution"* (a lifecycle). Step-up, passkeys and SMS become *methods inside* the product instead of the product.

> ⚠️ **Marketing gate.** Most of this is **unshipped** (see §11). Per the positioning council and the verify-claims rule, x-auth.com should not headline intent storage, build signals or consume-time payload integrity until the intent vault is live and proven with a design partner.

---

## 1. Design principles

1. **The sealed intent is the source of truth.** The app executes what X-Auth returns from `consume`, never what a client re-submits.
2. **Temporary by design.** Every draft has an idle TTL and an absolute TTL. Payloads are purged after execution, cancellation or expiry. Only a hash-chained receipt outlives them.
3. **Every edit is attributable.** Each change is a new immutable version: actor, source, time and the field paths changed.
4. **Approval binds to a version, not to an id.** An approval or grant references `intent_id` + `version` + `act` (the canonical hash). Any later edit voids it.
5. **Additive.** Login stays with Clerk, Auth0, Supabase or your own auth. Intent flow wraps individual sensitive actions.
6. **Degrade explicitly, never silently.** Holding the draft raises the runtime dependency on X-Auth (see §8). Every degraded path is flagged in the response and the receipt.

---

## 2. Concepts

| Term | Meaning |
|---|---|
| **Intent** | One sensitive action under construction: `payment.send`, `payee.add`, `user.email.change`, `agent.plan.execute`. It has a type (your taxonomy), a **payload**, and a lifecycle. |
| **Version** | An immutable snapshot of the payload. `v1` at creation, `+1` on every edit. Chained by `prev_hash`. |
| **Field policy** | A per-intent-type schema that marks each field `bind` (material: hashed into `act`), `display` (shown on the approval screen) and/or `sensitive` (redacted on read, never logged). |
| **Seal** | Freezes the current version, computes `act`, and runs the decision. Editing after the seal creates a new version and returns the intent to `drafting`. |
| **Decision** | `allow` · `challenge` (step-up the actor) · `approve` (needs another party) · `block`. |
| **Grant** | A short-lived, single-use, version-bound ES256 JWT. It proves the decision was satisfied for *this* sealed version. |
| **Consume** | Burns the grant and returns the sealed payload for execution. It is the only way to get the authoritative payload back. |
| **Receipt** | A signed, payload-free record of the hash chain, decisions, `acr`/`amr`, approvers and timestamps. It survives the purge. |

---

## 3. Lifecycle

```
            PATCH (new version)
           ┌───────────────┐
           ▼               │
 create → drafting ──seal──┴─→ sealed ──decision──┬─ allow ─────────────┐
           ▲                                      ├─ challenge → passed ┤
           │      edit after seal                 ├─ approve  → approved┤
           └──────────────────────────────────────┘                     ▼
                                                  └─ block → blocked   granted ──consume──→ consumed
 any non-terminal state ──TTL──→ expired          any non-terminal state ──cancel──→ cancelled
```

Terminal states: `consumed`, `blocked`, `expired`, `cancelled`. On entering a terminal state the payload is scheduled for purge (§5.3).

---

## 4. API

Base URLs, versioning header, `sk_`/`pk_` keys and `Idempotency-Key` are the same as the gate spec (§3 there).

### 4.0 Configure an intent type — `PUT /v1/intent-types/{type}`

This sets the field policy (`bind` / `display` / `sensitive` / `required` / `format` per field), the `display_template`, the `mode` (`enforce` | `advisory`), `min_acr`, the expr-lang `policy`, the `approval` rule (`approvers`, `required`, `allow_self`), the TTLs and `receipt_retention_days`. Each PUT increments `config_version`, and intents already in flight keep the version they were created under. Fields not declared are rejected (`field_not_in_policy`).

### 4.1 Create a draft — `POST /v1/intents`

```json
{
  "type": "payment.send",
  "user":    { "id": "usr_abc", "phone": "+15551234567" },
  "payload": { "amount": 4200, "currency": "USD" },
  "context": { "ip": "203.0.113.5", "user_agent": "…", "device_token": "dvc_1a2b…" },
  "options": { "idle_ttl": 1800, "absolute_ttl": 86400, "client_token": true }
}
```
```json
{
  "id": "int_Q7x…",
  "status": "drafting",
  "version": 1,
  "hash": "sha256-b64u:…",
  "expires_at": "2026-12-11T10:00:00Z",
  "client_token": "its_…"
}
```

- `client_token` (`its_…`) is an **intent-scoped** browser credential. It can read and patch *this* draft and nothing else, and it cannot seal or consume. With it, the browser autosaves the draft straight to X-Auth, so the app backend never stores the half-built payment.
- The payload is validated against the type's **field policy**. Fields not in the policy are rejected, not silently stored.

### 4.2 Edit — `PATCH /v1/intents/{id}`

A JSON Merge Patch (RFC 7396) with optimistic concurrency.

```http
PATCH /v1/intents/int_Q7x…
Authorization: Bearer its_…            (or sk_…, or an agent token, §10)
If-Match: "v3"
Content-Type: application/merge-patch+json

{ "destination": "acct_9f2", "reference": "Invoice 1182" }
```
```json
{ "id": "int_Q7x…", "status": "drafting", "version": 4, "hash": "…",
  "risk": { "score": 31, "level": "medium", "signals": ["new_payee"] } }
```

- `412 Precondition Failed` if `If-Match` is stale (two tabs, or an agent and a human editing at once).
- `risk` is returned only when `options.score_on_edit` is set. Scoring on every keystroke is wasteful, so by default risk runs at seal.
- The browser SDK attaches **build telemetry** (field focus/paste/typed, edit timing) to each patch. This feeds the build signals in §6. To carry it, the PATCH body may instead be the envelope `application/vnd.x-auth.intent-patch+json` = `{ "patch": {…}, "telemetry": {…} }`. The raw telemetry is reduced to signals and not stored.
- Editing a `sealed` or `granted` intent returns it to `drafting`, and the response lists what was voided (`voided.challenge_ids / approval_ids / grant_ids`). Terminal intents return `409 intent_terminal`.

### 4.3 Read — `GET /v1/intents/{id}` · `GET /v1/intents/{id}/versions`

- Returns the current version. `sensitive` fields are redacted (`"•••• 9f2"`) unless the caller uses `sk_` **and** passes `?reveal=fields`. Every reveal is recorded in the edit log.
- `/versions` returns the edit log: `version`, `prev_hash`, `hash`, `actor` (`user:usr_abc` / `agent:agt_…` / `staff:stf_…`), `source` (`browser` / `server` / `mcp`), `changed` (field paths only, never values), and `at`.

### 4.4 Seal — `POST /v1/intents/{id}/seal`

```json
{ "expected_version": 4,
  "options": { "allowed_methods": ["passkey", "sms_otp"], "return_url": "https://app.example.com/pay/confirm", "grant_ttl": 300 } }
```

This freezes v4, computes `act` and evaluates policy. The response shapes match the gate spec, plus `approve`:

```json
{ "decision": "allow", "version": 4, "act": "sha256-b64u:…", "grant": "eyJ…", "risk": { … } }
```
```json
{ "decision": "challenge", "version": 4, "challenge": { "id": "chl_…", "hosted_url": "https://step.x-auth.com/c/chl_…", … } }
```
```json
{ "decision": "approve", "version": 4,
  "approval": { "id": "apr_…", "required": 1, "approvers": ["role:finance_admin"],
                "hosted_url": "https://step.x-auth.com/a/apr_…", "expires_at": "…" } }
```
```json
{ "decision": "block", "version": 4, "risk": { "score": 96, … }, "reason": "risk_threshold_exceeded" }
```

```json
{ "decision": "advisory", "version": 4, "recommended": "approve", "grant": "eyJ…", "risk": { … } }
```

- `advisory` is returned when the intent type is in advisory mode. A grant is **always** issued (so `consume` and the payload guarantee work from day one), and `recommended` shows what enforce mode would have done. This is the rollout posture from the gate spec §12.
- After `approve`, the intent becomes `granted` once the approvals are satisfied. The creator's server then gets the grant from `GET /v1/intents/{id}` (secret key only, while `granted`), or from the `intent.granted` webhook followed by that read.

The **hosted challenge/approval page renders the sealed version's `display` fields** ("Send $42.00 to Acme Payroll, acct ••9f2"). What the person sees is what is bound. This is meant to support PSD2 SCA dynamic linking (payer shown amount + payee; code bound to both). *Verify against RTS Art. 5 before any marketing use.*

### 4.5 Approve — hosted page, or `POST /v1/intents/{id}/approvals/{apr}/decide` (approver side)

Either send approvers the approval's `hosted_url`, or decide headlessly from your own admin UI:

```json
{ "approver": { "id": "usr_fin1", "phone": "+1…", "roles": ["finance_admin"] }, "decision": "approve", "version": 4 }
```

Your server asserts the approver's identity and roles (secret key = trusted caller). An `approve` returns `{ "status": "challenge_required", "challenge": … }`: the approver steps up, and the decision records itself when the challenge completes. A `reject` is recorded immediately (`{ "status": "recorded", … }`). Poll with `GET …/approvals/{apr}`. An approval for `version: 4` is void if the intent is now at v5. Separation of duties: the intent's creator cannot satisfy their own approval (`approvers` excludes `user.id` by default).

### 4.6 Consume — `POST /v1/intents/{id}/consume` (execute path, `sk_` only)

```json
{ "grant": "eyJ…" }
```
```json
{
  "status": "consumed",
  "version": 4,
  "act": "sha256-b64u:…",
  "payload": { "amount": 4200, "currency": "USD", "destination": "acct_9f2", "reference": "Invoice 1182" },
  "acr": "urn:x-auth:acr:l3", "amr": ["passkey"],
  "approvals": [ { "by": "usr_fin1", "acr": "urn:x-auth:acr:l3", "at": "…" } ],
  "receipt": "eyJ…"
}
```

- **Execute from `payload`.** This is the whole point: a tampered client cannot change what runs.
- Single-use. A second consume returns `409 grant_consumed`.
- Local JWKS verification of the grant still works (§7 of the gate spec), but it only proves "a version was approved". **It does not deliver the authoritative payload.** The intent-flow guarantee requires `consume`.

### 4.7 Cancel / purge / receipt

- `POST /v1/intents/{id}/cancel` moves the intent to `cancelled` and schedules the purge.
- `DELETE /v1/intents/{id}` purges the payload immediately, in any state (for user-initiated erasure). The receipt remains.
- `GET /v1/intents/{id}/receipt` returns the signed receipt JWT: `{ intent_id, type, sub, versions: [hash…], sealed_version, act, decision, acr, amr, approvals, degraded, timestamps }`. No payload.

### 4.8 Webhooks

`intent.sealed` · `intent.challenge.completed` · `intent.approval.granted|rejected` · `intent.consumed` · `intent.expired` · `intent.purged`. These are signed exactly like the gate webhooks. Payloads carry ids, versions and hashes, **never payload values**.

---

## 5. Temporary storage (the intent vault)

### 5.1 What is stored, and how

| Item | Stored | Protection |
|---|---|---|
| Payload versions | yes, until purge | Envelope encryption: a per-intent DEK (AES-256-GCM), wrapped by a per-tenant KEK held in a KMS or secret manager. A DB dump alone is unreadable. |
| `sensitive` fields | yes, until purge | As above, plus redacted on every read path and never written to logs or webhooks. |
| Edit log (paths, actors, times, hashes) | yes, until purge | Encrypted at rest. Field *paths* only, no values. |
| Receipt | yes, `receipt_retention` (default 90d, configurable 0–7y) | Signed. Contains hashes, not payload. |
| Build telemetry (raw) | no | Reduced to signals at patch time. Raw keystroke timing is not kept. |

### 5.2 TTLs (per tenant, overridable per intent type)

| Setting | Default | Range |
|---|---|---|
| `idle_ttl`: expire if not edited | 30 min | 1 min – 24 h |
| `absolute_ttl`: hard cap from creation | 24 h | 5 min – 7 d |
| `sealed_ttl`: sealed, waiting for challenge/approval | 15 min | 1 min – 72 h (longer for multi-party approval) |
| `grant_ttl`: granted, waiting for consume | 5 min | 30 s – 1 h |
| `payload_purge_after`: delay after a terminal state | 0 (immediate) | 0 – 30 d (for disputes, opt-in) |

### 5.3 Purge semantics

On a terminal state plus `payload_purge_after`, the payload, the sensitive fields and the edit log are deleted **and the DEK is destroyed** (crypto-shredding). Copies that linger in backups become unreadable. Only the receipt remains.

### 5.4 Guardrails on content

- **No cardholder data in v1.** Payloads matching a PAN pattern (Luhn-valid 13–19 digits) are rejected with `invalid_request: pan_not_allowed`. This keeps X-Auth and the customer out of PCI DSS scope for the vault. Tokenized references (`pm_…`) are fine.
- **No PHI in v1.** Stated in the DPA and the terms. It is not technically enforceable.
- Payload size cap: 32 KB per version, 100 versions per intent.
- Data residency: one vault region per tenant, chosen at signup (`eu` = europe-north1 first).

---

## 6. Risk across the build (new signals)

Seal-time scoring reuses `/v1/advice` (device, geo, velocity, amount, new payee). Intent flow adds **build signals** derived from the version log and the SDK telemetry:

| Signal | Derived from |
|---|---|
| `destination_changed_after_amount` | version log: the bound destination field was changed after the amount was set |
| `destination_pasted` | SDK: the destination field was filled by paste, not typing |
| `multi_device_edit` | versions from more than one device token or IP |
| `idle_then_rush` | a long gap followed by edit + seal within seconds (a common coaching pattern) |
| `edited_after_review` | an edit by `agent:*` after a `user:*` viewed the display summary |
| `excessive_revisions` | the version count for bound fields is above the tenant's p95 |
| `reveal_before_seal` | a sensitive field was revealed by staff while drafting |

These are policy inputs in the existing flow engine (expr-lang), e.g.:

```
intent.type == "payment.send" && intent.payload.amount > 1000000
  && (signals.destination_changed_after_amount || signals.multi_device_edit)
  => decision "approve" (role:finance_admin)
```

> Honest status: **none of these build signals exist yet.** They are heuristics to validate on design-partner data (advisory mode first, §12) before anyone claims they catch APP fraud.

---

## 7. Grant changes vs the gate

The gate's grant claims, plus:

```json
{ "intent_id": "int_Q7x…", "intent_ver": 4, "act": "sha256-b64u:<hash of sealed v4 bind-fields>", "apr": ["apr_…"] }
```

`act` is the base64url SHA-256 of `{type, bind-fields of the sealed version}` canonicalized with **RFC 8785 (JCS)**. This formalizes the gate spec's "sorted keys, normalized numbers".

---

## 8. Fail-open vs holding the draft (the main trade-off)

The gate's core trust promise was *"our downtime never locks your users out"*. A vault that holds the draft is a harder dependency, so it needs an explicit answer per phase:

| Phase | If X-Auth is unreachable |
|---|---|
| Drafting | The SDK keeps an **encrypted local shadow** (key derived from `client_token`) and re-syncs as a new version on reconnect. The user keeps typing. |
| Seal | `fail_mode: "open"`: the SDK returns `allow` with `degraded: true` and **the app must execute from its own copy**. The tamper guarantee is lost for that intent, and the receipt (written on recovery) is marked `degraded`. `fail_mode: "closed"`: the seal returns an error and the user retries. |
| Consume | Same rule as seal. Recommend `closed` for intents above an amount threshold. |

This cuts directly against the fastest-wedge "additive, near-zero dependency" pitch (council verdict 2026-07-08). Mitigations, in order of cost:
1. **Shadow + explicit degraded receipts** (v1).
2. **Multi-region vault** (v2).
3. **Self-hostable vault** (an open-source intent store the customer runs, with X-Auth as the decision engine only). This is the enterprise/bank trust unlock.

---

## 9. Backward compatibility: the gate is a one-shot intent

`POST /v1/gate` keeps working unchanged. Internally it is `create` + `seal` in one call, with `payload = action.params`, no draft phase, and no payload retention (purged at grant). Gate customers upgrade by moving the draft into intents. They don't have to re-integrate the step-up.

---

## 10. Agents

An agent builds an intent across tool calls. The same API is exposed as MCP tools through the broker (`intent_create`, `intent_update`, `intent_seal`), with the agent's token scoped to the intents it created:

1. The agent drafts `agent.plan.execute` (or `payment.send`) over several turns. Each patch is attributed `agent:agt_…`.
2. Seal → `approve` → the human sees the sealed version's `display` fields on the hosted page and step-ups.
3. The agent receives the grant, and the tool backend calls `consume` and executes from the returned payload.
4. If a prompt injection edits the destination after the human looked, `edited_after_review` fires and the approval is void, so the agent cannot execute.

Out-of-band approval on the human's phone ("approve on your device") is **CIBA, still not shipped**. v1 uses the hosted approval link.

---

## 11. What exists vs what's new

| Capability | Status | Existing asset |
|---|---|---|
| Seal-time risk score | ✅ shipped | authn `POST /v1/advice` + transaction types + advice history |
| Decision policy (expr) | ✅ shipped, unproven on a real flow | flow engine (mig 000017) |
| Step-up passkey / SMS | ✅ shipped | authenticator-service FIDO2 + Twilio Verify (note: the open SMS-stub bug on authn) |
| Hosted branded pages | ✅ shipped | step-up pages + per-tenant branding |
| Single-use signed grant | ✅ pattern shipped | `pkg/jwtx` + ID-JAG single-use `jti` |
| **Intent vault** (versioned, encrypted, TTL, crypto-shred) | 🆕 new | — today's flow state is an **in-process TTL map** (`flowexec.go`), single-replica only and not durable |
| `client_token` + SDK autosave + local shadow | 🆕 new | — |
| Build signals | 🆕 new | — |
| Approvals (multi-party, SoD, version-bound) | 🆕 new in prod | the logic exists only in the `design/meridian.html` demo |
| Consume (authoritative payload) + receipt | 🆕 new | — |
| Agent MCP tools | 🆕 new | broker-service exists |
| CIBA out-of-band approval | ⏳ not shipped | demo only |

**Storage recommendation:** a Postgres table in the authn Neon project (`intents`, `intent_versions`, `intent_receipts`), with app-level envelope encryption (KEK in GCP Secret Manager, or Cloud KMS if cost allows) and a sweeper for TTLs and purge. Redis/Memorystore isn't deployed, and durability plus the audit chain favour PG.

---

## 12. Build stages and proof (verification plan)

| Stage | Done when (check) |
|---|---|
| 1. Vault core: `intents` / `versions` tables, envelope encryption, create/patch/get, If-Match, TTL sweeper | Unit + live-PG tests: version chain hashes verify. A stale If-Match returns 412. An expired intent returns 404. The raw DB row is ciphertext. Destroying the DEK makes the payload unrecoverable. |
| 2. Seal + decision reusing advice/flow engine; grant with `intent_ver`/`act` | A test seals v4, edits to v5, and the old grant is rejected. JCS vectors match between the Go and TS SDKs. |
| 3. Consume + receipt + purge | Consume returns the sealed payload even when the client posts a different one. A second consume returns 409. After purge only the receipt is readable, and the receipt signature verifies against JWKS. |
| 4. Hosted page renders `display` fields | Manual: the approval page shows amount + payee for the sealed version. Editing after seal shows a "changed — re-approve" state. |
| 5. Approvals (SoD, version-bound) | Creator self-approval is refused. An approval for v4 is void at v5. |
| 6. Browser SDK: `client_token` autosave, telemetry, local shadow | Kill the API mid-draft: typing continues, and the shadow re-syncs as a new version on reconnect. |
| 7. Build signals, **advisory only** | Signals are logged on design-partner traffic for 2+ weeks. No enforcement until the false-positive rate has been reviewed. |
| **End-to-end proof** | A design partner's real payment form: draft autosaved to the vault → edits from two devices fire `multi_device_edit` → seal → passkey on a hosted page showing the exact amount + payee → consume returns the sealed payload → the partner executes from it → only the receipt remains after the purge. |

**Only Tomas can verify:** whether a design partner will accept X-Auth holding draft payloads (a legal/DPA question), the KMS cost decision, and the real-device passkey run on the hosted page.

---

## 13. Open decisions (for the founder)

1. **Name.** "Intent Flow Protection" (product) / "Intent Vault" (storage) / "Intents API" (dev surface)? Or a single name, e.g. "X-Auth Intents".
2. **Metering.** Per sealed intent (recommended: drafts are free, you pay when a decision is made)? Vault storage is bounded by TTL, so it doesn't need its own meter.
3. **Must consume be mandatory?** Recommended: yes for the intent-flow guarantee, while keeping local-JWKS verify for gate-style customers.
4. **Default TTLs** in §5.2, especially multi-party `sealed_ttl`.
5. **KMS:** Cloud KMS (stronger story, roughly $0.06/key-version/month plus ops) vs Secret Manager-held KEKs (cheaper, weaker separation).
6. **Who goes first:** humans (APP fraud, payee changes) or agents (approve-before-execute)? The 2026-07-07 council said "approval gate for any irreversible agent action". Intent flow serves both, but the first design partner should pick one.
7. **Site timing.** Keep x-auth.com on shipped claims until stage 3 is live with a partner. A draft headline for later: *"Protect the whole intent, not just the login."*
