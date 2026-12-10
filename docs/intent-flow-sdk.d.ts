/**
 * X-Auth Intent Flow — SDK surface (draft v0.1, 2026-12-10)
 * ==========================================================
 *
 * Extends the step-up gate SDK (`step-up-gate-sdk.d.ts`). It is the same two packages, with new
 * namespaces. Package names are provisional (open decision #1 in the spec: "X-Auth Intents"?).
 *
 *   - `@x-auth/gate`          server SDK. Adds `xauth.intentTypes`, `xauth.intents` (incl.
 *                             approvals and receipts) and JCS/act helpers. `xauth.gate()` stays as
 *                             a one-shot intent.
 *   - `@x-auth/gate-browser`  browser SDK (`window.XAuthGate`). Adds `client.intent(clientToken)`:
 *                             a draft handle that autosaves straight to the intent vault, collects
 *                             build telemetry from bound form fields, and keeps an encrypted local
 *                             shadow so typing survives an outage.
 *
 * Design invariants (mirror docs/intent-flow-protection-spec.md + intent-flow-openapi.yaml):
 *   - The sealed intent is the source of truth. Execute from `consume().payload`, never from
 *     what a client re-submits.
 *   - Version-bound: grants and approvals carry intent id + version + act. Any edit voids them.
 *   - Optimistic concurrency: `update()` sends If-Match. A stale version throws
 *     `XAuthVersionConflictError` (server) or emits `conflict` (browser).
 *   - Fail mode: with `failMode: "open"`, seal/consume resolve `{ degraded: true }` on network
 *     failure and the app executes from its own copy. The tamper guarantee is lost for that intent,
 *     and the receipt is marked degraded.
 *   - Wire format is snake_case. The SDK exposes camelCase and maps both ways.
 *   - Agents use the same API as MCP tools via the broker (`intent_create`, `intent_update`,
 *     `intent_seal`). That surface is defined by the broker, not by this package.
 */

import type {
  Method,
  Risk,
  Challenge,
  GateUser,
  GateContext,
  XAuthOptions,
  VerifiedGrant,
  JtiStore,
  XAuthGateClient as GateBrowserClient,
  BrowserOptions,
} from "./step-up-gate-sdk";
// Value imports: these classes are extended below.
import { XAuth as GateXAuth, XAuthError } from "./step-up-gate-sdk";

// ───────────────────────────────────────────────────────────────────────────
// Shared types
// ───────────────────────────────────────────────────────────────────────────

/** `sealed` = waiting on a challenge or approval. Terminal: consumed, blocked, expired, cancelled. */
export type IntentStatus =
  | "drafting"
  | "sealed"
  | "granted"
  | "consumed"
  | "blocked"
  | "expired"
  | "cancelled";

export type TerminalStatus = Extract<IntentStatus, "consumed" | "blocked" | "expired" | "cancelled">;

export type SealDecision = "allow" | "challenge" | "approve" | "block" | "advisory";

/** "user:usr_abc" | "agent:agt_…" | "staff:stf_…" | "system:…" */
export type Actor = `${"user" | "agent" | "staff" | "system"}:${string}`;

/** JSON payload of an intent. Typed per intent type via the `P` generic where you know the shape. */
export type Payload = Record<string, unknown>;

/** RFC 7396 merge patch. `null` deletes a field. */
export type MergePatch<P extends Payload = Payload> = { [K in keyof P]?: P[K] | null } & Record<string, unknown>;

// ───────────────────────────────────────────────────────────────────────────
// Intent types (configuration)
// ───────────────────────────────────────────────────────────────────────────

export interface FieldPolicy {
  type: "string" | "integer" | "number" | "boolean" | "object" | "array";
  /** Drives validation + display formatting. Card numbers are never accepted (`pan_not_allowed`). */
  format?: "text" | "money_minor" | "currency" | "account_ref" | "iban" | "email" | "phone" | "date" | "url";
  /** Material: hashed into `act`. Any change invalidates grants and approvals. */
  bind?: boolean;
  /** Shown on the hosted challenge/approval page. */
  display?: boolean;
  /** Redacted on read, never logged or sent in webhooks. */
  sensitive?: boolean;
  /** Enforced at seal, not while drafting. */
  required?: boolean;
  label?: string;
  maxLength?: number;
}

/** Seconds. Ranges per spec §5.2. */
export interface IntentTypeTtl {
  idle?: number; // default 1800
  absolute?: number; // default 86400
  sealed?: number; // default 900
  grant?: number; // default 300
  payloadPurgeAfter?: number; // default 0 (immediate)
}

export interface ApprovalRule {
  /** "role:<name>" (matched against roles your server asserts) or "user:<id>". */
  approvers: string[];
  /** Distinct approvals needed. Default 1. */
  required?: number;
  /** May the creator approve their own intent? Default false (separation of duties). */
  allowSelf?: boolean;
}

export interface IntentTypeInput {
  fields: Record<string, FieldPolicy>;
  /** e.g. "Send {amount|money:currency} to {payee_name} ({destination})". */
  displayTemplate?: string;
  /** "advisory" always grants and reports what enforce would have done. Default "enforce". */
  mode?: "enforce" | "advisory";
  /** Floor on step-up level, e.g. "urn:x-auth:acr:l3". */
  minAcr?: string;
  /** expr-lang over `payload`, `risk`, `signals`, `actor`. True ⇒ at least approve/challenge. */
  policy?: string;
  approval?: ApprovalRule;
  ttl?: IntentTypeTtl;
  /** Default 90. */
  receiptRetentionDays?: number;
}

export interface IntentType extends IntentTypeInput {
  type: string;
  configVersion: number;
  updatedAt: string;
}

export interface IntentTypes {
  list(): Promise<IntentType[]>;
  retrieve(type: string): Promise<IntentType>;
  /** Create or replace. Increments `configVersion`. In-flight intents keep their version. */
  put(type: string, config: IntentTypeInput): Promise<IntentType>;
}

// ───────────────────────────────────────────────────────────────────────────
// Intents (server SDK)
// ───────────────────────────────────────────────────────────────────────────

export interface IntentCreateParams<P extends Payload = Payload> {
  type: string;
  user: GateUser;
  /** Initial, possibly partial, payload. */
  payload?: Partial<P>;
  context?: GateContext;
  options?: {
    idleTtl?: number;
    absoluteTtl?: number;
    /** Return an intent-scoped browser token (`its_…`) for `XAuthGate(pk).intent()`. */
    clientToken?: boolean;
    /** Return `risk` on every update (costlier; default scores at seal). */
    scoreOnEdit?: boolean;
    idempotencyKey?: string;
  };
  /** Your non-sensitive references (≤20 string values). Stored in clear, kept on the receipt. */
  metadata?: Record<string, string>;
}

export interface IntentSummary {
  id: string;
  type: string;
  status: IntentStatus;
  version: number;
  /** The creating user's id. */
  sub: string;
  createdAt: string;
  updatedAt: string;
  /** The earliest applicable TTL deadline. */
  expiresAt: string;
  payloadPurged: boolean;
  degraded: boolean;
  metadata?: Record<string, string>;
}

export interface Intent<P extends Payload = Payload> extends IntentSummary {
  /** Hash of this version (chain link). */
  hash: string;
  /** Current version. Sensitive fields redacted unless revealed. Empty once purged. */
  payload: Partial<P>;
  /** Field paths returned redacted. */
  redacted: string[];
  /** Rendered display template. */
  display?: string;
  configVersion: number;
  sealedVersion?: number;
  act?: string;
  decision?: SealDecision;
  risk?: Risk;
  challenge?: Challenge;
  approval?: Approval;
  /** Present only while `status === "granted"` (secret-key reads). */
  grant?: string;
  grantId?: string;
  /** Present only on the `create()` result, when requested. */
  clientToken?: string;
}

export interface IntentUpdateResult {
  id: string;
  status: IntentStatus;
  version: number;
  hash: string;
  /** Set when the edit hit a sealed/granted intent and voided what was outstanding. */
  voided: { challengeIds: string[]; approvalIds: string[]; grantIds: string[] } | null;
  risk?: Risk;
}

export interface IntentLogEntry {
  kind:
    | "create" | "patch" | "seal" | "reveal" | "challenge" | "approve"
    | "reject" | "grant" | "consume" | "cancel" | "expire" | "purge";
  version: number;
  hash?: string;
  prevHash?: string | null;
  actor: Actor;
  source: "browser" | "server" | "mcp" | "hosted" | "system";
  /** Field paths only, never values. */
  changed?: string[];
  at: string;
}

export interface SealParams {
  /** Must equal the current version, otherwise `XAuthVersionConflictError`. */
  expectedVersion: number;
  context?: GateContext;
  options?: {
    allowedMethods?: Method[];
    /** Present ⇒ hosted challenge page. Absent ⇒ headless material (complete via `xauth.challenges.verify`). */
    returnUrl?: string;
    grantTtl?: number;
    /** Per-call override of the client default. */
    failMode?: "open" | "closed";
    idempotencyKey?: string;
  };
}

interface SealBase { version: number; act: string; risk: Risk; }

/** Discriminated: switch on `.decision`. */
export type SealResult =
  | (SealBase & { decision: "allow"; grant: string; grantId: string; degraded?: false })
  | (SealBase & { decision: "challenge"; challenge: Challenge })
  | (SealBase & { decision: "approve"; approval: Approval; challenge?: Challenge })
  | (SealBase & { decision: "block"; reason: string })
  | (SealBase & { decision: "advisory"; recommended: Exclude<SealDecision, "advisory">; grant: string; grantId: string })
  | SealDegraded;

/** Fail-open: the API was unreachable. No grant exists, so execute from your own copy and log it. */
export interface SealDegraded {
  decision: "allow";
  degraded: true;
  risk: { level: "unknown" };
}

export interface ApprovalDecision {
  by: string;
  decision: "approve" | "reject";
  acr?: string;
  amr?: string[];
  at: string;
}

export interface Approval {
  id: string;
  intentId: string;
  /** The sealed version this approval is bound to. */
  version: number;
  status: "pending" | "granted" | "rejected" | "void" | "expired";
  required: number;
  received: number;
  approvers: string[];
  decisions: ApprovalDecision[];
  /** Send to approvers. It renders the sealed version's display fields. */
  hostedUrl?: string;
  expiresAt: string;
}

export interface ApprovalDecideParams {
  /** Asserted by your server (secret key = trusted caller). */
  approver: { id: string; email?: string; phone?: string; roles?: string[] };
  decision: "approve" | "reject";
  /** Must equal the approval's version, otherwise `approval_void`. */
  version: number;
  reason?: string;
  context?: GateContext;
  options?: { allowedMethods?: Method[]; returnUrl?: string; idempotencyKey?: string };
}

export type ApprovalDecideResult =
  /** The approver must step up. The decision records itself when the challenge completes. */
  | { status: "challenge_required"; challenge: Challenge }
  | { status: "recorded"; approval: Approval };

export interface Approvals {
  retrieve(intentId: string, approvalId: string): Promise<Approval>;
  decide(intentId: string, approvalId: string, params: ApprovalDecideParams): Promise<ApprovalDecideResult>;
}

export type ConsumeResult<P extends Payload = Payload> =
  | {
      status: "consumed";
      intentId: string;
      type: string;
      version: number;
      act: string;
      /** The sealed version, unredacted. **Execute from this.** */
      payload: P;
      sub: string;
      acr: string;
      amr: string[];
      approvals: ApprovalDecision[];
      receipt: string;
    }
  /** Fail-open only: the API was unreachable. There is no authoritative payload, so execute from your copy. */
  | { status: "degraded"; intentId: string };

export interface ReceiptClaims {
  iss: "https://api.x-auth.com";
  aud: string;
  intentId: string;
  type: string;
  sub: string;
  /** The hash chain v1..vN. */
  versions: string[];
  sealedVersion?: number;
  act?: string;
  decision?: SealDecision;
  recommended?: string;
  finalStatus: TerminalStatus;
  acr?: string;
  amr?: string[];
  signals?: string[];
  approvals?: ApprovalDecision[];
  degraded: boolean;
  metadata?: Record<string, string>;
  createdAt?: number;
  sealedAt?: number;
  consumedAt?: number;
  purgedAt?: number;
  iat: number;
}

export interface Receipts {
  /** Fetch the signed receipt for a terminal intent. */
  retrieve(intentId: string): Promise<{ receipt: string; claims: ReceiptClaims }>;
  /**
   * Verify a receipt JWT locally against the cached JWKS. Checks the signature, `iss`/`aud` and
   * `typ` (`x-auth-intent-receipt+jwt`). Throws `XAuthSignatureError` on failure.
   */
  verify(receipt: string): Promise<ReceiptClaims>;
}

export interface Intents {
  create<P extends Payload = Payload>(params: IntentCreateParams<P>): Promise<Intent<P>>;

  /** `reveal`: field paths to return unredacted. Each reveal is logged and feeds `reveal_before_seal`. */
  retrieve<P extends Payload = Payload>(id: string, opts?: { reveal?: string[] }): Promise<Intent<P>>;

  list(params?: {
    status?: IntentStatus;
    type?: string;
    sub?: string;
    limit?: number;
    cursor?: string;
  }): Promise<{ data: IntentSummary[]; nextCursor: string | null }>;

  /**
   * Merge-patch the payload, creating version n+1. `ifMatch` is the version this edit is based on.
   * Throws `XAuthVersionConflictError` (with `currentVersion`) when stale.
   */
  update<P extends Payload = Payload>(id: string, patch: MergePatch<P>, opts: { ifMatch: number }): Promise<IntentUpdateResult>;

  /** The hash-chained intent log, oldest first. */
  versions(id: string): Promise<IntentLogEntry[]>;

  /** Freeze `expectedVersion`, compute `act`, return a decision. Honors fail mode. */
  seal(id: string, params: SealParams): Promise<SealResult>;

  /**
   * Burn the grant and get the sealed payload. **This is the execute-path call.** Throws
   * `XAuthError` type `grant_consumed` / `version_mismatch` / `intent_expired`. Under fail-open
   * with the API unreachable it resolves `{ status: "degraded" }`.
   */
  consume<P extends Payload = Payload>(
    id: string,
    grant: string,
    opts?: { expectedVersion?: number; failMode?: "open" | "closed" }
  ): Promise<ConsumeResult<P>>;

  /** Abandon a non-terminal intent; schedules the purge. */
  cancel(id: string): Promise<IntentSummary>;

  /** Purge the payload now (any state) and crypto-shred its key. The receipt remains. */
  purge(id: string): Promise<IntentSummary>;

  /**
   * Local check that a grant is valid for a specific intent version (signature, iss/aud/exp,
   * intent_id, intent_ver, optional single-use via `jtiStore`). It proves "this version was
   * approved". It does NOT return the payload: use `consume` for the integrity guarantee.
   */
  verifyGrant(
    grant: string,
    expected: { intentId: string; version: number; jtiStore?: JtiStore }
  ): Promise<VerifiedGrant & { intentId?: string; intentVersion?: number; approvalIds?: string[] }>;

  /** Parse a hosted challenge/approval return URL into { intentId, grant, error }. */
  parseReturn(input: string | URLSearchParams | Record<string, string>): {
    intentId?: string;
    grant?: string;
    grantId?: string;
    error?: "abandoned" | "failed" | "expired" | "rejected" | "void";
  };

  readonly approvals: Approvals;
  readonly receipts: Receipts;
}

export interface IntentWebhookEvent {
  id: string;
  type:
    | "intent.sealed"
    | "intent.challenge.completed"
    | "intent.approval.granted"
    | "intent.approval.rejected"
    | "intent.granted"
    | "intent.consumed"
    | "intent.expired"
    | "intent.cancelled"
    | "intent.purged";
  created: string;
  /** Ids, versions and hashes only, never payload values or grants. */
  data: {
    intentId: string;
    intentType: string;
    version: number;
    act?: string;
    sub: string;
    decision?: SealDecision;
    challengeId?: string;
    approvalId?: string;
    grantId?: string;
  };
}

/** Server client: the gate client plus intent flow. `xauth.webhooks.constructEvent` also returns intent events. */
export declare class XAuth extends GateXAuth {
  constructor(secretKey: string, options?: XAuthOptions);
  readonly intents: Intents;
  readonly intentTypes: IntentTypes;
}

// Canonicalization helpers (exported so tests can pin cross-language JCS vectors).
/** RFC 8785 JSON Canonicalization Scheme. */
export declare function canonicalize(value: unknown): string;
/** `sha256-b64u:` + base64url(SHA-256(JCS({ type, params: bindFields }))). Matches the grant's `act`. */
export declare function computeAct(type: string, bindFields: Payload): Promise<string>;

// Errors
export declare class XAuthVersionConflictError extends XAuthError {
  /** The server's current version. Re-read, merge, retry with `ifMatch: currentVersion`. */
  currentVersion: number;
}

// ───────────────────────────────────────────────────────────────────────────
// Browser SDK: draft handle (`window.XAuthGate(pk).intent(clientToken)`)
// ───────────────────────────────────────────────────────────────────────────

export interface IntentDraftOptions {
  /** Debounce for autosave in ms. 0 disables autosave (call `flush()` yourself). Default 800. */
  autosaveMs?: number;
  /**
   * Keep an encrypted local shadow (IndexedDB, AES-GCM key derived from the client token) so
   * edits survive an outage and re-sync as a new version on reconnect. Default true.
   */
  shadow?: boolean;
  /** On a 412: "reload" takes the server version and re-applies unsaved local edits on top (default); "manual" emits `conflict` and pauses autosave. */
  onConflict?: "reload" | "manual";
  /** Collect build telemetry (typed/pasted/autofill, focus time, edit count) from bound fields. Default true. */
  telemetry?: boolean;
}

/** Map of payload field → form element (or selector). Unlisted fields are bound by `name` attribute. */
export type FieldMap = Record<string, HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement | string>;

export interface IntentDraftEvents {
  /** A patch was stored as `version`. */
  saved: { version: number; hash: string };
  /** The server moved on (another tab, device or agent). `server` is the redacted current payload. */
  conflict: { localVersion: number; serverVersion: number; server: Payload };
  /** The API is unreachable. Edits continue into the local shadow. */
  offline: { pendingEdits: number };
  /** The shadow re-synced after reconnecting. */
  synced: { version: number };
  /** The intent left `drafting`, e.g. sealed by your server or voided by an edit. */
  status: { status: IntentStatus; version: number };
  /** TTL hit. The draft is gone server-side and the local shadow is cleared. */
  expired: { at: string };
}

export interface IntentDraft<P extends Payload = Payload> {
  readonly id: string;
  /** Last version confirmed by the server. */
  readonly version: number;
  readonly status: IntentStatus;
  /** True while the API is unreachable and edits are going to the shadow. */
  readonly offline: boolean;
  /** Local view: the last server version merged with unsaved edits (sensitive fields redacted). */
  readonly payload: Partial<P>;

  /** Fetch the server's current (redacted) version. */
  refresh(): Promise<Partial<P>>;

  /** Queue a merge patch (autosaved after `autosaveMs`). Resolves when stored, or when shadowed if offline. */
  update(patch: MergePatch<P>): Promise<{ version: number; shadowed: boolean }>;

  /**
   * Two-way bind form fields: values flow into `update()` and telemetry is recorded per field.
   * Returns an unbind function. Use it on the payment form so the draft never touches your backend.
   */
  bind(form: HTMLFormElement | string, fields?: FieldMap): () => void;

  /** Save pending edits now. Call before asking your server to seal. */
  flush(): Promise<{ version: number }>;

  /** Abandon the draft (client tokens can cancel, never seal). */
  cancel(): Promise<void>;

  on<E extends keyof IntentDraftEvents>(event: E, cb: (e: IntentDraftEvents[E]) => void): () => void;

  /** Stop autosave/telemetry and wipe the local shadow. Does not cancel server-side. */
  destroy(): void;
}

export interface XAuthIntentBrowserClient extends GateBrowserClient {
  /**
   * Open a draft handle with the `its_…` token your server got from `intents.create({ options:
   * { clientToken: true } })`. The token can read (redacted), patch and cancel this intent only.
   */
  intent<P extends Payload = Payload>(clientToken: string, options?: IntentDraftOptions): IntentDraft<P>;
}

/** Factory (same global as the gate SDK, extended). */
export declare function XAuthGate(publishableKey: string, options?: BrowserOptions): XAuthIntentBrowserClient;

/* ===========================================================================
 * USAGE
 * ===========================================================================
 *
 * ── 0. Configure the intent type (once, e.g. in a deploy script) ───────────
 *
 *   await xauth.intentTypes.put("payment.send", {
 *     fields: {
 *       amount:      { type: "integer", format: "money_minor", bind: true, display: true, required: true },
 *       currency:    { type: "string",  format: "currency",    bind: true, display: true, required: true },
 *       destination: { type: "string",  format: "account_ref", bind: true, display: true, sensitive: true, required: true },
 *       payee_name:  { type: "string",  display: true },
 *     },
 *     displayTemplate: "Send {amount|money:currency} to {payee_name} ({destination})",
 *     mode: "advisory",                       // roll out advisory-first, flip to "enforce" later
 *     policy: "payload.amount > 1000000 || signals.destination_changed_after_amount",
 *     approval: { approvers: ["role:finance_admin"] },
 *   });
 *
 * ── 1. Server: start a draft when the user opens the payment form ──────────
 *
 *   const intent = await xauth.intents.create({
 *     type: "payment.send",
 *     user: { id: user.id, phone: user.phone },
 *     payload: { currency: "USD" },
 *     context: { ip: req.ip, userAgent: req.get("user-agent") },
 *     options: { clientToken: true },
 *     metadata: { orderId: "ord_987" },
 *   });
 *   res.json({ intentId: intent.id, clientToken: intent.clientToken });
 *
 * ── 2. Browser: the form autosaves into the vault (not into your backend) ──
 *
 *   const draft = window.XAuthGate("pk_live_…").intent(clientToken);
 *   const unbind = draft.bind("#pay-form");          // values + telemetry, debounced autosave
 *   draft.on("conflict", e => showReloadBanner(e));  // edited in another tab/device
 *   draft.on("offline",  () => showOfflineHint());   // keeps typing into the encrypted shadow
 *
 *   payButton.onclick = async () => {
 *     const { version } = await draft.flush();
 *     const r = await fetch("/pay/submit", { method: "POST",
 *                body: JSON.stringify({ intentId: draft.id, version }) });
 *     const { challenge } = await r.json();
 *     if (challenge) location.href = challenge.hostedUrl;  // or mountChallenge(challenge)
 *   };
 *
 * ── 3. Server: seal on submit ──────────────────────────────────────────────
 *
 *   const s = await xauth.intents.seal(intentId, {
 *     expectedVersion: version,
 *     options: { returnUrl: "https://app.example.com/pay/confirm" },
 *   });
 *   switch (s.decision) {
 *     case "block":     return res.status(403).send("Blocked");
 *     case "challenge": return res.json({ challenge: s.challenge });
 *     case "approve":   notifyApprovers(s.approval.hostedUrl); return res.json({ pending: true });
 *     case "advisory":                                   // grant always issued
 *     case "allow":
 *       if ("degraded" in s && s.degraded) return executeFromOwnCopy(); // fail-open path, logged
 *       return execute(intentId, s.grant);
 *   }
 *
 * ── 4. Server: execute from the sealed payload ─────────────────────────────
 *
 *   async function execute(intentId: string, grant: string) {
 *     const c = await xauth.intents.consume<{ amount: number; currency: string; destination: string }>(intentId, grant);
 *     if (c.status === "degraded") return executeFromOwnCopy();
 *     await sendPayment(c.payload.destination, c.payload.amount, c.payload.currency); // NOT req.body
 *     await saveReceipt(c.intentId, c.receipt);           // survives the purge
 *   }
 *
 *   // On the hosted return_url:
 *   const { intentId, grant, error } = xauth.intents.parseReturn(req.query as Record<string, string>);
 *   if (error || !grant) return res.status(403).send("Not approved");
 *   await execute(intentId!, grant);
 *
 * ── 5. Approvals (headless, from your own admin UI) ────────────────────────
 *
 *   const d = await xauth.intents.approvals.decide(intentId, approvalId, {
 *     approver: { id: admin.id, phone: admin.phone, roles: ["finance_admin"] },
 *     decision: "approve",
 *     version: approval.version,                      // void if the intent was edited since
 *   });
 *   if (d.status === "challenge_required") return res.json({ challenge: d.challenge });
 *   // When granted: webhook intent.granted → GET intent (grant present) → execute()
 *
 * ===========================================================================
 */
