/** Types for Tekhnea handoff record v0. See SPEC.md. */

export const FORMAT = "tekhnea.handoff/v0" as const;
export const HASH_PREFIX = "sha256:" as const;

export type ActorKind = "human" | "agent";
export type Scope = "internal" | "external";
export type EscalationReason = "money" | "legal" | "low_confidence" | "human_request";

export const ESCALATION_REASONS: readonly EscalationReason[] = ["money", "legal", "low_confidence", "human_request"];

/** Known event types. Other types matching /^[a-z][a-z0-9_]*$/ are allowed (extension types). */
export const KNOWN_EVENT_TYPES = [
  "opened",
  "message",
  "clarify",
  "proposal",
  "counter",
  "decision",
  "escalation",
  "file_ref",
  "closed",
] as const;
export type KnownEventType = (typeof KNOWN_EVENT_TYPES)[number];

/** "sha256:" followed by 64 lowercase hex characters. */
export type Hash = string;

/** Label that marks agent involvement, for external parties. */
export interface Disclosure {
  /** True when an AI agent takes part in, or acts in, this handoff. */
  agent_involved: boolean;
  /** Human-readable label shown to the other side, e.g. "An AI agent is taking part in this handoff." */
  label: string;
  /** Optional: which actors are agents. */
  agents?: string[];
  [extra: string]: unknown;
}

export interface Participant {
  /** Unique within the record. */
  id: string;
  kind: ActorKind;
  /** Which side/organization this participant belongs to. Different sides => external handoff. */
  side: string;
  display_name?: string;
  /** For agents: the human or organization the agent acts for. */
  on_behalf_of?: string;
  /** Optional Ed25519 public key, "ed25519:" + base64url (no padding) of the 32 raw bytes. */
  public_key?: string;
  [extra: string]: unknown;
}

export interface Header {
  format: typeof FORMAT;
  handoff_id: string;
  created_at: string;
  /** Declared scope. If omitted, derived: external when participants belong to more than one side. */
  scope?: Scope;
  participants: Participant[];
  /** Agent-involvement label for the whole handoff. Required when the handoff is external and involves an agent. */
  disclosure?: Disclosure;
  /** Optional free-form title/goal, mirroring the hosted app's handoff goal. */
  goal?: string;
  [extra: string]: unknown;
}

export interface Signature {
  alg: "ed25519";
  /** Participant id whose key signed. Must equal the event actor (or seal signer). */
  by: string;
  /** base64url (no padding) of the 64-byte signature. */
  sig: string;
  /** Optional key id. When present, a multi-key trusted-keys entry is matched by this id. */
  kid?: string;
}

export type TrustedKeyStatus = "active" | "retired";

/** One public key belonging to an issuer, as stored in a rotated trusted-keys file. */
export interface TrustedKeyEntry {
  /** Key id. Also accepted as `key_id`. */
  kid?: string;
  key_id?: string;
  /** "ed25519:" public key. Also accepted as `key`. */
  public_key?: string;
  key?: string;
  /** Retired keys still verify old records. Default "active". */
  status?: TrustedKeyStatus;
  retired?: boolean;
}

/**
 * Trusted keys for one issuer. The legacy form is a single "ed25519:" public key string.
 * The rotated form is a list of keys, a `{ keys: [...] }` object, or one key object with a kid.
 */
export type TrustedIssuerKeys = string | TrustedKeyEntry | TrustedKeyEntry[] | { keys: TrustedKeyEntry[] };

/** Issuer id -> one key or a rotated key set. Issuer ids are participant ids for this format. */
export type TrustedKeysInput = Record<string, TrustedIssuerKeys>;

export interface NormalizedTrustedKey {
  kid: string | null;
  public_key: string;
  status: TrustedKeyStatus;
}

export type NormalizedTrustedKeys = Record<string, NormalizedTrustedKey[]>;

export interface HandoffEvent {
  /** 1-based, contiguous. */
  seq: number;
  type: string;
  actor: string;
  actor_kind: ActorKind;
  /** The human/organization the actor acts for, or null. */
  on_behalf_of: string | null;
  ts: string;
  body: unknown;
  /** Optional per-event agent-involvement label. */
  disclosure?: Disclosure;
  prev_hash: Hash;
  hash: Hash;
  signature?: Signature;
  [extra: string]: unknown;
}

export interface Seal {
  /** Hash of the last event, or the header hash if there are no events. */
  final_hash: Hash;
  /** Number of events covered by the seal. */
  event_count: number;
  sealed_at: string;
  /** Participant id that sealed the record, if signed. */
  sealed_by?: string;
  signature?: Signature;
  [extra: string]: unknown;
}

export interface HandoffRecord {
  header: Header;
  events: HandoffEvent[];
  seal?: Seal;
}

export type VerifyErrorKind =
  | "edited"
  | "deleted"
  | "inserted"
  | "reordered"
  | "bad_signature"
  | "truncated"
  | "bad_header"
  | "malformed";

export interface VerifyError {
  /** seq of the event where the problem was found; null for header/record-level problems. */
  seq: number | null;
  kind: VerifyErrorKind;
  message: string;
}

export interface VerifySummary {
  handoff_id: string | null;
  scope: Scope | null;
  events: number;
  sealed: boolean;
  signed_events: number;
  seal_signed: boolean;
  /** True if the header disclosure says an agent is involved. */
  agent_disclosed: boolean;
  disclosure_label: string | null;
}

export interface VerifyResult {
  ok: boolean;
  errors: VerifyError[];
  /** Non-fatal notes (e.g. unknown extension fields, unsigned record). */
  warnings: string[];
  summary: VerifySummary;
}

export interface VerifyOptions {
  /**
   * Expected seal final_hash obtained independently (e.g. from the other side, an email,
   * or a public log). If given, the record must be sealed with exactly this final hash.
   */
  expectedSeal?: string;
  /**
   * Trusted public keys by issuer / participant id. The legacy form maps each id to one
   * "ed25519:..." string. The rotated form maps each id to several keys with key ids and
   * an optional retired marker. If given, signatures are checked against these keys
   * instead of the keys embedded in the header, and every event by a listed issuer
   * must be signed.
   */
  trustedKeys?: TrustedKeysInput;
  /**
   * If true, the record must be sealed, the seal hash must match, and the seal
   * signature must be present and verify against a trusted key for the seal signer.
   * Requires trustedKeys. Default false.
   */
  requireSeal?: boolean;
  /** If true, every event must carry a valid signature. Default false. */
  requireSignatures?: boolean;
}
