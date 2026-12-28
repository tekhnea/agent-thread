import { randomUUID } from "node:crypto";
import { canonicalize } from "./canonical.js";
import {
  hashCanonical,
  publicKeyOf,
  sealSigningBytes,
  eventSigningBytes,
  signBytes,
  type PrivateKeyInput,
} from "./crypto.js";
import {
  ESCALATION_REASONS,
  FORMAT,
  type ActorKind,
  type Disclosure,
  type HandoffEvent,
  type HandoffRecord,
  type Header,
  type Participant,
  type Scope,
  type Seal,
} from "./types.js";

export class RecordError extends Error {
  override name = "RecordError";
}

export interface CreateRecordInput {
  handoff_id?: string;
  created_at?: string;
  participants: Participant[];
  scope?: Scope;
  disclosure?: Disclosure;
  goal?: string;
  /** Any other header fields (extensions) are kept and covered by the header hash. */
  [extra: string]: unknown;
}

export interface AppendEventInput {
  type: string;
  actor: string;
  /** Defaults to the participant's kind from the header. */
  actor_kind?: ActorKind;
  /** Defaults to the participant's on_behalf_of, else null. */
  on_behalf_of?: string | null;
  /** Defaults to the current time (UTC, milliseconds). */
  ts?: string;
  body?: unknown;
  disclosure?: Disclosure;
  [extra: string]: unknown;
}

export interface SignOptions {
  /** Ed25519 private key (PEM string or KeyObject) of the event actor / seal signer. */
  privateKey?: PrivateKeyInput;
}

export interface SealOptions extends SignOptions {
  sealed_at?: string;
  /** Participant id sealing the record. Required when signing. */
  sealed_by?: string;
}

const RESERVED_EVENT_FIELDS = new Set(["seq", "prev_hash", "hash", "signature"]);

export function nowIso(): string {
  return new Date().toISOString();
}

function clone<T>(v: T): T {
  return structuredClone(v);
}

/** Header hash: sha256(canonical(header)). The header carries no hash of its own. */
export function headerHash(header: Header): string {
  return hashCanonical(header);
}

/** Event hash: sha256(canonical(event without "hash" and without "signature")). */
export function computeEventHash(event: Record<string, unknown>): string {
  const { hash: _h, signature: _s, ...rest } = event;
  return hashCanonical(rest);
}

/** Create a new record with a header and no events. Adds a default disclosure if the handoff is external and involves an agent. */
export function createRecord(input: CreateRecordInput): HandoffRecord {
  const { handoff_id, created_at, participants, scope, disclosure, goal, ...extra } = input;
  if (!Array.isArray(participants) || participants.length === 0) {
    throw new RecordError("participants must be a non-empty array");
  }
  const header: Header = {
    ...clone(extra),
    format: FORMAT,
    handoff_id: handoff_id ?? "hnd_" + randomUUID(),
    created_at: created_at ?? nowIso(),
    participants: clone(participants),
  };
  if (scope !== undefined) header.scope = scope;
  if (goal !== undefined) header.goal = goal;
  if (disclosure !== undefined) header.disclosure = clone(disclosure);
  else if (effectiveScope(header) === "external" && header.participants.some((p) => p.kind === "agent")) {
    header.disclosure = defaultDisclosure(header.participants.filter((p) => p.kind === "agent").map((p) => p.id));
  }
  // Fail early if the header cannot be canonicalized.
  canonicalize(header);
  return { header, events: [] };
}

export function defaultDisclosure(agents: string[]): Disclosure {
  return {
    agent_involved: true,
    label: "An AI agent is taking part in this handoff on behalf of a participant.",
    agents: [...agents],
  };
}

/** Declared scope, or derived from sides: external if participants belong to more than one side. */
export function effectiveScope(header: Header): Scope | null {
  if (header.scope === "internal" || header.scope === "external") return header.scope;
  if (header.scope !== undefined) return null;
  if (!Array.isArray(header.participants)) return null;
  const sides = new Set(header.participants.map((p) => p?.side));
  return sides.size > 1 ? "external" : "internal";
}

function assertOpen(record: HandoffRecord): void {
  if (record.seal) throw new RecordError("record is sealed; no more events can be appended");
}

/** Append an event. Returns a new record; the input is not modified. */
export function appendEvent(record: HandoffRecord, input: AppendEventInput, options: SignOptions = {}): HandoffRecord {
  assertOpen(record);
  const next = clone(record);
  const { type, actor, actor_kind, on_behalf_of, ts, body, disclosure, ...extra } = input;
  for (const k of Object.keys(extra)) {
    if (RESERVED_EVENT_FIELDS.has(k)) throw new RecordError(`${k} is computed by appendEvent and cannot be supplied`);
  }
  const participant = next.header.participants.find((p) => p.id === actor);
  if (!participant) throw new RecordError(`actor ${JSON.stringify(actor)} is not a participant in the header`);
  const kind = actor_kind ?? participant.kind;
  if (kind !== participant.kind) {
    throw new RecordError(`actor_kind ${JSON.stringify(kind)} does not match participant ${actor} (${participant.kind})`);
  }
  if (type === "escalation") {
    const reason = (body as { reason?: unknown } | undefined)?.reason;
    if (!ESCALATION_REASONS.includes(reason as never)) {
      throw new RecordError(`escalation body.reason must be one of ${ESCALATION_REASONS.join(", ")}`);
    }
  }
  const prev = next.events.length === 0 ? headerHash(next.header) : next.events[next.events.length - 1]!.hash;
  const event: HandoffEvent = {
    ...clone(extra),
    seq: next.events.length + 1,
    type,
    actor,
    actor_kind: kind,
    on_behalf_of: on_behalf_of !== undefined ? on_behalf_of : (participant.on_behalf_of ?? null),
    ts: ts ?? nowIso(),
    body: body === undefined ? {} : clone(body),
    prev_hash: prev,
    hash: "",
  };
  if (disclosure !== undefined) event.disclosure = clone(disclosure);
  else if (kind === "agent" && effectiveScope(next.header) === "external") {
    event.disclosure = defaultDisclosure([actor]);
  }
  event.hash = computeEventHash(event);
  if (options.privateKey !== undefined) {
    if (participant.public_key === undefined) {
      throw new RecordError(`participant ${actor} has no public_key in the header`);
    }
    if (publicKeyOf(options.privateKey) !== participant.public_key) {
      throw new RecordError(`private key does not match the public_key of participant ${actor}`);
    }
    event.signature = { alg: "ed25519", by: actor, sig: signBytes(options.privateKey, eventSigningBytes(event.hash)) };
  }
  next.events.push(event);
  return next;
}

/** Seal the record: records the final hash and event count so later truncation is detectable. Returns a new record. */
export function sealRecord(record: HandoffRecord, options: SealOptions = {}): HandoffRecord {
  if (record.seal) throw new RecordError("record is already sealed");
  const next = clone(record);
  const last = next.events[next.events.length - 1];
  const seal: Seal = {
    final_hash: last ? last.hash : headerHash(next.header),
    event_count: next.events.length,
    sealed_at: options.sealed_at ?? nowIso(),
  };
  if (options.sealed_by !== undefined) seal.sealed_by = options.sealed_by;
  if (options.privateKey !== undefined) {
    if (options.sealed_by === undefined) throw new RecordError("sealed_by is required when signing a seal");
    const participant = next.header.participants.find((p) => p.id === options.sealed_by);
    if (!participant?.public_key) throw new RecordError(`sealed_by ${options.sealed_by} has no public_key in the header`);
    if (publicKeyOf(options.privateKey) !== participant.public_key) {
      throw new RecordError(`private key does not match the public_key of participant ${options.sealed_by}`);
    }
    seal.signature = {
      alg: "ed25519",
      by: options.sealed_by,
      sig: signBytes(options.privateKey, sealSigningBytes(seal)),
    };
  }
  next.seal = seal;
  return next;
}
