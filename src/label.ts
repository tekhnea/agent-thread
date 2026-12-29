/**
 * Disclosure and labeling for external handoffs. See SPEC.md, "Disclosure and labeling".
 *
 * An external handoff with any agent participant must carry a disclosure
 * (header.disclosure with agent_involved: true and a label). This module renders
 * that disclosure for the channels an outside party sees, refuses to produce
 * outbound content when the disclosure is missing (fail closed), and checks that
 * an outbound message actually carries the label.
 */
import { effectiveScope } from "./record.js";
import { isHash } from "./crypto.js";
import { verifyRecord } from "./verify.js";
import type { Disclosure, HandoffRecord, Header, Participant, Scope } from "./types.js";

/**
 * Default disclosure wording. Plain and non-alarming: it says who is involved and
 * how to check the record. {sides} is replaced by the sides whose agents take part,
 * e.g. "Northwind Traders and Fabrikam Components".
 */
export const DEFAULT_DISCLOSURE_WORDING = {
  one: "An AI agent is taking part in this handoff on behalf of {sides}.",
  many: "AI agents are taking part in this handoff on behalf of {sides}.",
} as const;

/** Short marker put in front of plain-text and Markdown labels. */
export const LABEL_MARKER = "[AI agent involved]";

export type LabelChannel = "text" | "email_text" | "email_html" | "markdown" | "http";

export class LabelError extends Error {
  override name = "LabelError";
  /** Why outbound content was refused. */
  readonly reason: "missing_disclosure" | "record_invalid" | "not_a_record";
  constructor(reason: LabelError["reason"], message: string) {
    super(message);
    this.reason = reason;
  }
}

export interface LabelOptions {
  /**
   * Override the disclosure wording. A string replaces the label as written.
   * An object overrides the default templates ({sides} is substituted).
   * Default: header.disclosure.label if present, otherwise DEFAULT_DISCLOSURE_WORDING.
   */
  wording?: string | { one?: string; many?: string };
  /** Where to put the plain-text label relative to the message. Default "footer". */
  placement?: "prefix" | "footer";
  /**
   * Human-readable names for sides, e.g. { "northwind.example": "Northwind Traders" }.
   * Overrides disclosure.side_names in the header. Sides without a name are shown as-is.
   */
  sideNames?: Record<string, string>;
  /**
   * Also refuse if the record does not verify (for example it was edited after
   * writing). Default true when a full record is given. Ignored for a bare header.
   */
  requireValid?: boolean;
}

export interface DisclosureInfo {
  /** Effective scope: declared, or derived from sides. */
  scope: Scope | null;
  /** True when the handoff is external and any participant is an agent. */
  required: boolean;
  /** True when the header carries a disclosure with agent_involved: true and a non-empty label. */
  present: boolean;
  handoff_id: string | null;
  /** Seal final_hash, or null if the record is unsealed or only a header was given. */
  seal: string | null;
  /** Sides that have at least one agent participant, in header order, with display names applied. */
  agent_sides: string[];
  /** The side identifiers as written in the header, parallel to agent_sides. */
  agent_side_ids: string[];
  /** Agent participant ids. */
  agents: string[];
  /** Number of agent participants. */
  agent_count: number;
  /** The stored disclosure label, if any. */
  stored_label: string | null;
}

export interface RenderedLabel {
  info: DisclosureInfo;
  /** The disclosure sentence shown to the other side. */
  label: string;
  /** Line telling the other side how to check the shared record. */
  verify: string;
  /** Plain-text label block (marker, sentence, verification line). */
  text: string;
  email: { text: string; html: string };
  markdown: string;
  /** HTTP headers. Values are ASCII-safe. */
  http_headers: Record<string, string>;
  /** Metadata object for MCP (_meta) or JSON transports. */
  mcp_meta: { tekhnea: Record<string, unknown> };
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

interface Split {
  header: Header;
  record: HandoffRecord | null;
}

/** Accept a record ({header, events}) or a bare header. */
function split(input: unknown): Split {
  if (!isObj(input)) throw new LabelError("not_a_record", "Expected a handoff record or header object.");
  if (isObj(input.header) && Array.isArray(input.events)) {
    return { header: input.header as unknown as Header, record: input as unknown as HandoffRecord };
  }
  if (typeof input.format === "string" && Array.isArray(input.participants)) {
    return { header: input as unknown as Header, record: null };
  }
  throw new LabelError("not_a_record", "Expected a handoff record ({header, events}) or a header (format, participants).");
}

function sideNameMap(header: Header, options: LabelOptions): Record<string, string> {
  const out: Record<string, string> = {};
  const d = header.disclosure as (Disclosure & { side_names?: unknown }) | undefined;
  if (isObj(d) && isObj(d.side_names)) {
    for (const [k, v] of Object.entries(d.side_names)) if (typeof v === "string" && v.length > 0) out[k] = v;
  }
  if (options.sideNames) {
    for (const [k, v] of Object.entries(options.sideNames)) if (typeof v === "string" && v.length > 0) out[k] = v;
  }
  return out;
}

function joinNames(names: string[]): string {
  if (names.length <= 1) return names[0] ?? "";
  if (names.length === 2) return names[0] + " and " + names[1];
  return names.slice(0, -1).join(", ") + ", and " + names[names.length - 1];
}

/** Inspect a record or header: is a disclosure required, is it present, who is involved. */
export function disclosureInfo(input: unknown, options: LabelOptions = {}): DisclosureInfo {
  const { header, record } = split(input);
  const participants: Participant[] = Array.isArray(header.participants) ? header.participants : [];
  const scope = effectiveScope(header);
  const agents = participants.filter((p) => isObj(p) && p.kind === "agent");
  const names = sideNameMap(header, options);
  const sides: string[] = [];
  const sideIds: string[] = [];
  for (const a of agents) {
    if (typeof a.side !== "string") continue;
    const s = names[a.side] ?? a.side;
    if (s && !sideIds.includes(a.side)) {
      sides.push(s);
      sideIds.push(a.side);
    }
  }
  const d = header.disclosure;
  const present = isObj(d) && d.agent_involved === true && typeof d.label === "string" && d.label.trim().length > 0;
  const seal = record?.seal && isHash(record.seal.final_hash) ? record.seal.final_hash : null;
  return {
    scope,
    required: scope === "external" && agents.length > 0,
    present,
    handoff_id: typeof header.handoff_id === "string" ? header.handoff_id : null,
    seal,
    agent_sides: sides,
    agent_side_ids: sideIds,
    agents: agents.map((a) => a.id),
    agent_count: agents.length,
    stored_label: isObj(d) && typeof d.label === "string" ? d.label : null,
  };
}

/** True if a disclosure is required and missing: outbound content must not be produced. */
export function disclosureMissing(input: unknown): boolean {
  const info = disclosureInfo(input);
  return info.required && !info.present;
}

function fillTemplate(t: string, sides: string): string {
  return t.split("{sides}").join(sides);
}

function chooseLabel(header: Header, info: DisclosureInfo, options: LabelOptions): string {
  const sides = joinNames(info.agent_sides) || "a participant";
  const w = options.wording;
  if (typeof w === "string") return fillTemplate(w, sides);
  if (w && typeof w === "object") {
    const t = info.agent_count === 1 ? (w.one ?? DEFAULT_DISCLOSURE_WORDING.one) : (w.many ?? DEFAULT_DISCLOSURE_WORDING.many);
    return fillTemplate(t, sides);
  }
  if (info.stored_label && info.stored_label.trim()) return info.stored_label;
  return fillTemplate(info.agent_count === 1 ? DEFAULT_DISCLOSURE_WORDING.one : DEFAULT_DISCLOSURE_WORDING.many, sides);
}

function verifyLine(info: DisclosureInfo): string {
  const id = info.handoff_id ?? "(unknown)";
  if (info.seal) {
    return "Shared record " + id + ", seal " + info.seal + ". Both sides can check this tamper-evident record with the agent-thread viewer or tekhnea-verify.";
  }
  return "Shared record " + id + " (not sealed yet). Both sides can check this tamper-evident record with the agent-thread viewer or tekhnea-verify.";
}

export function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

/** Header values must be printable ASCII; percent-encode anything else (UTF-8). */
export function encodeHeaderValue(s: string): string {
  let out = "";
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if (c >= 0x20 && c <= 0x7e && ch !== "%") out += ch;
    else for (const b of new TextEncoder().encode(ch)) out += "%" + b.toString(16).toUpperCase().padStart(2, "0");
  }
  return out;
}

/** Decode a value produced by encodeHeaderValue. */
export function decodeHeaderValue(s: string): string {
  return decodeURIComponent(s);
}

/**
 * Render the disclosure for every channel. Throws LabelError (fail closed) when the
 * handoff is external, involves an agent, and has no valid disclosure, or when a
 * full record is given and does not verify (unless requireValid is false).
 * When no agent is involved and there is no disclosure, returns null.
 */
export function renderLabel(input: unknown, options: LabelOptions = {}): RenderedLabel | null {
  const { header, record } = split(input);
  const info = disclosureInfo(input, options);
  if (info.required && !info.present) {
    throw new LabelError(
      "missing_disclosure",
      "External handoff " + (info.handoff_id ?? "") + " involves an agent (" + info.agents.join(", ") + ") but has no disclosure with agent_involved: true and a label. " +
        "Refusing to produce outbound content: external parties must be told an agent is involved.",
    );
  }
  if (record && (options.requireValid ?? true)) {
    const res = verifyRecord(record);
    if (!res.ok) {
      const e = res.errors[0]!;
      throw new LabelError(
        "record_invalid",
        "Record " + (info.handoff_id ?? "") + " does not verify (" + e.kind.toUpperCase() + (e.seq === null ? "" : " at event " + e.seq) + "). Refusing to produce outbound content from a record that fails verification.",
      );
    }
  }
  const d = header.disclosure;
  // Internal handoffs stay frictionless: label them only if they carry a disclosure
  // that says an agent is involved. External handoffs with agents always get labeled.

  if (!info.required && !info.present) return null;

  let label = chooseLabel(header, info, options);
  // The label must say which sides' agents are involved. If the stored or custom
  // wording does not name every such side, add them.
  const lower = label.toLowerCase();
  const unnamed = info.agent_sides.filter((s, k) => {
    if (lower.includes(s.toLowerCase())) return false;
    // A side given as a domain ("northwind.example") counts as named if the label
    // uses its name ("Northwind Traders").
    const raw = info.agent_side_ids[k] ?? s;
    const stem = raw.split(".")[0] ?? "";
    return !(stem.length >= 3 && raw.includes(".") && lower.includes(stem.toLowerCase()));
  });
  if (unnamed.length > 0 && info.agent_sides.length > 0) {
    label = label.replace(/\s+$/, "") + " Agents involved: " + joinNames(info.agent_sides) + ".";
  }
  const verify = verifyLine(info);
  const text = LABEL_MARKER + " " + label + "\n" + verify;
  const emailText = "-- \n" + LABEL_MARKER + " " + label + "\n" + verify;
  const emailHtml =
    '<div class="tekhnea-disclosure" style="margin-top:16px;padding:10px 12px;border-left:3px solid #5b6b8c;background:#f4f6fa;color:#1f2933;font:13px/1.45 -apple-system,Segoe UI,Helvetica,Arial,sans-serif">' +
    "<strong>AI agent involved.</strong> " + escapeHtml(label) + "<br>" +
    '<span style="color:#52606d">' + escapeHtml(verify) + "</span></div>";
  const markdown = "> **AI agent involved.** " + label + "  \n> " + verify;

  const http_headers: Record<string, string> = {
    "Tekhnea-Agent-Involved": "true",
    "Tekhnea-Record-Id": encodeHeaderValue(info.handoff_id ?? ""),
    "Tekhnea-Disclosure": encodeHeaderValue(label),
  };
  if (info.seal) http_headers["Tekhnea-Seal"] = info.seal;
  const meta: Record<string, unknown> = {
    agent_involved: true,
    record_id: info.handoff_id,
    seal: info.seal,
    label,
    agent_sides: info.agent_sides,
    agents: info.agents,
  };
  return { info, label, verify, text, email: { text: emailText, html: emailHtml }, markdown, http_headers, mcp_meta: { tekhnea: meta } };
}

export interface OutboundContent {
  /** The message with the plain-text label added (unchanged if no label applies). */
  text: string;
  label: RenderedLabel | null;
}

/**
 * Produce outbound plain-text content with the label attached. Fails closed:
 * throws LabelError for an external agent handoff without a disclosure.
 */
export function labelOutboundText(input: unknown, message: string, options: LabelOptions = {}): OutboundContent {
  const label = renderLabel(input, options);
  if (!label) return { text: message, label: null };
  const text =
    options.placement === "prefix"
      ? label.text + "\n\n" + message.replace(/^\s+/, "")
      : message.replace(/\s+$/, "") + "\n\n" + label.text;
  return { text, label };
}

/** Produce an outbound email body (text and HTML) with the disclosure footer. Fails closed. */
export function labelOutboundEmail(
  input: unknown,
  body: { text: string; html?: string },
  options: LabelOptions = {},
): { text: string; html: string | null; label: RenderedLabel | null } {
  const label = renderLabel(input, options);
  if (!label) return { text: body.text, html: body.html ?? null, label: null };
  return {
    text: body.text.replace(/\s+$/, "") + "\n\n" + label.email.text + "\n",
    html: body.html === undefined ? null : body.html + "\n" + label.email.html,
    label,
  };
}

function norm(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}

export interface LabelCheck {
  ok: boolean;
  /** What is missing, if anything. */
  missing: string[];
}

/**
 * Check that outbound content actually carries the label for this record.
 * For text channels, the content must contain the disclosure sentence, the record id,
 * and the seal (when sealed). For "http", pass the headers object, or an MCP message
 * whose _meta.tekhnea holds the metadata.
 * If the record requires no label, the check passes.
 */
export function checkOutboundLabel(
  input: unknown,
  content: string | Record<string, unknown>,
  channel: LabelChannel = "text",
  options: LabelOptions = {},
): LabelCheck {
  const label = renderLabel(input, options);
  if (!label) return { ok: true, missing: [] };
  const missing: string[] = [];
  if (channel === "http") {
    if (typeof content === "string") return { ok: false, missing: ["http headers object"] };
    const lower: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(content)) lower[k.toLowerCase()] = v;
    const metaObj = isObj(content._meta) ? (content._meta as Obj) : null;
    const meta = metaObj && isObj(metaObj.tekhnea) ? (metaObj.tekhnea as Obj) : isObj(content.tekhnea) ? (content.tekhnea as Obj) : null;
    if (meta) {
      if (meta.agent_involved !== true) missing.push("agent_involved: true");
      if (meta.record_id !== label.info.handoff_id) missing.push("record_id");
      if (label.info.seal && meta.seal !== label.info.seal) missing.push("seal");
      return { ok: missing.length === 0, missing };
    }
    if (String(lower["tekhnea-agent-involved"] ?? "").trim().toLowerCase() !== "true") missing.push("Tekhnea-Agent-Involved: true");
    if (decodeSafe(String(lower["tekhnea-record-id"] ?? "")) !== (label.info.handoff_id ?? "")) missing.push("Tekhnea-Record-Id");
    if (label.info.seal && String(lower["tekhnea-seal"] ?? "").trim() !== label.info.seal) missing.push("Tekhnea-Seal");
    return { ok: missing.length === 0, missing };
  }
  if (typeof content !== "string") return { ok: false, missing: ["text content"] };
  let hay = content;
  if (channel === "email_html") {
    hay = content
      .replace(/<[^>]*>/g, " ")
      .replace(/&amp;/g, "&")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'");
  }
  const stripMd = (s: string) => s.replace(/[`>]/g, "").replace(/[*][*]/g, "");
  if (channel === "markdown") hay = stripMd(hay);
  const h = norm(hay);
  const sentence = norm(channel === "markdown" ? stripMd(label.label) : label.label);
  if (!h.includes(sentence)) missing.push("disclosure sentence");
  if (label.info.handoff_id && !h.includes(label.info.handoff_id)) missing.push("record id");
  if (label.info.seal && !h.includes(label.info.seal)) missing.push("seal");
  return { ok: missing.length === 0, missing };
}

function decodeSafe(s: string): string {
  try {
    return decodeURIComponent(s.trim());
  } catch {
    return s.trim();
  }
}
