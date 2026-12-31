# Tekhnea handoff record, version 0

Status: draft (v0). Format identifier: `tekhnea.handoff/v0`.

This format is the core of the agent-thread project (`@tekhnea/agent-thread`). The format identifier and its signature prefixes keep the name `tekhnea.handoff/v0`, so existing records, hashes, and signatures remain valid.

This document defines the **handoff record**: an append-only, hash-chained log of what happened in one handoff between people and AI agents, and how to verify that a copy of it has not been quietly changed.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as in RFC 2119.

## 1. Overview

A record is a JSON object:

```json
{
  "header": { ... },
  "events": [ ... ],
  "seal":   { ... }
}
```

- `header` (required): who is in the handoff, which sides they belong to, and whether an agent is involved.
- `events` (required): the append-only list of things that happened, in order. MAY be empty.
- `seal` (optional): a statement of the final hash and the number of events, optionally signed. Lets a verifier detect events removed from, or added to, the end.

These are the only allowed top-level fields. A record MUST NOT contain any other top-level field, and a verifier MUST reject such a record as `malformed`. Top-level fields other than `header`, `events` and `seal` are not covered by any hash, so accepting them would let unprotected content pass verification. Extensions MUST be placed inside `header`, a participant, or an event, where they are hashed.

Each event contains the hash of the event before it (`prev_hash`), so any change to an earlier event breaks the link. The first event links to the header.

## 2. Header

| Field | Type | Required | Meaning |
|---|---|---|---|
| `format` | string | yes | MUST be `"tekhnea.handoff/v0"`. |
| `handoff_id` | string | yes | Identifier of the handoff, unique within the system that created it. |
| `created_at` | string | yes | RFC 3339 timestamp. |
| `participants` | array | yes | Non-empty list of participants (below). |
| `scope` | `"internal"` \| `"external"` | no | Whether the handoff stays within one side or crosses to another party. If omitted, the scope is **external** when the participants belong to more than one distinct `side`, otherwise **internal**. |
| `disclosure` | object | conditional | Agent-involvement label (section 6). REQUIRED when the effective scope is external and any participant is an agent. |
| `goal` | string | no | What the handoff is for. Mirrors the hosted app's handoff goal. |

Participant:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | string | yes | Unique within the record. |
| `kind` | `"human"` \| `"agent"` | yes | Whether this participant is a person or an AI agent. |
| `side` | string | yes | The organization or party this participant belongs to, e.g. a domain like `"northwind.example"`. Two participants with different `side` values are on different sides, which makes the handoff external. |
| `display_name` | string | no | Human-readable name. |
| `on_behalf_of` | string | no | For agents: the participant id (or name) of the person or organization the agent acts for. |
| `public_key` | string | no | Ed25519 public key: `"ed25519:"` followed by the base64url encoding (no padding) of the 32 raw key bytes. |

Other header or participant fields are allowed as extensions. They are covered by the header hash.

## 3. Events

| Field | Type | Required | Meaning |
|---|---|---|---|
| `seq` | integer | yes | Position in the record, starting at 1 and increasing by 1 for each event. |
| `type` | string | yes | Event type, matching `^[a-z][a-z0-9_]*$`. |
| `actor` | string | yes | Participant id of who did this. MUST be listed in `header.participants`. |
| `actor_kind` | `"human"` \| `"agent"` | yes | MUST equal the `kind` of `actor` in the header. |
| `on_behalf_of` | string \| null | yes | Who the actor acts for, or `null`. |
| `ts` | string | yes | RFC 3339 timestamp of when it happened. |
| `body` | any JSON value | yes | Content of the event. Its shape depends on `type` (section 3.2). |
| `disclosure` | object | no | Per-event agent-involvement label (section 6). |
| `prev_hash` | hash | yes | Hash of the previous event, or the header hash for `seq` 1. |
| `hash` | hash | yes | Hash of this event (section 5). |
| `signature` | object | no | Ed25519 signature by the actor (section 7). |

A **hash** is the string `"sha256:"` followed by 64 lowercase hexadecimal characters.

Other event fields are allowed as extensions and are covered by the event hash.

**Timestamps.** `header.created_at`, `events[].ts` and `seal.sealed_at` MUST use `YYYY-MM-DDTHH:MM:SS`, optionally followed by a decimal point and 1 to 9 fractional digits, and end with `Z` or a numeric offset `+HH:MM` or `-HH:MM`. The date MUST exist in the Gregorian calendar (including its leap-year rules). Hours are 00–23 and minutes and seconds are 00–59; this format does not support leap seconds. Offsets range from 00 to 23 hours and 00 to 59 minutes. An invalid timestamp fails as `bad_header` for the header and `malformed` for an event or seal.

### 3.1 Event types

| Type | Meaning | Typical body fields |
|---|---|---|
| `opened` | The handoff was started. SHOULD be the first event. | `goal`, `summary` |
| `message` | A message, answer, note or summary posted in the handoff. | `text`, `summary`, `note`, `answers_seq` |
| `clarify` | A question asking for clarification. | `question` |
| `proposal` | A proposed outcome or terms. | `text`, `terms` |
| `counter` | A counter-proposal in reply to a proposal. | `text`, `terms` |
| `decision` | A decision or approval. Decisions that bind a party SHOULD be made by a `human` actor. | `decision`, `terms` |
| `escalation` | The work is handed to a person because it crossed a boundary. | `reason` (required), `text`, `question_for_human`, `escalate_to` |
| `file_ref` | A reference to a file shared in the handoff. | `name`, `media_type`, `size_bytes`, `sha256` |
| `closed` | The handoff ended. | `result`, `approved_by` |

Any other type matching the pattern is an **extension type**. Verifiers MUST accept extension types and check them like any other event.

An `escalation` event's `body` MUST be an object whose `reason` is one of:

- `"money"`: the step involves money, price, or payment terms.
- `"legal"`: the step involves legal terms, contracts, or compliance.
- `"low_confidence"`: the agent is not confident enough to continue on its own.
- `"human_request"`: a person asked to be involved.

### 3.2 Mapping from the hosted Tekhnea app

The hosted app stores a handoff's goal, summaries, notes, files, questions, answers, decisions and results, plus an activity record of who did what and when. These map onto v0 as follows:

| Hosted app item | Record v0 |
|---|---|
| Goal | `header.goal` and/or `opened` body `goal` |
| Summary, note | `message` with body `summary` / `note` |
| File | `file_ref` with `name`, `sha256`, etc. |
| Question | `clarify` with body `question` |
| Answer | `message` with body `text` and `answers_seq` pointing at the question |
| Decision | `decision` |
| Result | `closed` with body `result` |
| Activity record (who did what and when) | Every event: `actor`, `actor_kind`, `on_behalf_of`, `type`, `ts` |

The exact field names used inside `body` are conventions, not requirements, except `escalation.body.reason`.

## 4. Canonical JSON

Hashes are computed over a canonical JSON encoding so that two implementations produce the same bytes for the same data. Tekhnea Canonical JSON follows RFC 8785 (JSON Canonicalization Scheme, JCS) with the restrictions below.

1. **Objects**: `{`, then each member as `key ":" value`, separated by `","`, then `}`. Members are sorted by key, comparing keys as sequences of UTF-16 code units (the order of JavaScript's default string comparison `<`). Keys are serialized as JSON strings.
2. **Arrays**: `[`, elements in their original order separated by `","`, `]`.
3. **No whitespace** anywhere outside strings.
4. **Strings**: serialized as JSON strings with the shortest escapes: `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, and `\u00xx` (lowercase hex) for other control characters U+0000 to U+001F. All other characters, including non-ASCII, are emitted as-is. The result is encoded as **UTF-8**. Strings are not Unicode-normalized.
5. **Numbers**: serialized as ECMAScript `Number::toString` does (the same as `JSON.stringify`), as RFC 8785 requires. `-0` becomes `0`.
6. **Literals**: `true`, `false`, `null`.

Restrictions (a record that breaks one is rejected as `malformed`):

- `NaN` and `Infinity` are not allowed.
- Integers whose absolute value is greater than 2^53 − 1 (9007199254740991) are not allowed, because they cannot be represented exactly as IEEE-754 doubles and different parsers may round them differently. Write large integers, such as amounts in minor units, as strings.
- Strings containing lone surrogates are not allowed, because they have no UTF-8 encoding.
- Object properties whose value is `undefined` are omitted (as `JSON.stringify` does). This only matters when building records in memory.

**Nesting depth.** A record file or in-memory record MUST NOT contain more than 64 nested levels of objects and arrays. The outermost record object is depth 1. Brackets inside strings do not count. A deeper value is rejected as `malformed`, with a message that JSON nesting is too deep. The same limit applies to canonicalization.

**Encoding.** A record file MUST be valid UTF-8. Verifiers reading bytes MUST reject invalid UTF-8 as `malformed` and report an encoding error before parsing or checking hashes; invalid bytes MUST NOT be replaced with U+FFFD. A leading UTF-8 byte order mark is accepted and ignored. A validly encoded U+FFFD character within a JSON string is ordinary text.

**Duplicate keys.** A JSON text with duplicate object keys is rejected as `malformed`, because parsers disagree on which value wins. `JSON.parse` silently keeps the last one, so verifiers MUST parse record files with a parser that detects duplicates.

## 5. Hashes and chaining

- **Header hash**: `header_hash = "sha256:" + hex(SHA-256(UTF-8(canonical(header))))`. The header does not store its own hash.
- **Event hash**: `event.hash = "sha256:" + hex(SHA-256(UTF-8(canonical(event without the "hash" and "signature" fields))))`. The signature is left out so that it can sign the hash.
- **Genesis link**: the event with `seq` 1 MUST have `prev_hash = header_hash`.
- **Chain link**: the event with `seq` n > 1 MUST have `prev_hash` equal to the `hash` of the event with `seq` n − 1.

Because `prev_hash` is part of the hashed content, each event hash commits to everything before it.

## 6. Disclosure of agent involvement

A `disclosure` object has:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `agent_involved` | boolean | yes | `true` if an AI agent takes part in, or acts in, the handoff. |
| `label` | string | yes | Text to show to the other party, e.g. "AI agents are taking part in this handoff on behalf of Northwind Traders and Fabrikam Components." |
| `agents` | array of participant ids | no | Which participants are agents. |

- **Header disclosure** labels the whole handoff. If the effective scope is **external** and any participant has `kind: "agent"`, the header MUST contain a disclosure with `agent_involved: true` and a non-empty `label`. A verifier MUST fail such a record with `bad_header` otherwise.
- **Event disclosure** labels a single event. Producers SHOULD add it to every event written by an agent in an external handoff, so that each message an outside party reads carries the label.
- Because disclosure is inside the header or event, it is covered by the hashes: removing or changing the label after the fact breaks verification.

The record format makes the label part of the shared record. Section 6.2 describes when it is required and how to show it on each channel.

### 6.1 Optional disclosure fields

These optional fields MAY appear inside a `disclosure` object. They are additive: records without them stay valid, the format identifier stays `tekhnea.handoff/v0`, and because they sit inside the disclosure they are covered by the header hash (or the event hash).

| Field | Type | Meaning |
|---|---|---|
| `side_names` | object | Maps a participant `side` value to a human-readable name, e.g. `{ "northwind.example": "Northwind Traders" }`. Used when rendering labels, so outside parties see names rather than identifiers. Keys and values are strings. Renderers ignore entries that are not strings. |

Verifiers MUST ignore unknown fields inside `disclosure` apart from covering them in the hash, as for other extension fields.

## 6.2 Disclosure and labeling

This section says when an outside party must be told that an AI agent is involved, and how that disclosure SHOULD be shown on each channel the outside party sees. The reference implementation is `src/label.ts`.

### 6.2.1 When a label is required

A handoff is **external** when its effective scope is external (declared `scope: "external"`, or, if `scope` is omitted, participants belong to more than one `side`).

- If the handoff is external and **any** participant has `kind: "agent"`, a disclosure is REQUIRED. The header MUST contain `disclosure` with `agent_involved: true` and a non-empty `label` (section 6). A verifier MUST fail the record with `bad_header` otherwise.
- Internal handoffs (one side only) do not need a label, even when agents take part. A producer MAY still add one.
- External handoffs in which every participant is a `human` do not need a label.
- Producers SHOULD also put a `disclosure` on every event written by an agent in an external handoff.

### 6.2.2 Fail closed

A producer or sending tool MUST NOT send content to an outside party on behalf of an external handoff that involves an agent and lacks a valid disclosure. The reference function `renderLabel` (and `labelOutboundText`, `labelOutboundEmail`) throws instead of returning unlabeled content. It also refuses to produce outbound content from a full record that fails verification, unless that check is explicitly turned off.

Before sending, a tool SHOULD check that the outbound content actually carries the label (`checkOutboundLabel`): for text channels, the disclosure sentence, the record id, and the seal when the record is sealed; for HTTP and MCP, the headers or metadata below.

### 6.2.3 What the label says

The rendered label consists of:

1. The disclosure sentence: `disclosure.label` from the header, or, if a producer renders a default, the default wording below.
2. Which sides' agents are involved. If the sentence does not already name every side that has an agent participant, the renderer appends "Agents involved: <sides>." Side names come from `disclosure.side_names` when present, otherwise the `side` values.
3. How to check the shared record: the record id (`header.handoff_id`) and, when the record is sealed, the seal (`seal.final_hash`).

Default wording (plain and non-alarming, and overridable):

- one agent participant: "An AI agent is taking part in this handoff on behalf of {sides}."
- more than one: "AI agents are taking part in this handoff on behalf of {sides}."

Verification line:

- sealed: "Shared record {handoff_id}, seal {final_hash}. Both sides can check this tamper-evident record with the agent-thread viewer or tekhnea-verify."
- not sealed: "Shared record {handoff_id} (not sealed yet). Both sides can check this tamper-evident record with the agent-thread viewer or tekhnea-verify."

Describe the record as tamper-evident only.

### 6.2.4 Recommended rendering per channel

| Channel | Recommended rendering |
|---|---|
| Plain-text message (chat, SMS, agent-to-agent text) | A footer (or prefix) block: `[AI agent involved] <sentence>` on one line, then the verification line. |
| Email, text part | A footer after the body, starting with the signature separator `-- `, then the plain-text block. |
| Email, HTML part | A visually distinct footer block (border or background) with "AI agent involved." in bold, the sentence, and the verification line. Text MUST be HTML-escaped. |
| Markdown | A block quote: `> **AI agent involved.** <sentence>` then `> <verification line>`. |
| HTTP | Headers: `Tekhnea-Agent-Involved: true`, `Tekhnea-Record-Id: <handoff_id>`, `Tekhnea-Seal: <final_hash>` (when sealed), `Tekhnea-Disclosure: <sentence>`. Header values MUST be printable ASCII; other characters are percent-encoded as UTF-8. |
| MCP / JSON | A metadata object, e.g. in `_meta`: `{ "tekhnea": { "agent_involved": true, "record_id": ..., "seal": ... , "label": ..., "agent_sides": [...], "agents": [...] } }`. The human-readable label SHOULD still appear in the text content. |
| Shared record view | A prominent banner at the top of the record view, above the verdict, showing the sentence, the sides with agents, the record id and the seal. |

Machine-readable channels (HTTP, MCP) do not replace the visible label when a person reads the message.

### 6.2.5 Shared record

Both sides SHOULD receive the same record, or a standalone view of it (for example the HTML produced by `tekhnea-verify --render`), and SHOULD keep or exchange the seal `final_hash` separately so each side can confirm it is looking at the same record. See section 10.

## 7. Signatures (optional)

Signatures use **Ed25519** (RFC 8032).

```json
"signature": { "alg": "ed25519", "by": "<participant id>", "sig": "<base64url, no padding, 64 bytes>", "kid": "<optional key id>" }
```

- **Event signature**: `by` MUST equal the event's `actor`. The signed message is the UTF-8 encoding of `"tekhnea.handoff/v0 event\n" + event.hash`. The key is the `public_key` of `actor` in the header, unless the verifier is given trusted keys (section 9).
- **Seal signature**: `by` MUST equal `seal.sealed_by`. The signed message is the UTF-8 encoding of `"tekhnea.handoff/v0 seal\n" + canonical({ final_hash, event_count, sealed_at, sealed_by })` (omitting `sealed_by` if absent).
- The prefixes separate event signatures from seal signatures, so one can never be replayed as the other.
- **Optional `kid`**: a signature MAY carry a non-empty `kid` naming the key that signed. The key id is not part of the signed bytes. When the verifier has several trusted keys for that issuer, it MUST match by `kid` if `kid` is present.

If a signature is present it MUST verify. Events without signatures are allowed unless the verifier requires signatures.

## 8. Seal

| Field | Type | Required | Meaning |
|---|---|---|---|
| `final_hash` | hash | yes | `hash` of the last event, or the header hash if there are no events. |
| `event_count` | integer ≥ 0 | yes | Number of events in the record when it was sealed. |
| `sealed_at` | string | yes | RFC 3339 timestamp. |
| `sealed_by` | string | no | Participant id that sealed the record. Required if the seal is signed. |
| `signature` | object | no | Seal signature (section 7). |

A sealed record MUST NOT receive more events. After sealing:

- fewer events than `event_count` means events were removed from the end (`truncated`);
- more events than `event_count` means events were added after sealing (`inserted`);
- the same count but a different final hash means the seal or the record was altered (`edited`).

An unsigned seal can be recomputed by anyone who rewrites the record. A seal only anchors the record if it is signed by a key the checker trusts, or if its `final_hash` was shared through a separate channel (for example, each side keeps its own copy, or it is sent by email or published). Without a trusted, required seal, anyone can rewrite a record and it will still verify.

## 9. Verification

A verifier takes a record and optional inputs:

- `expectedSeal`: a `final_hash` obtained independently. The record MUST be sealed with exactly this value. The CLI option `--seal` MUST be `sha256:` followed by 64 lowercase hexadecimal characters; any other value (including uppercase hex) is a usage error with exit code 2.
- `trustedKeys`: public keys by issuer id, obtained independently. For this format the issuer id is the participant id that signed. Signatures are checked against these keys instead of the keys in the header, and an event by an issuer with a trusted key MUST be signed. Issuers without a trusted key are checked against the keys in the header.
- `requireSeal`: the record MUST be sealed, the seal hash MUST match, and the seal signature MUST be present and verify against a trusted key for the seal signer (`sealed_by`). `requireSeal` REQUIRES `trustedKeys`. `--require-seal` trusts any issuer in the trusted-keys file that matches the record's `sealed_by`. A trusted-keys entry filed under a different issuer id MUST NOT count as trusted for that seal.
- `requireSignatures`: fail if any event or the seal is unsigned. Without `trustedKeys`, this establishes only that the record is signed and internally consistent, not who signed it.

The reference CLI passes `--trusted-keys <file>` and repeatable `--trusted-key <participant id>=<ed25519:public key>` to `trustedKeys`. The file MUST be a non-empty JSON object. Invalid trusted-key input is a usage or file error (exit code 2). `--require-seal` without `--trusted-keys` or `--trusted-key` is a usage error (exit code 2). `--require-trusted-seal` is an alias for `--require-seal`.

Trusted-keys JSON shapes:

1. **Legacy single-key** (still accepted): each issuer id maps to one `"ed25519:..."` public key string.
2. **Rotated**: each issuer id maps to an object `{ "keys": [ ... ] }`, a list of key objects, or one key object. Each key object MUST have a key id (`kid`, or `key_id`) and a public key (`public_key`, or `key`). It MAY have `"status": "active"` or `"status": "retired"`, or `"retired": true`. A retired key MUST still verify **any** record it signed, at any time: this version has no time limit. `retired` is for normal rotation only. If a key is compromised, it MUST be removed from the trusted-keys file and MUST NOT be marked retired. A future version may add `retired_at` / `notAfter` checks.

Keys are matched by issuer id first. If the signature has a `kid` and the issuer has named keys, the verifier MUST use that key id. If the signature has no `kid`, the verifier MAY try every key listed for that issuer, including retired keys. A key listed under a different issuer id MUST NOT be used.

`--require-seal` trusts any issuer in the trusted-keys file that matches the record's `sealed_by`. Operators MUST keep a trusted-keys file limited to the issuers they actually trust for that record (for example, only `tekhnea` for Tekhnea exports) and MUST NOT merge unrelated issuers into one file.

When `--require-signatures` is used without trusted keys, the CLI prints a warning. It also warns when a passing record contains signatures by participants for whom no trusted key was supplied. If a trusted-key id matches no participant in the record, the verifier adds a warning naming that id, unless `--require-seal` is set and the seal cannot be verified against a trusted key for the seal signer: that case MUST fail. An unmatched key does not anchor the record.

It returns `{ ok, errors, warnings, summary }`. It stops at the **first** break and reports one error `{ seq, kind, message }`. `seq` is the event number where the problem was found, or `null` for record-level problems.

Procedure:

1. Decode file bytes as UTF-8 (failure: `malformed`), then parse the JSON strictly (reject duplicate keys and nesting deeper than 64 levels). Failure: `malformed`.
2. Check the record shape, rejecting unknown top-level fields (section 1), and the header (section 2), including the external disclosure rule (section 6). Failure: `bad_header` for header problems, `malformed` for shape problems.
3. If a seal is present, check its shape. Failure: `malformed`.
4. Walk the events in array order. For the event at position i (1-based), the expected `seq` is i. If a seal is present, only the first `seal.event_count` events are walked; any events after that are reported in step 5.
   1. `seq` missing or invalid: `malformed`.
   2. `seq` > expected: if the expected number appears later in the record, `reordered`; otherwise `deleted`.
   3. `seq` < expected: if this `seq` already appeared earlier, `inserted` (duplicate); if the expected number appears later, `reordered`; otherwise `inserted`.
   4. Check the event's fields (section 3). Failure: `malformed`.
   5. Recompute the event hash. Mismatch: `edited`.
   6. Check `prev_hash`. If it does not match: if a later event correctly links to the previous hash, `inserted`; else if this is event 1, `bad_header` (the header changed); else `edited` (for example, an event was removed and the numbering rewritten).
   7. Check the signature if present or required. Failure: `bad_signature`.
5. Check the seal (section 8): `truncated`, `inserted`, `edited`, or `bad_signature`. If `requireSeal` is set, a missing seal is `truncated`; a missing seal signature, a seal signer with no trusted key, or a seal signature that does not verify against that trusted key is `bad_signature`.
6. If `expectedSeal` is given: `truncated` if the record is unsealed, `edited` if the seal differs.

Error kinds: `edited`, `deleted`, `inserted`, `reordered`, `bad_signature`, `truncated`, `bad_header`, `malformed`.

Classification is best-effort. A tamperer who changes several things at once may be reported under a different kind, but the record will still fail.

## 10. Security considerations

- **Hash chain alone is consistency, not authenticity.** Anyone holding a record can rebuild it from scratch with different content and recompute every hash and an unsigned seal. The result verifies. Without a trusted, required seal, anyone can rewrite a record and it will still verify. Detecting this needs `--require-seal` with signatures by keys the checker trusts, `--require-signatures` with those trusted keys, or a seal `final_hash` that was shared or stored independently.
- **Keys in the header are claims.** A record carries the public keys it was signed with. A forger can put their own keys in the header and re-sign the entire record. Signatures establish who signed only if the checker knows which keys belong to which participants (`trustedKeys`, or the CLI options `--trusted-keys` and `--trusted-key`). An independently held seal (`--seal`) can also anchor the record's content.
- **Signatures can be stripped** from an unsigned-looking record unless signatures are required. `--require-seal` requires the seal signature and checks it against trusted keys.
- **A trusted-keys entry for the wrong issuer does not authenticate a seal.** Keys are bound to the issuer id. Under `--require-seal` that mismatch fails.
- **`--require-seal` trusts any matching issuer in the file.** The verifier accepts a seal signed by any issuer listed in the trusted-keys file whose id equals `sealed_by`. Keep the file limited to the issuers you actually trust for that record (for example, only `tekhnea` for Tekhnea exports). Do not merge unrelated issuers into one file.
- **Key rotation.** A trusted-keys file may list several keys per issuer, including retired keys. A retired key still verifies any record it signed, at any time, because there is no time limit yet. Use retired only for normal rotation. If a key is compromised, remove it from the trusted-keys file; do not mark it retired. A future version may add `retired_at` / `notAfter` checks. Match by key id when the signature carries one.
- **Truncation** of an unsealed record cannot be detected from the record alone.
- Describe the format as **tamper-evident**. It makes later changes detectable. It does not make a rewrite impossible.
- **Timestamps** are claims by the writer. The chain proves order, not wall-clock time.
- **Content is not judged.** Verification shows the record was not changed after it was written. It does not show that what was written was true, authorized, or agreed.
- **Files** referenced by `file_ref` are only protected if the body includes the file's hash and the file is checked against it.

## 11. Future versions

The format identifier carries the version. Later versions may add co-signatures by the other side, countersignatures or receipts from a neutral log, protocol messages for the multi-turn loop, and `retired_at` / `notAfter` checks on retired trusted keys. Unknown fields inside the header, participants and events are preserved and hashed, so adding optional fields there does not change how existing fields are verified. Adding a new top-level field requires a new format version, because v0 verifiers reject unknown top-level fields.
