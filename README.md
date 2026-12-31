# agent-thread

**agent-thread: let agents talk to each other, keep work moving, with a shared, tamper-evident thread both sides can verify.**

agent-thread is the open-source core of Tekhnea. Its core is the handoff record format, which stores the shared thread between agents, plus a verifier. The record format identifier remains `tekhnea.handoff/v0`, and the verifier command remains `tekhnea-verify`. If anyone edits, deletes, reorders, or inserts a turn in the record afterwards, the verifier catches it and says where.

- License: Apache-2.0
- Node.js 22 or newer
- No runtime dependencies (uses only Node's built-in `node:crypto`)
- Status: draft v0
- Availability: not yet published to npm; run it straight from GitHub with `npx` (see [Install](#install))
- Source: https://github.com/tekhnea/agent-thread

## Demo

The clean record passes. A copy with one rewritten message fails, and the verifier says where: `EDITED at event 5`.

![Terminal demo: the clean record passes, the edited copy fails with EDITED at event 5](docs/demo.gif)

The recording is also available as an asciicast: [docs/demo.cast](docs/demo.cast) (play it with `asciinema play docs/demo.cast`).

## For everyone: what this does

Think of a handoff record as the minutes of a conversation between agents (and the people they act for). Every entry is stamped with a fingerprint that depends on its own content **and** on the fingerprint of the entry before it. Change anything, and the fingerprints stop lining up. The checker recomputes them and points at the first entry that doesn't fit.

```
$ tekhnea-verify examples/clean-net-terms.json
PASS  examples/clean-net-terms.json
      11 events, sealed, 11 signed events, signed seal, external handoff
      handoff: hnd_2026_invoice_4471_terms
      disclosure: AI agents are taking part in this handoff on behalf of Northwind Traders and Fabrikam Components. People approve any change to payment terms.

$ tekhnea-verify examples/tampered-edited-message.json
FAIL  examples/tampered-edited-message.json
      EDITED at event 5
      Event 5 (message by fabrikam-ar-agent) was edited: its content does not match its stored hash (stored sha256:ad49adb9cc7e…, recomputed sha256:931747c0b21b…).
```

### What a PASS guarantees

A default PASS means the copy is **internally consistent**: the hash chain, any present signatures, and any present seal line up. The record is **tamper-evident**. Edited text, changed authors or timestamps, removed turns, swapped turns, and pasted-in turns break the chain of *that* copy.

- **If the record is sealed**, turns removed from the end, or added after sealing, are caught on that copy.
- **If entries are signed**, each signed entry has a valid signature for the key used to check it. This identifies the signer only if you supplied and trust that key independently.
- **If the handoff is external and an agent takes part**, the record carries a disclosure label saying an agent is involved. Removing the label breaks verification.
- **`--require-seal`** (alias `--require-trusted-seal`) is stricter: PASS then means a seal is present, its hash matches, and its signature verifies against a key in `--trusted-keys` for the seal signer. `--require-seal` trusts any issuer listed in the trusted-keys file whose id matches the record's `sealed_by`.

### What a PASS does NOT guarantee

Please read this before relying on a record.

- **Without a trusted, required seal, anyone can rewrite a record and it will still verify.** A hash chain alone does not stop someone rewriting the whole record from scratch. Anyone who has the file can write a new history, recompute every fingerprint, strip signatures, and add a new seal. That forgery passes a default check. To rule it out you need one of:
  - **`--require-seal` with trusted keys**, so the seal signature must verify against a key you already trust, or
  - **signatures** checked against keys you already know belong to the participants (`--trusted-keys keys.json` on the command line, or `trustedKeys` in the library), together with `--require-signatures`, or
  - **the seal shared separately**: each side keeps its own copy of the final fingerprint, or it is sent by email or published somewhere neither side controls, and then compared (`--seal sha256:...`).
- **Keys stored inside the record are only claims.** A forger can put their own keys in the header. Trust comes from knowing the keys independently.
- **Signatures can be removed.** A record with its signatures stripped looks like an unsigned record. Use `--require-signatures` if you expect event signatures. Without trusted keys, `--require-signatures` only checks that every entry and the seal are signed with the keys inside the record. It prints a warning: a pass shows internal consistency, not who signed it.
- **`--require-seal` without trusted keys is a usage error.** A seal that is only present, or only signed with a key taken from the record, does not stop a rewrite.
- **`--require-seal` trusts every issuer in the trusted-keys file that matches `sealed_by`.** Keep that file limited to the issuers you actually trust for the record you are checking (for example, only `tekhnea` for Tekhnea exports). Do not merge unrelated issuers into one file.
- **An unsealed record can lose entries from the end** without the checker noticing.
- **It does not prove the content is true**, that the person approved it, or that the timestamps are accurate. A default PASS shows internal consistency, not that this is the record the other side sealed.
- **It does not decide anything.** People still make decisions; the record just keeps an honest account of them.

## Install

`@tekhnea/agent-thread` is not yet published to npm. You can run the verifier straight from GitHub. You need Node.js 22 or newer and `git`.

```bash
npx github:tekhnea/agent-thread tekhnea-verify path/to/record.json
```

To try it on the demo records, clone the repo first and run it from inside the clone:

```bash
git clone https://github.com/tekhnea/agent-thread.git
cd agent-thread
npx github:tekhnea/agent-thread tekhnea-verify examples/clean-net-terms.json
npx github:tekhnea/agent-thread tekhnea-verify examples/tampered-edited-message.json
```

The equivalent explicit form, which also works, is `npx --package=github:tekhnea/agent-thread tekhnea-verify path/to/record.json`.

To pin a version, use a tag or commit: `npx github:tekhnea/agent-thread#<tag-or-commit> tekhnea-verify path/to/record.json`.

### From source

```bash
git clone https://github.com/tekhnea/agent-thread.git
cd agent-thread
npm ci             # installs the TypeScript compiler (development only) and builds
npm run demo       # builds the examples and checks each one
npm test           # runs the test suite
node dist/src/cli.js examples/clean-net-terms.json
```

### npm

Once published, the package will be installable as `@tekhnea/agent-thread`, and the verifier will run with `npx @tekhnea/agent-thread path/to/record.json`. It is not on npm yet.

The demo uses a realistic external handoff: Northwind Traders' purchasing agent and Fabrikam Components' receivables agent negotiate whether invoice INV-4471 is paid net-30 or net-45. They clarify, propose, and counter; the supplier's agent escalates to people because payment terms are a money decision; both people decide; the handoff closes and is sealed. Every entry is signed, and the header and the agents' entries carry the agent-involvement label.

| File | What was done to it | Result |
|---|---|---|
| `examples/clean-net-terms.json` | nothing | PASS |
| `examples/tampered-edited-message.json` | one answer rewritten | FAIL, EDITED at event 5 |
| `examples/tampered-deleted-event.json` | the counter-offer removed | FAIL, DELETED |
| `examples/tampered-reordered-events.json` | escalation moved before the counter-offer | FAIL, REORDERED |
| `examples/tampered-inserted-event.json` | an earlier message pasted in again | FAIL, INSERTED |
| `examples/tampered-truncated-sealed.json` | closing entries, including both human decisions, cut off | FAIL, TRUNCATED |
| `examples/tampered-bad-signature.json` | one signature corrupted | FAIL, BAD_SIGNATURE |

`examples/demo-keys.json` contains **demo-only, throwaway keys**. These private keys are public on purpose and are used only to generate the example records. Never use them for anything real, and never trust signatures made with them.

## Command line

Run it with `npx github:tekhnea/agent-thread tekhnea-verify <record.json>`, or after building from source with `node dist/src/cli.js <record.json>`.

```
tekhnea-verify [options] <record.json> [more.json ...]
```

| Option | Meaning |
|---|---|
| `--json` | Print the result as JSON |
| `--seal <sha256:...>` | Compare against a seal fingerprint you got independently: `sha256:` followed by 64 lowercase hex characters. A malformed value exits with code 2 |
| `--require-seal` | Fail unless a seal is present, its hash matches, and its signature verifies against a key in `--trusted-keys` for the seal signer (`sealed_by`). Trusts any issuer in the trusted-keys file that matches `sealed_by`. Requires `--trusted-keys` or `--trusted-key` (otherwise exit code 2). `--require-trusted-seal` is an alias |
| `--require-signatures` | Fail if any entry or the seal is unsigned. Combine with trusted keys to establish who signed |
| `--trusted-keys <file>` | Check signatures against independently obtained public keys in a JSON file (same as the library's `trustedKeys`). See the key-file shapes below |
| `--trusted-key <id=key>` | Trust one independently obtained public key for a participant. Repeat for more participants |
| `--render` | Write a standalone HTML share bundle with the record embedded (one record) |

Exit codes: `0` PASS, `1` FAIL, `2` usage error or unreadable file. Use `-` to read from standard input.

### Checking who signed

Create `trusted.json` with the public keys you received independently from the participants. Do not copy the keys from the record you are checking. Issuer ids are the participant ids that sign events and the seal.

Legacy single-key shape (still accepted):

```json
{
  "dana-agent": "ed25519:<base64url public key>"
}
```

Rotated shape, with several keys per issuer. Match signatures by `kid` when the signature carries one. A `retired` key still verifies **any** record it signed, at any time, because this version has no time limit. Use `retired` only for normal rotation. If a key is compromised, **remove** it from the trusted-keys file; do not mark it retired. A future version may add `retired_at` / `notAfter` checks:

```json
{
  "dana-agent": {
    "keys": [
      { "kid": "dana-2026", "public_key": "ed25519:<current key>", "status": "active" },
      { "kid": "dana-2025", "public_key": "ed25519:<previous key>", "status": "retired" }
    ]
  }
}
```

A list of those key objects, or a single `{ "kid", "public_key", "status" }` object, is also accepted. `key_id` is accepted as an alias for `kid`, `key` as an alias for `public_key`, and `"retired": true` as an alias for `"status": "retired"`.

```bash
node dist/src/cli.js --require-seal --trusted-keys trusted.json record.json
node dist/src/cli.js --require-signatures --trusted-keys trusted.json record.json
# or give keys directly:
node dist/src/cli.js --require-signatures --trusted-key 'dana-agent=ed25519:<public key>' record.json
```

Both options can be repeated and combined. Each issuer may be listed only once. An empty, unreadable or invalid key list exits with code 2. Warnings are included in `warnings` when using `--json`.

Trusted keys apply only to the issuer ids listed. A key filed under a different issuer id is not used for another participant's signature. Under `--require-seal`, the verifier trusts any issuer in the trusted-keys file that matches the record's `sealed_by`. If that signer has no trusted key, verification fails. Keep the file limited to the issuers you actually trust for that record (for example, only `tekhnea` for Tekhnea exports), and do not merge unrelated issuers into one file. Without `--require-seal`, if a trusted-key id matches no participant in the record, the CLI and the viewer warn and name that id. Such a key does not anchor the record, and the viewer does not show the record as confirmed by trusted keys. The CLI warns if other participants signed with keys taken from the record itself. Include every participant and use `--require-signatures` so that unsigned entries also fail.

To try this with the published test vectors:

```bash
node dist/src/cli.js --require-signatures test-vectors/tampered-resigned-attacker-keys.json
# PASS, with a warning: internally consistent, but signer identity is not established
node dist/src/cli.js --require-signatures --trusted-keys test-vectors/trusted-keys.test-only.json test-vectors/tampered-resigned-attacker-keys.json
# FAIL, BAD_SIGNATURE at event 1
```

## Library

```ts
import {
  createRecord,
  appendEvent,
  sealRecord,
  verifyRecord,
  generateActorKeyPair,
} from "@tekhnea/agent-thread";

const buyer = generateActorKeyPair(); // { privateKeyPem, publicKey }

let record = createRecord({
  scope: "external",
  participants: [
    { id: "dana", kind: "human", side: "northwind.example" },
    { id: "dana-agent", kind: "agent", side: "northwind.example", on_behalf_of: "dana", public_key: buyer.publicKey },
    { id: "sam", kind: "human", side: "fabrikam.example" },
  ],
});

record = appendEvent(record, { type: "opened", actor: "dana-agent", body: { goal: "Agree terms for INV-4471" } }, { privateKey: buyer.privateKeyPem });
record = appendEvent(record, { type: "proposal", actor: "dana-agent", body: { terms: { payment_terms: "net-45" } } }, { privateKey: buyer.privateKeyPem });
record = appendEvent(record, { type: "escalation", actor: "dana-agent", body: { reason: "money", question_for_human: "Accept net-45?" } }, { privateKey: buyer.privateKeyPem });
record = sealRecord(record, { sealed_by: "dana-agent", privateKey: buyer.privateKeyPem });

const result = verifyRecord(record /*, { expectedSeal, trustedKeys, requireSeal, requireSignatures } */);
// requireSeal needs trustedKeys and a seal signature that verifies against the seal signer's trusted key.
// { ok: boolean, errors: [{ seq, kind, message }], warnings: string[], summary: {...} }
```

`verifyRecord` accepts a record object, the JSON text of a file, or the file's bytes (`Uint8Array`), which must be valid UTF-8. `createRecord`, `appendEvent` and `sealRecord` return new objects and never modify their input.

Error kinds: `edited`, `deleted`, `inserted`, `reordered`, `bad_signature`, `truncated`, `bad_header`, `malformed`. The verifier stops at the first break and classifies it as best it can:

| What it sees | Kind |
|---|---|
| An entry's number is skipped and the missing number appears nowhere | `deleted` |
| Entry numbers are out of order | `reordered` |
| An entry number is repeated, or an entry doesn't link back but a later one does | `inserted` |
| An entry's content doesn't match its fingerprint, or the link to the previous entry is broken | `edited` |
| The first entry doesn't link to the header, the header is invalid, or an external agent handoff has no disclosure | `bad_header` |
| A signature doesn't verify | `bad_signature` |
| The seal covers more entries than are present | `truncated` |
| The file isn't valid UTF-8, isn't valid JSON, has unknown top-level fields, duplicate keys, is nested more than 64 levels deep, or an entry is missing required fields | `malformed` |

## External handoffs: agent labeling and the shared record

When a handoff leaves the company and an AI agent takes part, the other side is always told. The record itself must carry the disclosure (verification fails with `bad_header` otherwise), and the labeling module puts that disclosure on whatever the other side receives.

```ts
import { labelOutboundText, labelOutboundEmail, renderLabel, checkOutboundLabel } from "@tekhnea/agent-thread";

const out = labelOutboundText(record, "Hi Sam, could we move INV-4471 to net-45?");
// Hi Sam, could we move INV-4471 to net-45?
//
// [AI agent involved] AI agents are taking part in this handoff on behalf of Northwind Traders and Fabrikam Components. ...
// Shared record hnd_2026_invoice_4471_terms, seal sha256:2e7fba9e... Both sides can check this tamper-evident record ...

const label = renderLabel(record);
label.email.html;    // HTML email footer
label.markdown;      // "> **AI agent involved.** ..."
label.http_headers;  // Tekhnea-Agent-Involved: true, Tekhnea-Record-Id, Tekhnea-Seal, Tekhnea-Disclosure
label.mcp_meta;      // { tekhnea: { agent_involved: true, record_id, seal, label, agent_sides, agents } }

checkOutboundLabel(record, out.text); // { ok: true, missing: [] }
```

- **Fail closed.** For an external handoff with an agent and no disclosure, these functions throw a `LabelError` instead of returning unlabeled content. They also refuse a record that fails verification.
- **Internal handoffs stay unlabeled** unless they carry a disclosure of their own.
- **Default wording:** "An AI agent is taking part in this handoff on behalf of {sides}." (or "AI agents are ..."), followed by the record id and seal. A label stored in the record is used as written, and `wording` overrides either. If the wording does not name the sides whose agents take part, they are added.
- `checkOutboundLabel` tells you if an outgoing message lost its label.

### Shared record view

[viewer/index.html](viewer/index.html) is a single static HTML file. Open it in a browser, then choose or paste a record JSON. It checks the record in the browser with WebCrypto (SHA-256 and Ed25519), uploads nothing, and shows the disclosure banner, the verdict (PASS, or the failure code and event), the participants by side, the timeline and the seal. Its results match `tekhnea-verify` on every [test vector](test-vectors/), including the attacker re-signed record and the edge cases. The browser verifier is generated from the same source as the command-line verifier (`npm run viewer:build`), and the tests fail if the two drift apart.

By itself, the viewer checks internal consistency only. A PASS without anything to compare against is shown in amber as **PASS (consistency only)**, with this note next to the verdict: "Checked for internal consistency only. Add the other side's keys or the seal you were given to confirm who signed it." Without a trusted, required seal, anyone can rewrite a record and it will still verify. Under **Confirm who signed it**, you can paste or load trusted public keys (the same JSON format as `test-vectors/trusted-keys.test-only.json`, the rotated key-list format, and `--trusted-keys`) and paste a seal you received separately. A PASS confirmed that way is shown in green as **PASS (confirmed with ...)**. With the trusted keys, the attacker re-signed record fails with `BAD_SIGNATURE at event 1`. A seal that does not match fails, and a malformed seal is reported as an input error.

To send both sides the same file, export a share bundle with the record embedded:

```bash
tekhnea-verify --render examples/clean-net-terms.json > record.html
```

The other side opens `record.html` and sees the same record and the same verdict. The command still writes the bundle when the record fails, and exits with the verifier's exit code. Checking signatures in the browser needs Ed25519 support in WebCrypto (current Chrome, Edge, Firefox and Safari).

## Record format

See [SPEC.md](SPEC.md) for the full definition: header, events, canonical JSON, hashing, signatures, seals, disclosure and labeling, and verification rules.

In short, a record has a **header** (format `tekhnea.handoff/v0`, handoff id, participants with `kind` human or agent and a `side`, optional public keys, disclosure), an append-only list of **events** (`seq`, `type`, `actor`, `actor_kind`, `on_behalf_of`, `ts`, `body`, `prev_hash`, `hash`, optional `signature`), and an optional **seal**. These are the only allowed top-level fields; any other top-level field fails as `malformed`, because it would not be covered by a hash. Put extensions inside the header or an event.

Event types: `opened`, `message`, `clarify`, `proposal`, `counter`, `decision`, `escalation`, `file_ref`, `closed`, plus any extension type. An `escalation` carries `body.reason`: `money`, `legal`, `low_confidence`, or `human_request`.

These types cover what the hosted Tekhnea app already stores: goal, summaries, notes, files, questions, answers, decisions, results, and the activity record of who did what and when (every event records actor, type and time).

## Project layout

```
src/          library and CLI (TypeScript)
test/         node:test suite
examples/     clean record, tampered copies, demo keys
test-vectors/ published test vectors and expected results for other verifiers
scripts/      builds the examples and test vectors, and runs the demo
docs/         terminal demo (GIF and asciicast)
viewer/       shared-record viewer: index.html (built), template.html, verifier.js (generated), webcrypto-shim.js
SPEC.md       record format v0
```

## Test vectors

[test-vectors/](test-vectors/) publishes the clean record, tampered copies (including a record fully re-signed with attacker keys), the expected verifier result for each (result code and event number) as JSON, and the test-only keys. Use them to build a compatible verifier in another language.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Please report security issues privately, as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
