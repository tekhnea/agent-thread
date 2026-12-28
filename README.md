# agent-thread

**agent-thread: let agents talk to each other, keep work moving, with a shared, tamper-evident thread both sides can verify.**

agent-thread is the open-source core of Tekhnea. Its core is the handoff record format, which stores the shared thread between agents, plus a verifier. The record format identifier remains `tekhnea.handoff/v0`, and the verifier command remains `tekhnea-verify`. If anyone edits, deletes, reorders, or inserts a turn in the record afterwards, the verifier catches it and says where.

- License: Apache-2.0
- Node.js 22 or newer
- No runtime dependencies (uses only Node's built-in `node:crypto`)
- Status: draft v0
- Availability: not yet published to npm; install from source
- Source: https://github.com/tekhnea/agent-thread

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

- **Nothing in the record was changed after it was written**, unless the whole record was rebuilt (see below). Edited text, changed authors or timestamps, removed turns, swapped turns, and pasted-in turns all break the chain.
- **If the record is sealed**, turns removed from the end, or added after sealing, are caught too.
- **If entries are signed**, each signed entry was written by the holder of that participant's key, and can't be changed without breaking the signature.
- **If the handoff is external and an agent takes part**, the record carries a disclosure label saying an agent is involved. Removing the label breaks verification.

### What a PASS does NOT guarantee

Please read this before relying on a record.

- **A hash chain alone does not stop someone rewriting the whole record from scratch.** Anyone who has the file can write a new history, recompute every fingerprint, and add a new seal. That forgery passes on its own. To rule it out you need one of:
  - **signatures** checked against keys you already know belong to the participants (`trustedKeys`), or
  - **the seal shared separately**: each side keeps its own copy of the final fingerprint, or it is sent by email or published somewhere neither side controls, and then compared (`--seal sha256:...`).
- **Keys stored inside the record are only claims.** A forger can put their own keys in the header. Trust comes from knowing the keys independently.
- **Signatures can be removed.** A record with its signatures stripped looks like an unsigned record. Use `--require-signatures` if you expect signatures.
- **An unsealed record can lose entries from the end** without the checker noticing. Use `--require-seal` if you expect a seal.
- **It does not prove the content is true**, that the person approved it, or that the timestamps are accurate. It proves the record is the one that was written.
- **It does not decide anything.** People still make decisions; the record just keeps an honest account of them.

## Try it

`@tekhnea/agent-thread` is not yet published to npm; install from source:

```bash
git clone https://github.com/tekhnea/agent-thread.git
cd agent-thread
npm ci             # installs the TypeScript compiler (development only)
npm run build
npm run demo       # builds the examples and checks each one
npm test           # runs the test suite
```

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

After building from source, run `node dist/src/cli.js <record.json>`.

```
tekhnea-verify [options] <record.json> [more.json ...]
```

| Option | Meaning |
|---|---|
| `--json` | Print the result as JSON |
| `--seal <sha256:...>` | Compare against a seal fingerprint you got independently |
| `--require-seal` | Fail if the record is not sealed |
| `--require-signatures` | Fail if any entry or the seal is unsigned |

Exit codes: `0` PASS, `1` FAIL, `2` usage error or unreadable file. Use `-` to read from standard input.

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
// { ok: boolean, errors: [{ seq, kind, message }], warnings: string[], summary: {...} }
```

`verifyRecord` accepts a record object or the JSON text of a file. `createRecord`, `appendEvent` and `sealRecord` return new objects and never modify their input.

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
| The file isn't valid JSON, has duplicate keys, or an entry is missing required fields | `malformed` |

## Record format

See [SPEC.md](SPEC.md) for the full definition: header, events, canonical JSON, hashing, signatures, seals, disclosure, and verification rules.

In short, a record has a **header** (format `tekhnea.handoff/v0`, handoff id, participants with `kind` human or agent and a `side`, optional public keys, disclosure), an append-only list of **events** (`seq`, `type`, `actor`, `actor_kind`, `on_behalf_of`, `ts`, `body`, `prev_hash`, `hash`, optional `signature`), and an optional **seal**.

Event types: `opened`, `message`, `clarify`, `proposal`, `counter`, `decision`, `escalation`, `file_ref`, `closed`, plus any extension type. An `escalation` carries `body.reason`: `money`, `legal`, `low_confidence`, or `human_request`.

These types cover what the hosted Tekhnea app already stores: goal, summaries, notes, files, questions, answers, decisions, results, and the activity record of who did what and when (every event records actor, type and time).

## Project layout

```
src/          library and CLI (TypeScript)
test/         node:test suite
examples/     clean record, tampered copies, demo keys
scripts/      builds the examples and runs the demo
SPEC.md       record format v0
```

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
