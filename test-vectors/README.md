# Test vectors for `tekhnea.handoff/v0`

These files let you build a compatible verifier in any language and check that it agrees with the reference verifier, `tekhnea-verify`.

The demo is an external handoff about invoice **INV-4471** between Northwind Traders and Fabrikam Components (handoff id `hnd_2026_invoice_4471_terms`). The clean record has 11 signed events and a signed seal. Each tampered copy changes it in one way.

## Files

| File | What it is | Expected result |
|---|---|---|
| `clean-net-terms.json` | The unmodified record | `PASS` (exit code 0) |
| `tampered-edited-message.json` | Event 5 rewritten after signing | `FAIL`, `EDITED at event 5` (exit code 1) |
| `tampered-deleted-event.json` | Event 7 (the counter-offer) removed | `FAIL`, `DELETED at event 8` (exit code 1) |
| `tampered-inserted-event.json` | A copy of event 3 pasted in as an extra turn | `FAIL`, `INSERTED at event 3` (exit code 1) |
| `tampered-reordered-events.json` | Event 8 moved before event 7 | `FAIL`, `REORDERED at event 8` (exit code 1) |
| `tampered-truncated-sealed.json` | Events 9-11 cut off, seal left in place | `FAIL`, `TRUNCATED at event 8` (exit code 1) |
| `tampered-bad-signature.json` | Signature on event 7 corrupted | `FAIL`, `BAD_SIGNATURE at event 7` (exit code 1) |
| `tampered-resigned-attacker-keys.json` | Event 9 rewritten and the whole record re-signed with attacker keys | `PASS` (exit code 0) without trusted keys; with `--require-signatures` the CLI warns. `FAIL`, `BAD_SIGNATURE at event 1` (exit code 1) with the original trusted keys |
| `expected.json` | Machine-readable expectations for every vector, plus the full reference `verifyRecord` result | |
| `trusted-keys.test-only.json` | **TEST-ONLY** public keys of the original participants, ready to pass to `--trusted-keys` | |
| `keys.test-only.json` | **TEST-ONLY** Ed25519 keys used to sign the vectors (same keys as `examples/demo-keys.json`) | |

> **TEST-ONLY KEYS.** The private keys in `keys.test-only.json` are intentionally public. They exist only so these vectors can be regenerated and checked. Never use them for anything real, and never trust signatures made with them.

## `expected.json`

```json
{
  "vectors": [
    {
      "file": "tampered-edited-message.json",
      "expected": {
        "ok": false,
        "result": "FAIL",
        "code": "EDITED",
        "event": 5,
        "exit_code": 1,
        "cli_output": ["FAIL  test-vectors/tampered-edited-message.json", "      EDITED at event 5", "..."]
      },
      "verifier_result": { "ok": false, "errors": [ ... ], "warnings": [], "summary": { ... } }
    }
  ]
}
```

- `code` is the error kind in upper case, as the CLI prints it: `EDITED`, `DELETED`, `INSERTED`, `REORDERED`, `TRUNCATED`, `BAD_SIGNATURE`, `BAD_HEADER`, `MALFORMED`. It is `null` for `PASS`.
- `event` is the event number printed after `at event`, or `null`.
- `verifier_result` is exactly what the library function `verifyRecord(record)` returns with default options. The wording of `message` is informative; a compatible verifier only needs to agree on `ok`, `code` and `event`.
- `trusted_keys_test_only` maps each participant id to its public key (`ed25519:` + base64url, no padding, of the 32 raw key bytes). Use these as `trustedKeys` if you want to check signatures against keys known independently of the record. The same file may instead list several keys per issuer, each with a `kid` and an optional `status` of `active` or `retired`. A retired key still verifies any record it signed, at any time; there is no time limit yet. Use retired only for normal rotation. If a key is compromised, remove it from the file. `--require-seal` trusts any issuer in the file that matches the record's `sealed_by`, so keep the file limited to the issuers you trust for that record.
- `seal_of_clean_record` is the clean record's seal `final_hash`. Use it as the independently held seal (`--seal`) if you want to test that check.

The main `expected` and `verifier_result` of every vector use **default options**: no expected seal, no trusted keys, signatures and seal not required. Some vectors also have `additional_checks`, each with library `options`, the equivalent `cli_args`, and its own expected results. CLI warnings are recorded in `expected.cli_output`; `verifier_result` remains the library result.

## How to check your verifier

1. Read [SPEC.md](../SPEC.md). The parts that most often differ between implementations:
   - **Canonical JSON** (SPEC section 4): RFC 8785 style. Object keys sorted by UTF-16 code units, no whitespace, shortest string escapes, non-ASCII kept as UTF-8, numbers as ECMAScript prints them. Duplicate object keys MUST be rejected as `malformed`.
   - **Hashes** (section 5): `header_hash = "sha256:" + hex(SHA-256(canonical(header)))`. An event's `hash` covers the event without its `hash` and `signature` fields. Event 1 links to the header hash; every later event links to the previous event's `hash`.
   - **Signatures** (section 7): Ed25519. An event signature signs the UTF-8 bytes of `"tekhnea.handoff/v0 event\n" + event.hash`. A seal signature signs `"tekhnea.handoff/v0 seal\n" + canonical({ final_hash, event_count, sealed_at, sealed_by })`.
   - **Seal** (section 8): fewer events than `seal.event_count` is `truncated`.
   - **Order of checks** (section 9): the verifier stops at the first break, so the reported event and kind depend on checking in the specified order.
2. Run your verifier on each record listed in `expected.json` with default options.
3. Compare with `expected.json`: same `ok`, same `code`, same `event`. Repeat for any `additional_checks` using the options given there.

To compare against the reference CLI:

```bash
npx github:tekhnea/agent-thread tekhnea-verify --json test-vectors/tampered-edited-message.json
```

## Regenerating

Most vectors are copies of `examples/`. The attacker-key vector is generated directly in this folder with deterministic test-only keys. `expected.json` is produced by the reference verifier:

```bash
npm run vectors:build
```

`test/test-vectors.test.ts` fails if the vectors, `expected.json`, or the keys drift from `examples/` or from what the verifier currently reports. CI runs it on every push.

## What a PASS does and does not prove

The format is **tamper-evident**: it makes later changes detectable, but it cannot make changes impossible. A hash chain alone shows that a record is internally consistent, but without a trusted, required seal anyone holding the file can rewrite the whole history, recompute every hash, strip signatures, and add a new seal, and the result still verifies. Real guarantees need `--require-seal` with signatures checked against keys you already trust, `--require-signatures` with those keys, and/or the seal `final_hash` held independently by both sides and compared. `--require-seal` trusts any issuer in the trusted-keys file that matches `sealed_by`, so keep that file limited to the issuers you trust for the record. See [SECURITY.md](../SECURITY.md) and the "What a PASS does NOT guarantee" section of the main README.
