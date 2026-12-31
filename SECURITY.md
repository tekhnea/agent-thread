# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub security advisories: open the **Security** tab of this repository and choose **Report a vulnerability** (https://github.com/tekhnea/agent-thread/security/advisories/new).

Please do not open a public issue for a suspected vulnerability. Include the record or input that triggers the problem, the version or commit, and what you expected to happen. We aim to acknowledge reports within a few days.

## Supported versions

agent-thread is a draft (v0). Only the latest commit on `main` is supported.

## Tamper-evident, and what that means

agent-thread makes later changes to a handoff record **detectable**. It does not make changes impossible, and it does not stop someone from producing a different record. Please describe it as tamper-evident.

## Threat model

What the verifier checks, and what it relies on:

- **Hash chain alone means consistency, not authenticity.** Each event's hash covers its content and the hash of the event before it, so editing, deleting, inserting or reordering events breaks the chain. But anyone who holds the record can **rewrite the whole record from scratch**, recompute every hash, and add a new seal. That rewritten record passes verification on its own.
- **Real guarantees need signatures checked against trusted keys.** If events and the seal are signed with Ed25519, and the verifier is given the participants' public keys from an independent source (`trustedKeys`, or `--trusted-keys <file>` / repeated `--trusted-key <id=key>` on the CLI), a rewritten record fails unless the attacker has those private keys. Public keys stored inside the record are only claims, because a forger can put their own keys there and re-sign the whole record. Obtain trusted keys separately from the record and include every participant. The CLI warns about signatures by participants who are missing from the trusted keys.
- **Real guarantees also need both sides holding the seal.** If each side keeps its own copy of the seal's `final_hash` (or it is exchanged through a separate channel), a rewritten record can be caught by comparing seals (`--seal sha256:...`), even without signatures. A seal that only lives inside the file proves nothing against a full rewrite.
- **Signatures can be stripped.** A record with its signatures removed looks like an unsigned record. Use `--require-signatures` when you expect event signatures. By itself, this option only proves internal consistency: the CLI warns that it does not prove who signed the record. Combine it with trusted keys to establish who signed.
- **`--require-seal` requires a trusted signed seal.** The record must be sealed, the seal hash must match, and the seal signature must verify against a key in `--trusted-keys` for the seal signer. `--require-seal` without trusted keys is a usage error. A trusted-keys entry filed under a different issuer id does not authenticate the seal. `--require-seal` trusts any issuer in the trusted-keys file that matches the record's `sealed_by`. Keep the file limited to the issuers you actually trust for that record (for example, only `tekhnea` for Tekhnea exports), and do not merge unrelated issuers into one file.
- **Retired keys are for normal rotation only.** A retired key still verifies any record it signed, at any time, because there is no time limit yet. If a key is compromised, remove it from the trusted-keys file; do not mark it retired. A future version may add `retired_at` / `notAfter` checks.
- **Unsealed records can lose events from the end** without detection.
- **Content is not judged.** Verification shows whether this copy is internally consistent, and, when a trusted seal or trusted signatures are required, whether it is the copy those keys sealed. It does not show that the content is true, that a person approved it, or that timestamps are accurate.

In short: without a trusted, required seal, anyone can rewrite a record and it will still verify. Treat a PASS as proof that nobody quietly changed this record **only if** the seal signature was checked against keys you trust (`--require-seal --trusted-keys`), the event signatures were checked against keys you trust, or the seal was compared with a copy held independently, ideally by both sides. The format is tamper-evident.
