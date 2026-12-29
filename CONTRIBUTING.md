# Contributing to agent-thread

Thanks for helping. agent-thread is the open-source core of [Tekhnea](https://tekhnea.com): the `tekhnea.handoff/v0` handoff record format and the `tekhnea-verify` verifier. It lets agents talk to each other and keep work moving, with a shared, tamper-evident thread both sides can verify.

## Ground rules

- Be respectful and constructive.
- Please describe it as **tamper-evident**: the format makes changes detectable, but it does not make them impossible. The format makes changes detectable; it does not make them impossible. See [SECURITY.md](SECURITY.md).
- Report security problems privately, as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Development

You need Node.js 22 or newer. There are no runtime dependencies; TypeScript is the only development dependency.

```bash
git clone https://github.com/tekhnea/agent-thread.git
cd agent-thread
npm ci
npm test              # builds and runs the test suite
npm run demo          # rebuilds examples/ and verifies each one
npm run vectors:build # regenerates test-vectors/ from examples/
```

## Making a change

1. Open an issue first for anything beyond a small fix, especially changes to the record format.
2. Fork the repo and create a branch.
3. Make the change, and add or update tests.
4. Run `npm test && npm run demo`, and make sure `git diff --exit-code` is clean afterwards. CI runs the same checks, so generated files in `examples/` and `test-vectors/` must be committed if they change.
5. Open a pull request that explains what changed and why.

## Changes to the record format

The format identifier `tekhnea.handoff/v0` is a compatibility promise. Changes that would make an existing valid record fail, or change its hashes or signatures, need a new format version. Adding optional fields inside the header, participants or events is fine, because unknown fields there are preserved and hashed. Unknown top-level fields are rejected. If you are unsure, open a "Spec question" issue.

Published test vectors live in [`test-vectors/`](test-vectors/). If you are writing a verifier in another language, results that disagree with the vectors are very welcome as issues.

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
