/**
 * Builds test-vectors/ from examples/ deterministically.
 * Run: npm run vectors:build
 */
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { verifyRecord } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const out = join(root, "test-vectors");
mkdirSync(out, { recursive: true });

const cases: { file: string; description: string }[] = [
  { file: "clean-net-terms.json", description: "Unmodified record: 11 signed events, signed seal, external handoff with disclosure." },
  { file: "tampered-edited-message.json", description: "Event 5 (a message by fabrikam-ar-agent) had its text rewritten after signing." },
  { file: "tampered-deleted-event.json", description: "Event 7 (the supplier's counter-offer) was removed." },
  { file: "tampered-inserted-event.json", description: "A copy of event 3 was pasted in as an extra turn." },
  { file: "tampered-reordered-events.json", description: "Event 8 (the escalation) was moved before event 7 (the counter-offer)." },
  { file: "tampered-truncated-sealed.json", description: "Events 9-11, including both human decisions and the close, were cut off; the seal was left in place." },
  { file: "tampered-bad-signature.json", description: "One character of the signature on event 7 was changed." },
];

const cli = join(root, "dist", "src", "cli.js");
const vectors = cases.map(({ file, description }) => {
  copyFileSync(join(root, "examples", file), join(out, file));
  const text = readFileSync(join(out, file), "utf8");
  const result = verifyRecord(text);
  const run = spawnSync(process.execPath, [cli, join("test-vectors", file)], { cwd: root, encoding: "utf8" });
  const first = result.errors[0];
  return {
    file,
    description,
    expected: {
      ok: result.ok,
      result: result.ok ? "PASS" : "FAIL",
      code: first ? first.kind.toUpperCase() : null,
      event: first ? first.seq : null,
      exit_code: run.status,
      cli_output: run.stdout.replace(/\n$/, "").split("\n"),
    },
    verifier_result: result,
  };
});

const keys = JSON.parse(readFileSync(join(root, "examples", "demo-keys.json"), "utf8"));
writeFileSync(
  join(out, "keys.test-only.json"),
  JSON.stringify(
    {
      warning:
        "TEST-ONLY KEYS. These Ed25519 private keys are intentionally public and exist only so the test vectors can be regenerated and checked. Never use them for anything real, and never trust signatures made with them.",
      same_as: "examples/demo-keys.json",
      keys: keys.keys,
    },
    null,
    2,
  ) + "\n",
);

const trustedKeys: Record<string, string> = {};
for (const [id, k] of Object.entries(keys.keys as Record<string, { publicKey: string }>)) trustedKeys[id] = k.publicKey;
const clean = JSON.parse(readFileSync(join(out, "clean-net-terms.json"), "utf8"));

writeFileSync(
  join(out, "expected.json"),
  JSON.stringify(
    {
      format: "tekhnea.handoff/v0",
      verifier: "tekhnea-verify 0.1.0",
      note: "Each vector is verified with default options (no --seal, no trusted keys). 'code' is the error kind in upper case as printed by the CLI; 'event' is the event number the CLI prints after 'at event'.",
      trusted_keys_test_only: trustedKeys,
      seal_of_clean_record: clean.seal?.final_hash ?? null,
      vectors,
    },
    null,
    2,
  ) + "\n",
);
for (const v of vectors) console.log(v.file, "->", v.expected.result, v.expected.code ?? "", v.expected.event ?? "", "exit", v.expected.exit_code);
