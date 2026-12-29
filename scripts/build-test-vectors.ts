/**
 * Builds test-vectors/ from examples/ deterministically.
 * Run: npm run vectors:build
 */
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { computeEventHash, headerHash, verifyRecord, type HandoffRecord, type VerifyOptions } from "../src/index.js";
import { encodePublicKey, eventSigningBytes, sealSigningBytes, signBytes } from "../src/crypto.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const out = join(root, "test-vectors");
mkdirSync(out, { recursive: true });


const keys = JSON.parse(readFileSync(join(root, "examples", "demo-keys.json"), "utf8"));
const trustedKeys: Record<string, string> = {};
for (const [id, k] of Object.entries(keys.keys as Record<string, { publicKey: string }>)) trustedKeys[id] = k.publicKey;
const TRUSTED_FILE = "trusted-keys.test-only.json";
writeFileSync(join(out, TRUSTED_FILE), JSON.stringify(trustedKeys, null, 2) + "\n");

// Deterministic, intentionally public test-only keys representing an attacker.
function attackerKey(id: string) {
  const seed = createHash("sha256").update("agent-thread TEST-ONLY attacker key: " + id).digest();
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const privateKey = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  return { privateKey, publicKey: encodePublicKey(createPublicKey(privateKey)) };
}

function buildForged(): HandoffRecord {
  const r = JSON.parse(readFileSync(join(root, "examples", "clean-net-terms.json"), "utf8")) as HandoffRecord;
  for (const p of r.header.participants) {
    if (p.public_key !== undefined) p.public_key = attackerKey(p.id).publicKey;
  }
  r.events[8]!.body = { decision: "Forged decision: Fabrikam accepts net-90 for INV-4471." };
  let prev = headerHash(r.header);
  for (const e of r.events) {
    e.prev_hash = prev;
    e.hash = computeEventHash(e);
    e.signature = { alg: "ed25519", by: e.actor, sig: signBytes(attackerKey(e.actor).privateKey, eventSigningBytes(e.hash)) };
    prev = e.hash;
  }
  const seal = r.seal!;
  seal.final_hash = prev;
  seal.signature = {
    alg: "ed25519",
    by: seal.sealed_by!,
    sig: signBytes(attackerKey(seal.sealed_by!).privateKey, sealSigningBytes(seal)),
  };
  return r;
}

const FORGED = "tampered-resigned-attacker-keys.json";
writeFileSync(join(out, FORGED), JSON.stringify(buildForged(), null, 2) + "\n");

const cases: { file: string; description: string }[] = [
  { file: "clean-net-terms.json", description: "Unmodified record: 11 signed events, signed seal, external handoff with disclosure." },
  { file: "tampered-edited-message.json", description: "Event 5 (a message by fabrikam-ar-agent) had its text rewritten after signing." },
  { file: "tampered-deleted-event.json", description: "Event 7 (the supplier's counter-offer) was removed." },
  { file: "tampered-inserted-event.json", description: "A copy of event 3 was pasted in as an extra turn." },
  { file: "tampered-reordered-events.json", description: "Event 8 (the escalation) was moved before event 7 (the counter-offer)." },
  { file: "tampered-truncated-sealed.json", description: "Events 9-11, including both human decisions and the close, were cut off; the seal was left in place." },
  { file: "tampered-bad-signature.json", description: "One character of the signature on event 7 was changed." },
];


cases.push({
  file: FORGED,
  description: "Event 9 was rewritten, every participant key was replaced with attacker keys, and the whole chain and seal were recomputed and re-signed. Internally consistent, but not signed by the original participants.",
});

const cli = join(root, "dist", "src", "cli.js");

function check(file: string, args: string[] = [], options: VerifyOptions = {}) {
  const text = readFileSync(join(out, file), "utf8");
  const result = verifyRecord(text, options);
  const run = spawnSync(process.execPath, [cli, ...args, join("test-vectors", file)], { cwd: root, encoding: "utf8" });
  const first = result.errors[0];
  return {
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
}

const vectors = cases.map(({ file, description }) => {
  if (file !== FORGED) copyFileSync(join(root, "examples", file), join(out, file));
  const base = { file, description, ...check(file) };
  if (file !== FORGED) return base;
  return {
    ...base,
    additional_checks: [
      {
        description: "Required signatures without trusted keys: passes because the record is internally consistent, with a CLI warning.",
        cli_args: ["--require-signatures"],
        options: { requireSignatures: true },
        ...check(file, ["--require-signatures"], { requireSignatures: true }),
      },
      {
        description: "Required signatures checked against the original participants' independently held keys: fails.",
        cli_args: ["--require-signatures", "--trusted-keys", "test-vectors/" + TRUSTED_FILE],
        options: { requireSignatures: true, trustedKeys },
        ...check(file, ["--require-signatures", "--trusted-keys", "test-vectors/" + TRUSTED_FILE], { requireSignatures: true, trustedKeys }),
      },
    ],
  };
});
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

const clean = JSON.parse(readFileSync(join(out, "clean-net-terms.json"), "utf8"));

writeFileSync(
  join(out, "expected.json"),
  JSON.stringify(
    {
      format: "tekhnea.handoff/v0",
      verifier: "tekhnea-verify 0.1.0",
      note: "Each vector's expected and verifier_result fields use default options (no --seal, no trusted keys). additional_checks, when present, lists further checks with their options. 'code' is the error kind in upper case as printed by the CLI; 'event' is the event number the CLI prints after 'at event'.",
      trusted_keys_test_only: trustedKeys,
      seal_of_clean_record: clean.seal?.final_hash ?? null,
      vectors,
    },
    null,
    2,
  ) + "\n",
);
for (const v of vectors) console.log(v.file, "->", v.expected.result, v.expected.code ?? "", v.expected.event ?? "", "exit", v.expected.exit_code);
