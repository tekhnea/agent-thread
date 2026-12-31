import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  computeEventHash,
  generateActorKeyPair,
  headerHash,
  verifyRecord,
  type HandoffRecord,
} from "../src/index.js";
import { sealSigningBytes, signBytes } from "../src/crypto.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const cli = join(root, "dist", "src", "cli.js");
const cleanPath = join(root, "examples", "clean-net-terms.json");
const clean = JSON.parse(readFileSync(cleanPath, "utf8")) as HandoffRecord;
const trusted = JSON.parse(readFileSync(join(root, "test-vectors", "trusted-keys.test-only.json"), "utf8")) as Record<string, string>;
const demoKeys = JSON.parse(readFileSync(join(root, "examples", "demo-keys.json"), "utf8")) as {
  keys: Record<string, { privateKeyPem: string; publicKey: string }>;
};
const dir = mkdtempSync(join(tmpdir(), "agent-thread-require-seal-"));
after(() => rmSync(dir, { recursive: true, force: true }));

function run(args: string[]) {
  return spawnSync(process.execPath, [cli, ...args], { cwd: root, encoding: "utf8" });
}

function writeJson(name: string, value: unknown): string {
  const file = join(dir, name);
  writeFileSync(file, JSON.stringify(value, null, 2));
  return file;
}

function cloneRecord(): HandoffRecord {
  return structuredClone(clean);
}

function recomputeChain(record: HandoffRecord): void {
  let prev = headerHash(record.header);
  for (const event of record.events) {
    event.prev_hash = prev;
    event.hash = computeEventHash(event);
    prev = event.hash;
  }
  if (record.seal) {
    record.seal.final_hash = prev;
    record.seal.event_count = record.events.length;
  }
}

const keysFile = writeJson("participant-keys.json", trusted);
const sealSigner = clean.seal!.sealed_by!;
const sealKey = trusted[sealSigner]!;

test("QA-200: --require-seal without trusted keys is a usage error", () => {
  const r = run(["--require-seal", cleanPath]);
  assert.equal(r.status, 2, r.stdout + r.stderr);
  assert.match(r.stderr, /--require-seal needs --trusted-keys or --trusted-key/);
  assert.equal(run(["--require-trusted-seal", cleanPath]).status, 2);
});

test("QA-200: a genuine sealed record passes --require-seal with trusted keys", () => {
  const r = run(["--require-seal", "--trusted-keys", keysFile, cleanPath]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /^PASS/);
  const alias = run(["--require-trusted-seal", "--trusted-keys", keysFile, cleanPath]);
  assert.equal(alias.status, 0, alias.stdout + alias.stderr);
});

test("QA-200: seal signature removed fails under --require-seal", () => {
  const record = cloneRecord();
  delete record.seal!.signature;
  const file = writeJson("seal-signature-removed.json", record);
  const r = run(["--require-seal", "--trusted-keys", keysFile, file]);
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /FAIL/);
  assert.match(r.stdout, /BAD_SIGNATURE/);
  assert.equal(verifyRecord(record, { requireSeal: true, trustedKeys: trusted }).ok, false);
});

test("QA-200: seal signed by an untrusted key fails under --require-seal", () => {
  const record = cloneRecord();
  const attacker = generateActorKeyPair();
  record.seal!.signature = {
    alg: "ed25519",
    by: sealSigner,
    sig: signBytes(attacker.privateKeyPem, sealSigningBytes(record.seal!)),
  };
  const file = writeJson("untrusted-seal-key.json", record);
  const r = run(["--require-seal", "--trusted-keys", keysFile, file]);
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /BAD_SIGNATURE/);
});

test("QA-200: rewritten unsigned record with a recomputed chain fails under --require-seal", () => {
  const record = cloneRecord();
  const body = record.events[4]!.body as { text?: string };
  body.text = "FORGED CONTENT";
  for (const event of record.events) delete event.signature;
  delete record.seal!.signature;
  recomputeChain(record);
  const file = writeJson("rewritten-unsigned.json", record);
  const tekhneaKeys = writeJson("tekhnea-keys.json", { tekhnea: sealKey });
  const withParticipantKeys = run(["--require-seal", "--trusted-keys", keysFile, file]);
  assert.equal(withParticipantKeys.status, 1, withParticipantKeys.stdout + withParticipantKeys.stderr);
  const withIssuerFile = run(["--require-seal", "--trusted-keys", tekhneaKeys, file]);
  assert.equal(withIssuerFile.status, 1, withIssuerFile.stdout + withIssuerFile.stderr);
  assert.doesNotMatch(withIssuerFile.stdout, /^PASS/m);
  assert.equal(verifyRecord(record).ok, true, "without a required trusted seal the rewrite still looks consistent");
});

test("QA-200: a one-byte content edit fails under --require-seal", () => {
  const record = cloneRecord();
  const body = record.events[4]!.body as { text: string };
  body.text = body.text.slice(0, -1) + (body.text.endsWith("!") ? "?" : "!");
  const file = writeJson("one-byte-edit.json", record);
  const r = run(["--require-seal", "--trusted-keys", keysFile, file]);
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /EDITED/);
});

test("QA-202/204: a retired key still verifies an old record under --require-seal", () => {
  const rotated = generateActorKeyPair();
  const keys = {
    ...trusted,
    [sealSigner]: {
      keys: [
        { kid: "seal-2026", public_key: rotated.publicKey, status: "active" },
        { kid: "seal-2025", public_key: sealKey, status: "retired" },
      ],
    },
  };
  const file = writeJson("rotated-keys.json", keys);
  const r = run(["--require-seal", "--trusted-keys", file, cleanPath]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /^PASS/);

  const withKid = cloneRecord();
  withKid.seal!.signature!.kid = "seal-2025";
  const kidFile = writeJson("old-record-with-kid.json", withKid);
  const kidRun = run(["--require-seal", "--trusted-keys", file, kidFile]);
  assert.equal(kidRun.status, 0, kidRun.stdout + kidRun.stderr);

  const retiredOnly = writeJson("retired-legacy.json", { ...trusted, [sealSigner]: sealKey });
  assert.equal(run(["--require-seal", "--trusted-keys", retiredOnly, cleanPath]).status, 0);
});

test("QA-202/204: a trusted-keys entry for the wrong issuer id fails under --require-seal", () => {
  const wrong = writeJson("wrong-issuer.json", { tekhnea: sealKey, "other-issuer": sealKey });
  const r = run(["--require-seal", "--trusted-keys", wrong, cleanPath]);
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /FAIL/);
  assert.match(r.stdout, /BAD_SIGNATURE/);
  assert.doesNotMatch(r.stdout, /^PASS/m);

  const otherParticipant = writeJson("other-participant.json", {
    "fabrikam-ar-agent": trusted["fabrikam-ar-agent"],
  });
  const other = run(["--require-seal", "--trusted-keys", otherParticipant, cleanPath]);
  assert.equal(other.status, 1, other.stdout + other.stderr);
});

test("QA-200: matching a rotated key by kid rejects the wrong kid", () => {
  const record = cloneRecord();
  record.seal!.signature!.kid = "seal-missing";
  const keys = writeJson("kid-keys.json", {
    ...trusted,
    [sealSigner]: {
      keys: [{ kid: "seal-2025", public_key: sealKey, status: "retired" }],
    },
  });
  const file = writeJson("wrong-kid.json", record);
  const r = run(["--require-seal", "--trusted-keys", keys, file]);
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /BAD_SIGNATURE/);
});

test("QA-200: library requireSeal without trusted keys fails even if the seal is signed", () => {
  const res = verifyRecord(clean, { requireSeal: true });
  assert.equal(res.ok, false);
  assert.match(res.errors[0]!.message, /trusted keys/);
});

test("legacy demo private key still matches the trusted public key", () => {
  assert.equal(demoKeys.keys[sealSigner]!.publicKey, sealKey);
});
