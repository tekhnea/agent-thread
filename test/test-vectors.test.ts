import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyRecord, type VerifyOptions } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const vectorsDir = join(root, "test-vectors");
const cli = join(root, "dist", "src", "cli.js");

interface Expected {
  trusted_keys_test_only: Record<string, string>;
  seal_of_clean_record: string;
  vectors: {
    file: string;
    expected: { ok: boolean; result: string; code: string | null; event: number | null; exit_code: number; cli_output: string[] };
    verifier_result: unknown;
    additional_checks?: {
      cli_args: string[];
      options: VerifyOptions;
      expected: { ok: boolean; code: string | null; event: number | null; exit_code: number; cli_output: string[] };
      verifier_result: unknown;
    }[];
  }[];
}

const expected = JSON.parse(readFileSync(join(vectorsDir, "expected.json"), "utf8")) as Expected;

const FORGED = "tampered-resigned-attacker-keys.json";

test("test vectors: every listed record matches examples/ byte for byte", () => {
  assert.equal(expected.vectors.length, 8);
  for (const v of expected.vectors) {
    if (v.file === FORGED) continue; // generated directly into test-vectors/

    assert.equal(
      readFileSync(join(vectorsDir, v.file), "utf8"),
      readFileSync(join(root, "examples", v.file), "utf8"),
      v.file + " differs from examples/; run npm run vectors:build",
    );
  }
});

test("test vectors: no unlisted record files", () => {
  const listed = new Set(expected.vectors.map((v) => v.file));
  const present = readdirSync(vectorsDir).filter((f) => f.endsWith(".json") && f !== "expected.json" && f !== "keys.test-only.json" && f !== "trusted-keys.test-only.json");
  assert.deepEqual(present.sort(), [...listed].sort());
});

test("test vectors: verifier results match expected.json", () => {
  for (const v of expected.vectors) {
    const result = verifyRecord(readFileSync(join(vectorsDir, v.file), "utf8"));
    assert.deepEqual(result, v.verifier_result, v.file);
    assert.equal(result.ok, v.expected.ok, v.file);
    const first = result.errors[0];
    assert.equal(first ? first.kind.toUpperCase() : null, v.expected.code, v.file);
    assert.equal(first ? first.seq : null, v.expected.event, v.file);
  }
});

test("test vectors: CLI output and exit codes match expected.json", () => {
  for (const v of expected.vectors) {
    const run = spawnSync(process.execPath, [cli, "test-vectors/" + v.file], { cwd: root, encoding: "utf8" });
    assert.equal(run.status, v.expected.exit_code, v.file);
    assert.deepEqual(run.stdout.replace(/\n$/, "").split("\n"), v.expected.cli_output, v.file);
  }
});

test("test vectors: documented outcomes", () => {
  const got = Object.fromEntries(expected.vectors.map((v) => [v.file, v.expected.ok ? "PASS" : v.expected.code + " " + v.expected.event]));
  assert.deepEqual(got, {
    "clean-net-terms.json": "PASS",
    "tampered-edited-message.json": "EDITED 5",
    "tampered-deleted-event.json": "DELETED 8",
    "tampered-inserted-event.json": "INSERTED 3",
    "tampered-reordered-events.json": "REORDERED 8",
    "tampered-truncated-sealed.json": "TRUNCATED 8",
    "tampered-bad-signature.json": "BAD_SIGNATURE 7",
    "tampered-resigned-attacker-keys.json": "PASS",
  });
});

test("test vectors: keys are the demo keys and labeled test-only", () => {
  const vk = JSON.parse(readFileSync(join(vectorsDir, "keys.test-only.json"), "utf8"));
  const dk = JSON.parse(readFileSync(join(root, "examples", "demo-keys.json"), "utf8"));
  assert.match(vk.warning, /TEST-ONLY/);
  assert.deepEqual(vk.keys, dk.keys);
  for (const [id, k] of Object.entries(dk.keys as Record<string, { publicKey: string }>)) {
    assert.equal(expected.trusted_keys_test_only[id], k.publicKey);
  }
  const clean = JSON.parse(readFileSync(join(vectorsDir, "clean-net-terms.json"), "utf8"));
  assert.equal(expected.seal_of_clean_record, clean.seal.final_hash);
});
