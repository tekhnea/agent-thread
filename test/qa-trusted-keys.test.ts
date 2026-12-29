import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyRecord, type VerifyOptions } from "../src/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const cli = join(root, "dist", "src", "cli.js");
const clean = "test-vectors/clean-net-terms.json";
const forged = "test-vectors/tampered-resigned-attacker-keys.json";
const keysFile = "test-vectors/trusted-keys.test-only.json";
const expected = JSON.parse(readFileSync(join(root, "test-vectors", "expected.json"), "utf8"));
const trusted = expected.trusted_keys_test_only as Record<string, string>;
const dir = mkdtempSync(join(tmpdir(), "agent-thread-keys-"));
after(() => rmSync(dir, { recursive: true, force: true }));

function run(args: string[], input?: string) {
  return spawnSync(process.execPath, [cli, ...args], { cwd: root, encoding: "utf8", input });
}

test("QA-002: re-signed record passes with a warning without trusted keys and fails with them", () => {
  const vector = expected.vectors.find((v: { file: string }) => v.file === "tampered-resigned-attacker-keys.json");
  assert.equal(vector.additional_checks.length, 2);
  const [plain, anchored] = [run(["--require-signatures", forged]), run(["--require-signatures", "--trusted-keys", keysFile, forged])];
  assert.equal(plain.status, 0, plain.stderr);
  assert.match(plain.stdout, /WARNING:.*internal consistency, not who signed it/);
  assert.equal(anchored.status, 1, anchored.stderr);
  assert.match(anchored.stdout, /BAD_SIGNATURE at event 1/);
  assert.doesNotMatch(anchored.stdout, /WARNING/);

  for (const [i, c] of vector.additional_checks.entries()) {
    const text = readFileSync(join(root, forged), "utf8");
    const result = verifyRecord(text, c.options as VerifyOptions);
    assert.deepEqual(result, c.verifier_result);
    assert.equal(result.ok, i === 0);
    assert.equal(c.expected.code, i === 0 ? null : "BAD_SIGNATURE");
    const r = run([...c.cli_args, forged]);
    assert.equal(r.status, c.expected.exit_code);
    assert.deepEqual(r.stdout.replace(/\n$/, "").split("\n"), c.expected.cli_output);
  }
  assert.equal(run(["--trusted-keys", keysFile, forged]).status, 1);
});

test("QA-002: trusted key file and repeated --trusted-key accept the original record", () => {
  assert.deepEqual(JSON.parse(readFileSync(join(root, keysFile), "utf8")), trusted);
  const fromFile = run(["--require-signatures", "--trusted-keys=" + keysFile, clean]);
  assert.equal(fromFile.status, 0, fromFile.stderr);
  assert.doesNotMatch(fromFile.stdout, /WARNING/);

  const args = Object.entries(trusted).flatMap(([id, key], i) =>
    i % 2 === 0 ? ["--trusted-key", id + "=" + key] : ["--trusted-key=" + id + "=" + key]);
  const repeated = run(["--require-signatures", ...args, clean]);
  assert.equal(repeated.status, 0, repeated.stderr);
  assert.doesNotMatch(repeated.stdout, /WARNING/);
  assert.equal(run([...args, forged]).status, 1);

  const [first, ...rest] = Object.entries(trusted);
  const part = join(dir, "part.json");
  writeFileSync(part, JSON.stringify({ [first![0]]: first![1] }));
  const combined = run(["--trusted-keys", part, ...rest.flatMap(([id, key]) => ["--trusted-key", id + "=" + key]), "--require-signatures", "-"],
    readFileSync(join(root, clean), "utf8"));
  assert.equal(combined.status, 0, combined.stderr);
  assert.doesNotMatch(combined.stdout, /WARNING/);
});

test("QA-002: JSON and partial trusted keys report unanchored signatures", () => {
  const r = run(["--json", "--require-signatures", forged]);
  assert.equal(r.status, 0);
  assert.ok((JSON.parse(r.stdout).warnings as string[]).some((w) => /not who signed it/.test(w)));

  const partial = run(["--require-signatures", "--trusted-key", "dana-okafor=" + trusted["dana-okafor"], clean]);
  assert.equal(partial.status, 0, partial.stderr);
  assert.match(partial.stdout, /WARNING: no trusted key was given for/);

  const defaults = run([clean]);
  assert.equal(defaults.status, 0);
  assert.doesNotMatch(defaults.stdout, /WARNING/);
});

test("QA-002: invalid trusted-key input is a usage or file error", () => {
  const id = "dana-okafor";
  const key = trusted[id]!;
  const badFile = join(dir, "bad.json");
  const badContents = [
    "{", "[]", "null", "{}",
    JSON.stringify({ [id]: "not-a-key" }),
    JSON.stringify({ [id]: 3 }),
    JSON.stringify({ [id]: "ed25519:AAAA" }),
    JSON.stringify({ "": key }),
    '{"dana-okafor":"' + key + '","dana-okafor":"' + key + '"}',
    readFileSync(join(root, "test-vectors", "keys.test-only.json"), "utf8"),
  ];
  for (const content of badContents) {
    writeFileSync(badFile, content);
    const r = run(["--trusted-keys", badFile, clean]);
    assert.equal(r.status, 2, content + "\n" + r.stdout + r.stderr);
    assert.doesNotMatch(r.stdout, /PASS/);
    assert.doesNotMatch(r.stderr, /PRIVATE KEY/);
  }
  const cases = [
    ["--trusted-keys"],
    ["--trusted-keys=", clean],
    ["--trusted-keys", join(dir, "missing.json"), clean],
    ["--trusted-key"],
    ["--trusted-key", "missing-separator", clean],
    ["--trusted-key", "=" + key, clean],
    ["--trusted-key", id + "=", clean],
    ["--trusted-key", id + "=bad", clean],
    ["--trusted-keys", keysFile, "--trusted-key", id + "=" + key, clean],
    ["--trusted-key", "__proto__=bad", clean],
  ];
  for (const args of cases) {
    const r = run(args);
    assert.equal(r.status, 2, JSON.stringify(args) + " " + r.stdout + r.stderr);
  }
});
