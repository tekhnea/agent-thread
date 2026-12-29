import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../..", import.meta.url));
const cli = root + "dist/src/cli.js";
const file = "examples/clean-net-terms.json";
const seal = JSON.parse(readFileSync(root + file, "utf8")).seal.final_hash as string;
const run = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { cwd: root, encoding: "utf8" });

test("QA-004: malformed --seal is a usage error", () => {
  const invalid = ["not-a-hash", "sha256:" + seal.slice(7).toUpperCase(), seal.slice(7), seal.slice(0, -1), seal + "0", seal + "\n", "sha256:" + "g".repeat(64)];
  for (const value of invalid) {
    for (const args of [["--seal", value, file], ["--seal=" + value, file], ["--json", "--seal", value, file]]) {
      const r = run(...args);
      assert.equal(r.status, 2, JSON.stringify(args) + r.stdout + r.stderr);
      assert.match(r.stderr, /--seal must be sha256: followed by 64 lowercase hex characters/);
      assert.doesNotMatch(r.stdout + r.stderr, /EDITED/);
    }
  }
  assert.equal(run("--seal=", file).status, 2);
  assert.equal(run("--seal").status, 2);
});

test("QA-004: well-formed --seal still passes or reports a mismatch", () => {
  assert.equal(run("--seal", seal, file).status, 0);
  assert.equal(run("--seal=" + seal, file).status, 0);
  const mismatch = run("--seal", "sha256:" + "0".repeat(64), file);
  assert.equal(mismatch.status, 1);
  assert.match(mismatch.stdout, /EDITED/);
});
