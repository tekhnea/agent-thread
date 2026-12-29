import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRecord, sealRecord, verifyRecord } from "../src/index.js";

const root = fileURLToPath(new URL("../..", import.meta.url));
const cli = root + "dist/src/cli.js";
const original = readFileSync(root + "examples/clean-net-terms.json");

test("QA-007: invalid UTF-8 is reported as an encoding error", () => {
  const dir = mkdtempSync(join(tmpdir(), "agent-thread-utf8-"));
  try {
    const at = original.indexOf(Buffer.from("Northwind"));
    assert.ok(at > 0);
    const invalid = [
      [0xff],
      [0xc0, 0xaf],             // overlong encoding
      [0xe2, 0x82],             // truncated sequence
      [0xed, 0xa0, 0x80],       // encoded surrogate
      [0xf4, 0x90, 0x80, 0x80], // above U+10FFFF
    ];
    for (const seq of invalid) {
      const bytes = Buffer.concat([original.subarray(0, at), Buffer.from(seq), original.subarray(at + 1)]);
      const res = verifyRecord(new Uint8Array(bytes));
      assert.equal(res.ok, false);
      assert.deepEqual(res.errors, [{ seq: null, kind: "malformed", message: "File is not valid UTF-8: invalid encoding." }]);

      const file = join(dir, "bad.json");
      writeFileSync(file, bytes);
      for (const r of [
        spawnSync(process.execPath, [cli, file], { encoding: "utf8" }),
        spawnSync(process.execPath, [cli, "-"], { input: bytes, encoding: "utf8" }),
      ]) {
        assert.equal(r.status, 1);
        assert.match(r.stdout, /MALFORMED/);
        assert.match(r.stdout, /File is not valid UTF-8/);
        assert.doesNotMatch(r.stdout, /BAD_HEADER/);
      }
      const json = spawnSync(process.execPath, [cli, "--json", file], { encoding: "utf8" });
      assert.equal(json.status, 1);
      assert.equal(JSON.parse(json.stdout).errors[0].message, "File is not valid UTF-8: invalid encoding.");

      const keyFile = join(dir, "keys.json");
      writeFileSync(keyFile, bytes);
      const keys = spawnSync(process.execPath, [cli, "--trusted-keys", keyFile, root + "examples/clean-net-terms.json"], { encoding: "utf8" });
      assert.equal(keys.status, 2);
      assert.match(keys.stderr, /not valid UTF-8/);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("QA-007: valid UTF-8, including a real replacement character and a leading BOM, is accepted", () => {
  const actual = sealRecord(createRecord({
    participants: [{ id: "a", kind: "human", side: "s" }],
    scope: "internal",
    goal: "Unicode: é 😀 " + String.fromCharCode(0xfffd),
  }));
  assert.equal(verifyRecord(Buffer.from(JSON.stringify(actual))).ok, true);

  const bom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), original]);
  assert.equal(verifyRecord(bom).ok, true);
  const c = spawnSync(process.execPath, [cli, "--trusted-keys", root + "test-vectors/trusted-keys.test-only.json", "-"], { input: bom, encoding: "utf8" });
  assert.equal(c.status, 0, c.stdout + c.stderr);
});
