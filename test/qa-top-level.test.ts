import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { appendEvent, createRecord, sealRecord, verifyRecord, type HandoffRecord } from "../src/index.js";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../..", import.meta.url));
const text = readFileSync(root + "examples/clean-net-terms.json", "utf8");

test("QA-006: unknown top-level fields are rejected", () => {
  for (const key of ["qa_extra", "__proto__", "constructor", "toString", "Header", ""]) {
    const input = "{" + JSON.stringify(key) + ':{"hidden":"payload"},' + text.trim().slice(1);
    const parsed = JSON.parse(input) as unknown;
    for (const value of [input, Buffer.from(input), parsed]) {
      const res = verifyRecord(value);
      assert.equal(res.ok, false, key);
      assert.equal(res.errors.length, 1);
      assert.equal(res.errors[0]!.kind, "malformed");
      assert.equal(res.errors[0]!.seq, null);
      assert.ok(res.errors[0]!.message.includes("Unknown top-level field '" + key + "'"));
    }
    const cli = spawnSync(process.execPath, [root + "dist/src/cli.js", "-"], { input, encoding: "utf8" });
    assert.equal(cli.status, 1);
    assert.match(cli.stdout, /MALFORMED/);
  }
  assert.equal(verifyRecord({ ...(JSON.parse(text) as HandoffRecord), extra: null }).ok, false);
  assert.equal(verifyRecord(text).ok, true);
});

test("QA-006: extensions inside the header, participants and events remain allowed", () => {
  let r = createRecord({
    participants: [{ id: "a", kind: "human", side: "s", participant_extension: true }],
    scope: "internal",
    header_extension: { value: 1 },
  });
  r = appendEvent(r, { type: "opened", actor: "a", event_extension: "x" });
  r = sealRecord(r);
  assert.equal(verifyRecord(r).ok, true);
  r.header["header_extension"] = { value: 2 };
  assert.equal(verifyRecord(r).ok, false);
});
