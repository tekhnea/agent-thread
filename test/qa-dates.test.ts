import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { computeEventHash, headerHash, verifyRecord, type HandoffRecord } from "../src/index.js";

function withTimestamp(field: "created_at" | "ts" | "sealed_at", value: string): HandoffRecord {
  const r = JSON.parse(readFileSync(new URL("../../examples/clean-net-terms.json", import.meta.url), "utf8")) as HandoffRecord;
  if (field === "created_at") r.header.created_at = value;
  if (field === "ts") r.events[3]!.ts = value;
  let prev = headerHash(r.header);
  for (const e of r.events) {
    delete e.signature;
    e.prev_hash = prev;
    e.hash = computeEventHash(e);
    prev = e.hash;
  }
  delete r.seal!.signature;
  r.seal!.final_hash = prev;
  if (field === "sealed_at") r.seal!.sealed_at = value;
  return r;
}

test("QA-003: impossible calendar dates and times are rejected in every timestamp field", () => {
  const invalid = [
    "2026-02-30T00:00:00Z",
    "2026-02-29T00:00:00Z",
    "1900-02-29T00:00:00Z",
    "2100-02-29T00:00:00Z",
    "2026-04-31T00:00:00Z",
    "2026-06-31T00:00:00Z",
    "2026-09-31T00:00:00Z",
    "2026-11-31T00:00:00Z",
    "2026-01-00T00:00:00Z",
    "2026-01-32T00:00:00Z",
    "2026-00-01T00:00:00Z",
    "2026-13-01T00:00:00Z",
    "2026-01-01T24:00:00Z",
    "2026-01-01T23:60:00Z",
    "2026-01-01T23:59:60Z",
    "2026-01-01T00:00:00+24:00",
    "2026-01-01T00:00:00+01:60",
  ];
  for (const field of ["created_at", "ts", "sealed_at"] as const) {
    for (const value of invalid) {
      const res = verifyRecord(JSON.stringify(withTimestamp(field, value)));
      assert.equal(res.ok, false, field + " " + value);
      assert.equal(res.errors[0]!.kind, field === "created_at" ? "bad_header" : "malformed", field + " " + value);
      assert.match(res.errors[0]!.message, /RFC 3339 timestamp/);
    }
  }
});

test("QA-003: valid leap days, fractional seconds and offsets are accepted", () => {
  const valid = [
    "2024-02-29T00:00:00Z",
    "2000-02-29T23:59:59.123456789Z",
    "0000-02-29T00:00:00Z",
    "0096-02-29T12:00:00-05:30",
    "2026-02-28T00:00:00+23:59",
    "2026-04-30T12:00:00.1-00:00",
    "2026-12-31T23:59:59Z",
  ];
  for (const field of ["created_at", "ts", "sealed_at"] as const) {
    for (const value of valid) {
      const res = verifyRecord(JSON.stringify(withTimestamp(field, value)));
      assert.equal(res.ok, true, field + " " + value + ": " + JSON.stringify(res.errors));
    }
  }
});
