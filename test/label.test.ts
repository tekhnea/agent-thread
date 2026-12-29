import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  LabelError,
  checkOutboundLabel,
  createRecord,
  disclosureInfo,
  disclosureMissing,
  labelOutboundEmail,
  labelOutboundText,
  renderLabel,
  type HandoffRecord,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const clean = (): HandoffRecord => JSON.parse(readFileSync(join(root, "examples", "clean-net-terms.json"), "utf8")) as HandoffRecord;
const SEAL = "sha256:2e7fba9e521f5ac374605f7d88a0c997da16eefe7f7b2d4058dc3223d5587440";

function withoutDisclosure(): HandoffRecord {
  const r = clean();
  delete r.header.disclosure;
  return r;
}

test("label: renders every channel with the stored label, record id and seal", () => {
  const r = renderLabel(clean())!;
  assert.ok(r);
  assert.equal(r.info.required, true);
  assert.equal(r.label, "AI agents are taking part in this handoff on behalf of Northwind Traders and Fabrikam Components. People approve any change to payment terms.");
  assert.ok(r.text.startsWith("[AI agent involved] AI agents are taking part"));
  assert.ok(r.text.includes("hnd_2026_invoice_4471_terms"));
  assert.ok(r.text.includes(SEAL));
  assert.ok(r.text.includes("tamper-evident"));
  assert.ok(r.email.text.startsWith("-- \n"));
  assert.ok(r.email.html.includes("AI agent involved."));
  assert.ok(r.markdown.startsWith("> **AI agent involved.**"));
  assert.equal(r.http_headers["Tekhnea-Agent-Involved"], "true");
  assert.equal(r.http_headers["Tekhnea-Record-Id"], "hnd_2026_invoice_4471_terms");
  assert.equal(r.http_headers["Tekhnea-Seal"], SEAL);
  assert.equal(r.mcp_meta.tekhnea.agent_involved, true);
  assert.equal(r.mcp_meta.tekhnea.seal, SEAL);
  assert.deepEqual(r.info.agent_sides, ["northwind.example", "fabrikam.example"]);
});

test("label: default wording names the sides whose agents take part", () => {
  const rec = createRecord({
    handoff_id: "hnd_default_wording",
    scope: "external",
    participants: [
      { id: "a", kind: "agent", side: "northwind.example" },
      { id: "b", kind: "human", side: "fabrikam.example" },
    ],
  });
  // createRecord adds the library default disclosure; replace it with a placeholder so the wording override is what shows.
  const header = structuredClone(rec.header);
  header.disclosure = { agent_involved: true, label: "placeholder", side_names: { "northwind.example": "Northwind Traders" } };
  const r = renderLabel(header, { wording: {} })!;
  assert.equal(r.label, "An AI agent is taking part in this handoff on behalf of Northwind Traders.");
  assert.ok(r.verify.includes("hnd_default_wording (not sealed yet)"));

  const two = structuredClone(clean().header);
  two.disclosure = { agent_involved: true, label: "placeholder" };
  assert.equal(
    renderLabel(two, { wording: {} })!.label,
    "AI agents are taking part in this handoff on behalf of northwind.example and fabrikam.example.",
  );
});

test("label: wording is overridable, and a custom label that omits the sides gets them added", () => {
  const rec = clean();
  const custom = renderLabel(rec, { wording: "Heads up: {sides} use AI assistants here." })!;
  assert.equal(custom.label, "Heads up: northwind.example and fabrikam.example use AI assistants here.");
  const vague = structuredClone(rec);
  vague.header.disclosure = { agent_involved: true, label: "Automated assistant in use." };
  // Changing the header breaks the chain, so label from the bare header.
  const r = renderLabel(vague.header)!;
  assert.equal(r.label, "Automated assistant in use. Agents involved: northwind.example and fabrikam.example.");
  const named = renderLabel(vague.header, { sideNames: { "northwind.example": "Northwind", "fabrikam.example": "Fabrikam" } })!;
  assert.equal(named.label, "Automated assistant in use. Agents involved: Northwind and Fabrikam.");
});

test("label: fails closed for an external agent handoff without a disclosure", () => {
  const bad = withoutDisclosure();
  assert.equal(disclosureMissing(bad), true);
  for (const fn of [
    () => renderLabel(bad, { requireValid: false }),
    () => labelOutboundText(bad, "Hello", { requireValid: false }),
    () => labelOutboundEmail(bad, { text: "Hello" }, { requireValid: false }),
    () => checkOutboundLabel(bad, "Hello", "text", { requireValid: false }),
  ]) {
    assert.throws(fn, (e: unknown) => e instanceof LabelError && e.reason === "missing_disclosure");
  }
  const header = withoutDisclosure().header;
  assert.throws(() => renderLabel(header), (e: unknown) => e instanceof LabelError && e.reason === "missing_disclosure");
  const falseFlag = clean().header;
  falseFlag.disclosure = { agent_involved: false, label: "no agents" };
  assert.throws(() => renderLabel(falseFlag), (e: unknown) => e instanceof LabelError && e.reason === "missing_disclosure");
});

test("label: refuses to label outbound content from a record that fails verification", () => {
  const edited = JSON.parse(readFileSync(join(root, "examples", "tampered-edited-message.json"), "utf8")) as HandoffRecord;
  assert.throws(
    () => labelOutboundText(edited, "Hello"),
    (e: unknown) => e instanceof LabelError && e.reason === "record_invalid" && /EDITED at event 5/.test(e.message),
  );
  // The viewer still needs to render the label of a tampered record, so the check can be turned off.
  assert.ok(renderLabel(edited, { requireValid: false }));
});

test("label: internal handoffs are not labeled unless they carry a disclosure", () => {
  const internal = createRecord({
    participants: [
      { id: "p", kind: "human", side: "northwind.example" },
      { id: "p-agent", kind: "agent", side: "northwind.example" },
    ],
  });
  assert.equal(disclosureInfo(internal).required, false);
  assert.equal(renderLabel(internal), null);
  assert.equal(labelOutboundText(internal, "Team update").text, "Team update");
  assert.equal(checkOutboundLabel(internal, "Team update").ok, true);
});

test("label: external handoff between humans only needs no label", () => {
  const humans = createRecord({
    scope: "external",
    participants: [
      { id: "a", kind: "human", side: "northwind.example" },
      { id: "b", kind: "human", side: "fabrikam.example" },
    ],
  });
  assert.equal(renderLabel(humans), null);
});

test("label: outbound text gets the label as footer or prefix", () => {
  const rec = clean();
  const footer = labelOutboundText(rec, "Hi Sam, could we move INV-4471 to net-45?\n");
  assert.ok(footer.text.startsWith("Hi Sam, could we move INV-4471 to net-45?\n\n[AI agent involved]"));
  const prefix = labelOutboundText(rec, "Hi Sam", { placement: "prefix" });
  assert.ok(prefix.text.startsWith("[AI agent involved]"));
  assert.ok(prefix.text.endsWith("\n\nHi Sam"));
  const mail = labelOutboundEmail(rec, { text: "Hi Sam", html: "<p>Hi Sam</p>" });
  assert.ok(mail.text.includes("[AI agent involved]"));
  assert.ok(mail.html!.startsWith("<p>Hi Sam</p>\n<div class=\"tekhnea-disclosure\""));
});

test("label: check detects outbound content that lost the label", () => {
  const rec = clean();
  const out = labelOutboundText(rec, "Hi Sam").text;
  assert.deepEqual(checkOutboundLabel(rec, out), { ok: true, missing: [] });
  assert.equal(checkOutboundLabel(rec, "Hi Sam").ok, false);
  assert.deepEqual(checkOutboundLabel(rec, "Hi Sam").missing, ["disclosure sentence", "record id", "seal"]);
  const r = renderLabel(rec)!;
  // sentence present but verification details stripped
  const partial = checkOutboundLabel(rec, r.label);
  assert.equal(partial.ok, false);
  assert.deepEqual(partial.missing, ["record id", "seal"]);
  assert.equal(checkOutboundLabel(rec, labelOutboundText(rec, "x", { placement: "prefix" }).text).ok, true);
  assert.equal(checkOutboundLabel(rec, r.email.text, "email_text").ok, true);
  assert.equal(checkOutboundLabel(rec, r.email.html, "email_html").ok, true);
  assert.equal(checkOutboundLabel(rec, r.markdown, "markdown").ok, true);
  assert.equal(checkOutboundLabel(rec, "<p>hello</p>", "email_html").ok, false);
  assert.equal(checkOutboundLabel(rec, r.http_headers, "http").ok, true);
  assert.equal(checkOutboundLabel(rec, { "tekhnea-agent-involved": "true" }, "http").ok, false);
  assert.equal(checkOutboundLabel(rec, { _meta: r.mcp_meta }, "http").ok, true);
  assert.equal(checkOutboundLabel(rec, { _meta: { tekhnea: { agent_involved: true } } }, "http").ok, false);
});

test("label: HTML is escaped and header values are ASCII-safe", () => {
  const h = structuredClone(clean().header);
  h.disclosure = { agent_involved: true, label: "Assistants <b>from</b> Northwind & Fabrikam – café" };
  const r = renderLabel(h)!;
  assert.ok(!r.email.html.includes("<b>"));
  assert.ok(r.email.html.includes("&lt;b&gt;from&lt;/b&gt; Northwind &amp; Fabrikam"));
  assert.match(r.http_headers["Tekhnea-Disclosure"]!, /^[\x20-\x7e]*$/);
  assert.equal(checkOutboundLabel(h, r.email.html, "email_html").ok, true);
});
