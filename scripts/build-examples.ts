/**
 * Builds the example records in examples/ deterministically.
 * Keys come from examples/demo-keys.json (DEMO KEYS ONLY, not secret).
 * Run: npm run examples:build
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  appendEvent,
  createRecord,
  generateActorKeyPair,
  sealRecord,
  verifyRecord,
  type HandoffRecord,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const examplesDir = join(here, "..", "..", "examples");
const keysPath = join(examplesDir, "demo-keys.json");

type Keys = Record<string, { privateKeyPem: string; publicKey: string }>;
const ACTORS = ["northwind-buyer-agent", "fabrikam-ar-agent", "dana-okafor", "sam-reyes"];

let keys: Keys;
try {
  keys = JSON.parse(readFileSync(keysPath, "utf8")).keys as Keys;
} catch {
  keys = {};
  for (const a of ACTORS) keys[a] = generateActorKeyPair();
  writeFileSync(
    keysPath,
    JSON.stringify(
      {
        warning: "DEMO-ONLY THROWAWAY KEYS. These private keys are intentionally public and are used only to generate the example records. Never use them for anything real, and never trust signatures made with them.",
        keys,
      },
      null,
      2,
    ) + "\n",
  );
}

const NW_AGENT = "northwind-buyer-agent";
const FK_AGENT = "fabrikam-ar-agent";
const DANA = "dana-okafor";
const SAM = "sam-reyes";

function buildClean(): HandoffRecord {
  let r = createRecord({
    handoff_id: "hnd_2026_invoice_4471_terms",
    created_at: "2026-12-14T15:02:00.000Z",
    scope: "external",
    goal: "Agree payment terms for invoice INV-4471 (Northwind Traders buying from Fabrikam Components)",
    participants: [
      { id: DANA, kind: "human", side: "northwind.example", display_name: "Dana Okafor, Accounts Payable, Northwind Traders", public_key: keys[DANA]!.publicKey },
      { id: NW_AGENT, kind: "agent", side: "northwind.example", display_name: "Northwind purchasing assistant", on_behalf_of: DANA, public_key: keys[NW_AGENT]!.publicKey },
      { id: SAM, kind: "human", side: "fabrikam.example", display_name: "Sam Reyes, Accounts Receivable, Fabrikam Components", public_key: keys[SAM]!.publicKey },
      { id: FK_AGENT, kind: "agent", side: "fabrikam.example", display_name: "Fabrikam receivables assistant", on_behalf_of: SAM, public_key: keys[FK_AGENT]!.publicKey },
    ],
    disclosure: {
      agent_involved: true,
      label: "AI agents are taking part in this handoff on behalf of Northwind Traders and Fabrikam Components. People approve any change to payment terms.",
      agents: [NW_AGENT, FK_AGENT],
    },
  });

  const add = (actor: string, ts: string, type: string, body: unknown) => {
    r = appendEvent(r, { type, actor, ts, body }, { privateKey: keys[actor]!.privateKeyPem });
  };

  add(NW_AGENT, "2026-12-14T15:02:00.000Z", "opened", {
    goal: "Confirm invoice INV-4471 and agree payment terms before Northwind schedules payment.",
    summary: "Northwind received INV-4471 for $18,400. Dana asked her assistant to confirm the invoice and check the terms.",
  });
  add(NW_AGENT, "2026-12-14T15:03:10.000Z", "file_ref", {
    name: "INV-4471.pdf",
    media_type: "application/pdf",
    size_bytes: 48213,
    sha256: "sha256:3b1f0c9e2d7a4b6c8e5f1a0d9c7b6e4f3a2d1c0b9e8f7a6d5c4b3a2f1e0d9c8b",
    note: "Invoice as received by Northwind. The hash lets either side check the file was not swapped.",
  });
  add(FK_AGENT, "2026-12-14T15:06:42.000Z", "message", {
    text: "INV-4471 is confirmed: $18,400 for 200 units of part FC-118, delivered December 10. Our standard terms are net-30.",
  });
  add(NW_AGENT, "2026-12-14T15:08:05.000Z", "clarify", {
    question: "Is net-30 counted from the invoice date (December 11) or the delivery date (December 10)? And is there a discount for early payment?",
  });
  add(FK_AGENT, "2026-12-14T15:10:30.000Z", "message", {
    text: "Net-30 is counted from the invoice date, so payment is due January 10. We do not currently offer an early-payment discount.",
    answers_seq: 4,
  });
  add(NW_AGENT, "2026-12-14T15:12:18.000Z", "proposal", {
    text: "Northwind proposes net-45 for INV-4471, due January 25, to fit our January payment run.",
    terms: { payment_terms: "net-45", due_date: "2027-01-25" },
  });
  add(FK_AGENT, "2026-12-14T15:15:51.000Z", "counter", {
    text: "We can't agree to net-45 on our side. Our standard is net-30. We could offer net-45 if the invoice is paid with a 1% late-payment fee, but that changes the amount owed.",
    terms: { payment_terms: "net-30", due_date: "2027-01-10" },
    alternative: { payment_terms: "net-45", late_fee_percent: 1 },
  });
  add(FK_AGENT, "2026-12-14T15:16:02.000Z", "escalation", {
    reason: "money",
    text: "Changing payment terms from net-30 to net-45 affects when and how much is paid. This needs a person on each side to decide.",
    question_for_human: "Accept net-45 instead of net-30 for INV-4471?",
    escalate_to: [DANA, SAM],
  });
  add(SAM, "2026-12-14T16:40:00.000Z", "decision", {
    decision: "Fabrikam accepts net-45 for INV-4471 with no late fee, as a one-time exception.",
    terms: { payment_terms: "net-45", due_date: "2027-01-25", late_fee_percent: 0 },
  });
  add(DANA, "2026-12-14T17:05:27.000Z", "decision", {
    decision: "Northwind agrees: net-45, due January 25, no late fee.",
    terms: { payment_terms: "net-45", due_date: "2027-01-25", late_fee_percent: 0 },
  });
  add(NW_AGENT, "2026-12-14T17:06:00.000Z", "closed", {
    result: "Agreed: INV-4471 ($18,400) will be paid on net-45 terms, due January 25, 2027, with no late fee.",
    approved_by: [SAM, DANA],
  });

  return sealRecord(r, { sealed_at: "2026-12-14T17:06:05.000Z", sealed_by: NW_AGENT, privateKey: keys[NW_AGENT]!.privateKeyPem });
}

const clean = buildClean();
const check = verifyRecord(clean);
if (!check.ok) throw new Error("clean example does not verify: " + JSON.stringify(check.errors));

function tampered(mutate: (r: HandoffRecord) => void): HandoffRecord {
  const r = structuredClone(clean);
  mutate(r);
  return r;
}

const examples: Record<string, HandoffRecord> = {
  "clean-net-terms.json": clean,

  // Someone changes the supplier agent's answer after the fact.
  "tampered-edited-message.json": tampered((r) => {
    (r.events[4]!.body as { text: string }).text =
      "Net-30 is counted from the invoice date, so payment is due January 10. We offer a 2% discount for payment within 10 days.";
  }),

  // The supplier's counter-offer (event 7) is removed.
  "tampered-deleted-event.json": tampered((r) => {
    r.events.splice(6, 1);
  }),

  // The escalation (event 8) is moved before the counter-offer (event 7).
  "tampered-reordered-events.json": tampered((r) => {
    const [esc] = r.events.splice(7, 1);
    r.events.splice(6, 0, esc!);
  }),

  // A copy of an earlier message is pasted in as an extra turn.
  "tampered-inserted-event.json": tampered((r) => {
    r.events.splice(5, 0, structuredClone(r.events[2]!));
  }),

  // The closing events, including both human decisions, are cut off; the seal is left in place.
  "tampered-truncated-sealed.json": tampered((r) => {
    r.events.splice(8);
  }),

  // A signed event's signature is corrupted.
  "tampered-bad-signature.json": tampered((r) => {
    const sig = r.events[6]!.signature!;
    const flipped = sig.sig[10] === "A" ? "B" : "A";
    sig.sig = sig.sig.slice(0, 10) + flipped + sig.sig.slice(11);
  }),
};

for (const [name, rec] of Object.entries(examples)) {
  writeFileSync(join(examplesDir, name), JSON.stringify(rec, null, 2) + "\n");
  const res = verifyRecord(rec);
  console.log(`wrote examples/${name}  -> ${res.ok ? "PASS" : "FAIL " + res.errors[0]!.kind}`);
}
