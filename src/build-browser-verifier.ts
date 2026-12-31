/**
 * Generates viewer/verifier.js from the compiled reference verifier (dist/src),
 * so the browser verifier runs the same code as the CLI and cannot drift.
 *
 * It takes canonical.js, verify.js, the hash helpers from record.js and the
 * constants from types.js, strips ES module syntax, makes the functions that
 * hash or check signatures async (WebCrypto is asynchronous), and adds
 * viewer/webcrypto-shim.js, a WebCrypto implementation of the node:crypto
 * functions the verifier uses.
 *
 * Run: npm run viewer:build (regenerates viewer/verifier.js and viewer/index.html).
 * test/viewer.test.ts fails if viewer/verifier.js differs from freshly generated output.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const distSrc = join(root, "dist", "src");

/** Functions that become async because they hash or verify signatures through WebCrypto. */
const ASYNC = new Set([
  "sha256Hex",
  "hashCanonical",
  "headerHash",
  "computeEventHash",
  "verifyBytes",
  "matchSignature",
  "checkEventSignature",
  "checkSealSignature",
  "verifyInner",
  "verifyRecord",
]);

function parse(code: string, file: string): ts.SourceFile {
  return ts.createSourceFile(file, code, ts.ScriptTarget.ES2023, true, ts.ScriptKind.JS);
}

function applyEdits(code: string, edits: { start: number; end: number; text: string }[]): string {
  edits.sort((a, b) => b.start - a.start);
  let out = code;
  for (const e of edits) out = out.slice(0, e.start) + e.text + out.slice(e.end);
  return out;
}

function stripModules(code: string, file: string): string {
  const sf = parse(code, file);
  const cuts: { start: number; end: number; text: string }[] = [];
  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st) || ts.isExportDeclaration(st)) {
      cuts.push({ start: st.getFullStart(), end: st.getEnd(), text: "" });
    } else if (ts.canHaveModifiers(st)) {
      for (const m of ts.getModifiers(st) ?? []) {
        if (m.kind === ts.SyntaxKind.ExportKeyword || m.kind === ts.SyntaxKind.DefaultKeyword) {
          cuts.push({ start: m.getStart(), end: m.getEnd() + 1, text: "" });
        }
      }
    }
  }
  return applyEdits(code, cuts);
}

function makeAsync(code: string): string {
  const sf = parse(code, "bundle.js");
  const edits: { start: number; end: number; text: string }[] = [];
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionDeclaration(n) && n.name && ASYNC.has(n.name.text)) {
      const isAsync = (ts.getModifiers(n) ?? []).some((m) => m.kind === ts.SyntaxKind.AsyncKeyword);
      if (!isAsync) edits.push({ start: n.getStart(), end: n.getStart(), text: "async " });
    }
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && ASYNC.has(n.expression.text)) {
      if (!ts.isAwaitExpression(n.parent)) edits.push({ start: n.getStart(), end: n.getStart(), text: "await " });
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return applyEdits(code, edits);
}

function extractFunctions(code: string, names: string[], file: string): string {
  const found: string[] = [];
  for (const st of parse(code, file).statements) {
    if (ts.isFunctionDeclaration(st) && st.name && names.includes(st.name.text)) found.push(st.getText().replace(/^export\s+/, ""));
  }
  if (found.length !== names.length) throw new Error(file + ": expected functions " + names.join(", "));
  return found.join("\n");
}

function extractConsts(code: string, names: string[], file: string): string {
  const found: string[] = [];
  for (const st of parse(code, file).statements) {
    if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations) {
        if (ts.isIdentifier(d.name) && names.includes(d.name.text)) found.push("const " + d.getText() + ";");
      }
    }
  }
  if (found.length !== names.length) throw new Error(file + ": expected constants " + names.join(", "));
  return found.join("\n");
}

export function generateBrowserVerifier(): string {
  const read = (f: string) => readFileSync(join(distSrc, f), "utf8");
  const types = extractConsts(read("types.js"), ["FORMAT", "ESCALATION_REASONS"], "types.js");
  const prefix = extractConsts(read("crypto.js"), ["PUBLIC_KEY_PREFIX"], "crypto.js");
  const shim = readFileSync(join(root, "viewer", "webcrypto-shim.js"), "utf8");
  const record = extractFunctions(read("record.js"), ["headerHash", "computeEventHash", "effectiveScope"], "record.js");
  const canonical = stripModules(read("canonical.js"), "canonical.js");
  const trustedKeys = stripModules(read("trusted-keys.js"), "trusted-keys.js");
  const verify = stripModules(read("verify.js"), "verify.js");
  const body = makeAsync([types, prefix, shim, canonical, trustedKeys, record, verify].join("\n"));
  const header =
    "/*\n" +
    " * Browser verifier for Tekhnea handoff record v0.\n" +
    " * GENERATED from the compiled reference verifier (src/canonical.ts, src/trusted-keys.ts, src/verify.ts, src/record.ts)\n" +
    " * by src/build-browser-verifier.ts. Do not edit by hand; run npm run viewer:build.\n" +
    " * Hashing and Ed25519 use WebCrypto (viewer/webcrypto-shim.js).\n" +
    " */\n";
  return (
    header +
    "(function (root) {\n\"use strict\";\n" +
    body +
    "\nroot.TekhneaVerifier = { verifyRecord: verifyRecord, parseJsonStrict: parseJsonStrict, canonicalize: canonicalize, effectiveScope: effectiveScope, isHash: isHash, decodePublicKey: decodePublicKey, normalizeTrustedKeys: normalizeTrustedKeys, supportsEd25519: supportsEd25519, MAX_JSON_DEPTH: MAX_JSON_DEPTH };\n" +
    "})(typeof globalThis !== \"undefined\" ? globalThis : this);\n"
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const out = generateBrowserVerifier();
  if (/<\/script/i.test(out)) throw new Error("generated verifier must not contain a closing script tag");
  writeFileSync(join(root, "viewer", "verifier.js"), out);
  process.stdout.write("wrote viewer/verifier.js (" + out.length + " bytes)\n");
}
