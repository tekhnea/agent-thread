/**
 * Builds viewer/index.html: the self-contained shared-record viewer, with
 * viewer/verifier.js inlined. Run: npm run viewer:build
 * test/viewer.test.ts fails if viewer/index.html is out of date.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", ".."); // dist/src -> repo root

export const EMBED_PLACEHOLDER = "EMBEDDED_RECORD_PLACEHOLDER";

export function buildViewerHtml(rootDir: string = root): string {
  const template = readFileSync(join(rootDir, "viewer", "template.html"), "utf8");
  const verifier = readFileSync(join(rootDir, "viewer", "verifier.js"), "utf8");
  if (/<\/script/i.test(verifier)) throw new Error("viewer/verifier.js must not contain '<\/script'");
  const start = "/* VERIFIER_START */";
  const end = "/* VERIFIER_END */";
  const a = template.indexOf(start);
  const b = template.indexOf(end);
  if (a < 0 || b < 0) throw new Error("viewer/template.html is missing the verifier markers");
  return template.slice(0, a + start.length) + "\n" + verifier.trimEnd() + "\n" + template.slice(b);
}

/** Escape JSON so it is safe inside a <script> element. */
export function embedJson(text: string): string {
  return text.replace(/</g, "\\u003c").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
}

/** A standalone HTML file with the record embedded, openable by both sides. */
export function renderShareBundle(recordText: string, viewerHtml: string): string {
  const marker = '<script type="application/json" id="embedded-record">' + EMBED_PLACEHOLDER + "<\/script>";
  if (!viewerHtml.includes(marker)) throw new Error("viewer HTML is missing the embedded-record placeholder");
  return viewerHtml.replace(marker, () => '<script type="application/json" id="embedded-record">' + embedJson(recordText.trim()) + "<\/script>");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const html = buildViewerHtml();
  writeFileSync(join(root, "viewer", "index.html"), html);
  process.stdout.write("wrote viewer/index.html (" + html.length + " bytes)\n");
}
