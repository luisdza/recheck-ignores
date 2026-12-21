// Check that every Mermaid diagram in docs/content parses, with the same copy of Mermaid the site
// serves. The Docs workflow runs it before building the site:
//
//     node docs/check/mermaid.mjs
//
// It needs Node and nothing to install. Mermaid expects a browser, so it runs in a sandbox with
// the few browser names it looks up at load time; parsing needs nothing more. A diagram that does
// not parse is reported with its file and line, and the check exits 1.

import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const docs = path.resolve(here, "..");
const content = path.join(docs, "content");
const scriptDir = path.join(docs, "static", "javascripts");
const script = fs.readdirSync(scriptDir).find((f) => /^mermaid-.*\.min\.js$/.test(f));
if (!script) {
  console.log(`No mermaid-*.min.js in ${scriptDir}`);
  process.exit(1);
}

class Node {}
class Element extends Node {}
const document = {
  nodeType: 9,
  implementation: { createHTMLDocument: () => ({}) },
  createNodeIterator() {},
  importNode() {},
  createElement: () => ({ style: {}, setAttribute() {} }),
};
const sandbox = {
  console, setTimeout, clearTimeout, queueMicrotask, document, Node, Element,
  DocumentFragment: class extends Node {}, NodeFilter: { SHOW_ELEMENT: 1 },
  NamedNodeMap: class {}, HTMLFormElement: class {}, DOMParser: class {},
  addEventListener() {},
};
sandbox.window = sandbox;
sandbox.self = sandbox;
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(path.join(scriptDir, script), "utf8"), sandbox);
const mermaid = sandbox.mermaid;

function pages(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) return pages(p);
    return e.name.endsWith(".md") ? [p] : [];
  });
}

let count = 0;
const problems = [];
for (const page of pages(content).sort()) {
  const lines = fs.readFileSync(page, "utf8").replace(/\r\n/g, "\n").split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].trim() !== "```mermaid") continue;
    const start = i + 1;
    let end = start;
    while (end < lines.length && lines[end].trim() !== "```") end++;
    const where = `${path.relative(path.dirname(docs), page).replace(/\\/g, "/")}:${start}`;
    count++;
    try {
      await mermaid.parse(lines.slice(start, end).join("\n"));
    } catch (e) {
      const first = String(e?.message ?? e).split("\n").slice(0, 3).join(" | ");
      problems.push(`${where}: the diagram does not parse: ${first}`);
    }
    i = end;
  }
}

const prefix = process.env.GITHUB_ACTIONS ? "::error::" : "";
for (const p of problems) console.log(prefix + p);
if (count === 0) {
  console.log("No Mermaid diagrams found: the search is wrong.");
  process.exit(1);
}
console.log(`${count - problems.length} of ${count} diagrams parse with ${script}.`);
process.exit(problems.length ? 1 : 0);
