import fs from "node:fs";
import path from "node:path";
import { parseFrontmatter, rewriteTocExtra } from "../src/lib/markdown";

const ROOT = path.resolve(import.meta.dirname, "..");
const WRITEUP_DIR = path.join(ROOT, "writeups");
const OUTPUT = path.join(ROOT, "src", "generated", "writeups.json");

const files = fs
  .readdirSync(WRITEUP_DIR)
  .filter((file) => file.endsWith(".md"))
  .sort();

const writeups = files.map((file) => {
  const raw = fs.readFileSync(path.join(WRITEUP_DIR, file), "utf8");
  const { meta } = parseFrontmatter(raw);
  const slug = file.replace(/\.md$/, "");

  return {
    slug,
    file: `writeups/${file}`,
    title: meta.title || slug,
    kicker: meta.kicker || "Writeup",
    tags: meta.tags || "",
    lead: meta.lead || "",
    toc_extra: rewriteTocExtra(meta.toc_extra || ""),
  };
});

fs.mkdirSync(path.dirname(OUTPUT), { recursive: true });
fs.writeFileSync(OUTPUT, `${JSON.stringify(writeups, null, 2)}\n`);

console.log(`Wrote ${writeups.length} writeups to ${path.relative(ROOT, OUTPUT)}`);
