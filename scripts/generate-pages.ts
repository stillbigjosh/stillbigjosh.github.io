import fs from "node:fs";
import path from "node:path";
import { series } from "../src/data/series";
import {
  articleMetaHtml,
  escapeHtml,
  estimateReadTime,
  seriesHeroHtml,
  seriesPartsHtml,
  seriesUrl,
  shareBarHtml,
  sidebarHtml,
  SITE_URL,
  writeupUrl,
  type WriteupMeta,
} from "../src/lib/content";
import { parseFrontmatter, renderMarkdown, rewriteTocExtra } from "../src/lib/markdown";

const ROOT = path.resolve(import.meta.dirname, "..");
const DIST = path.join(ROOT, "dist");
const WRITEUP_TEMPLATE = path.join(DIST, "writeup", "index.html");
const SERIES_TEMPLATE = path.join(DIST, "series", "index.html");

if (!fs.existsSync(WRITEUP_TEMPLATE) || !fs.existsSync(SERIES_TEMPLATE)) {
  throw new Error("Vite build output not found. Run `vite build` first.");
}

const writeupTemplate = fs.readFileSync(WRITEUP_TEMPLATE, "utf8");
const seriesTemplate = fs.readFileSync(SERIES_TEMPLATE, "utf8");

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function replaceRegion(
  html: string,
  startMarker: string,
  endMarker: string,
  replacement: string,
): string {
  const pattern = new RegExp(
    `${escapeRegExp(startMarker)}[\\s\\S]*?${escapeRegExp(endMarker)}`,
  );

  return html.replace(pattern, replacement);
}

function replaceHeadMeta(html: string, extra: string): string {
  return html
    .replace(/<title\b[^>]*>[\s\S]*?<\/title>/i, "")
    .replace(
      /<meta\b(?=[^>]*(?:name|property)=["'](?:description|og:[^"']+|twitter:[^"']+)["'])[^>]*>\s*/gi,
      "",
    )
    .replace(/<link\b(?=[^>]*rel=["']canonical["'])[^>]*>\s*/gi, "")
    .replace("</head>", `${extra}\n</head>`);
}

function pageMeta(options: {
  title: string;
  description: string;
  url: string;
}): string {
  const title = escapeHtml(options.title);
  const description = escapeHtml(options.description);
  const url = escapeHtml(options.url);

  return `  <title>${title}</title>
  <meta name="description" content="${description}" />
  <link rel="canonical" href="${url}" />
  <meta property="og:type" content="article" />
  <meta property="og:site_name" content="stillbigjosh" />
  <meta property="og:title" content="${title}" />
  <meta property="og:description" content="${description}" />
  <meta property="og:url" content="${url}" />
  <meta name="twitter:card" content="summary" />
  <meta name="twitter:title" content="${title}" />
  <meta name="twitter:description" content="${description}" />`;
}

function writeupMetaScript(meta: WriteupMeta & { readTime: string }): string {
  const json = JSON.stringify(meta).replace(/</g, "\\u003c");

  return `  <script id="writeup-meta" type="application/json">${json}</script>\n`;
}

function generateWriteups(): WriteupMeta[] {
  const files = fs
    .readdirSync(path.join(ROOT, "writeups"))
    .filter((file) => file.endsWith(".md"))
    .sort();

  const generated: WriteupMeta[] = [];

  for (const file of files) {
    const slug = file.replace(/\.md$/, "");
    const raw = fs.readFileSync(path.join(ROOT, "writeups", file), "utf8");
    const { meta: frontmatter, body } = parseFrontmatter(raw);
    const readTime = estimateReadTime(body);

    const meta: WriteupMeta = {
      slug,
      file: `writeups/${file}`,
      title: frontmatter.title || slug,
      kicker: frontmatter.kicker || "Writeup",
      tags: frontmatter.tags || "",
      lead: frontmatter.lead || "",
      toc_extra: rewriteTocExtra(frontmatter.toc_extra || ""),
    };

    generated.push(meta);

    const articleHtml = renderMarkdown(body);
    let html = writeupTemplate;

    html = replaceRegion(
      html,
      "<!-- KICKER_START -->",
      "<!-- KICKER_END -->",
      escapeHtml(meta.kicker),
    );
    html = replaceRegion(
      html,
      "<!-- TITLE_START -->",
      "<!-- TITLE_END -->",
      escapeHtml(meta.title),
    );
    html = replaceRegion(
      html,
      "<!-- META_START -->",
      "<!-- META_END -->",
      articleMetaHtml(meta, readTime),
    );
    html = replaceRegion(
      html,
      "<!-- LEAD_START -->",
      "<!-- LEAD_END -->",
      escapeHtml(meta.lead),
    );
    html = replaceRegion(
      html,
      "<!-- SHARE_START -->",
      "<!-- SHARE_END -->",
      shareBarHtml(writeupUrl(slug), meta.title, true),
    );
    html = replaceRegion(
      html,
      "<!-- SIDEBAR_START -->",
      "<!-- SIDEBAR_END -->",
      sidebarHtml(slug),
    );
    html = replaceRegion(
      html,
      "<!-- ARTICLE_CONTENT_START -->",
      "<!-- ARTICLE_CONTENT_END -->",
      articleHtml,
    );

    html = replaceHeadMeta(
      html,
      pageMeta({
        title: `${meta.title} - stillbigjosh`,
        description: meta.lead || meta.title,
        url: writeupUrl(slug),
      }),
    );

    html = html.replace(
      "</head>",
      `${writeupMetaScript({ ...meta, readTime })}</head>`,
    );

    const outputDir = path.join(DIST, "writeup", slug);
    fs.mkdirSync(outputDir, { recursive: true });
    fs.writeFileSync(path.join(outputDir, "index.html"), html);

    console.log(`Generated /writeup/${slug}/`);
  }

  return generated;
}

function generateSeries(): void {
  for (const entry of series) {
    let html = seriesTemplate;

    html = replaceRegion(
      html,
      "<!-- SERIES_HERO_START -->",
      "<!-- SERIES_HERO_END -->",
      seriesHeroHtml(entry),
    );
    html = replaceRegion(
      html,
      "<!-- SERIES_PARTS_START -->",
      "<!-- SERIES_PARTS_END -->",
      seriesPartsHtml(entry),
    );

    html = replaceHeadMeta(
      html,
      pageMeta({
        title: `${entry.title} - stillbigjosh`,
        description: entry.desc,
        url: seriesUrl(entry.id),
      }),
    );

    const outputDir = path.join(DIST, "series", entry.id);
    fs.mkdirSync(outputDir, { recursive: true });
    fs.writeFileSync(path.join(outputDir, "index.html"), html);

    console.log(`Generated /series/${entry.id}/`);
  }
}

function generateSitemap(writeups: WriteupMeta[]): void {
  const urls = [
    `${SITE_URL}/`,
    ...series.map((entry) => seriesUrl(entry.id)),
    ...writeups.map((writeup) => writeupUrl(writeup.slug)),
  ];

  const body = urls
    .map((url) => `  <url><loc>${escapeHtml(url)}</loc></url>`)
    .join("\n");

  const sitemap = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${body}
</urlset>
`;

  fs.writeFileSync(path.join(DIST, "sitemap.xml"), sitemap);
  console.log("Generated /sitemap.xml");
}

function copyAssets(): void {
  fs.cpSync(path.join(ROOT, "image"), path.join(DIST, "image"), {
    recursive: true,
  });

  fs.cpSync(
    path.join(ROOT, "writeups", "images"),
    path.join(DIST, "writeups", "images"),
    { recursive: true },
  );

  fs.writeFileSync(path.join(DIST, ".nojekyll"), "");
  fs.copyFileSync(path.join(DIST, "index.html"), path.join(DIST, "404.html"));
}

const writeups = generateWriteups();
generateSeries();
generateSitemap(writeups);
copyAssets();

console.log("Static pages, sitemap and assets generated.");
