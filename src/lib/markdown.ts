import { marked } from "marked";

export interface Frontmatter {
  [key: string]: string;
}

export interface ParsedMarkdown {
  meta: Frontmatter;
  body: string;
}

/** Parse the simple `key: value` frontmatter used by the writeups. */
export function parseFrontmatter(raw: string): ParsedMarkdown {
  const match = raw.match(/^---\s*\r?\n([\s\S]*?)\r?\n---\s*\r?\n?/);
  if (!match) return { meta: {}, body: raw };

  const meta: Frontmatter = {};

  for (const line of match[1].split(/\r?\n/)) {
    const separator = line.indexOf(":");
    if (separator === -1) continue;

    const key = line.slice(0, separator).trim();
    let value = line.slice(separator + 1).trim();
    value = value.replace(/^["']|["']$/g, "");

    if (key) meta[key] = value;
  }

  return { meta, body: raw.slice(match[0].length) };
}

function rewriteHref(href: string): string {
  const writeupMatch = href.match(/(?:^|\/)writeup\.html\?file=([^#]+)/);
  if (writeupMatch) {
    const fileParam = decodeURIComponent(writeupMatch[1]);
    const slug = fileParam
      .replace(/^writeups\//, "")
      .replace(/\.md$/, "")
      .split("/")
      .pop();

    if (slug) return `/writeup/${slug}/`;
  }

  const seriesMatch = href.match(/(?:^|\/)series\.html\?series=([^&#]+)/);
  if (seriesMatch) {
    return `/series/${decodeURIComponent(seriesMatch[1])}/`;
  }

  const markdownMatch = href.match(/^(?:\.\/)?writeups\/([^/]+)\.md$/);
  if (markdownMatch) {
    return `/writeup/${markdownMatch[1]}/`;
  }

  if (
    href.startsWith("image/") ||
    href.startsWith("./image/") ||
    href.startsWith("writeups/images/") ||
    href.startsWith("./writeups/images/")
  ) {
    return `/${href.replace(/^\.\//, "")}`;
  }

  return href;
}

function rewriteSrc(src: string): string {
  if (
    src.startsWith("image/") ||
    src.startsWith("./image/") ||
    src.startsWith("writeups/images/") ||
    src.startsWith("./writeups/images/")
  ) {
    return `/${src.replace(/^\.\//, "")}`;
  }

  return src;
}

/** Convert writeup-relative links and image paths into absolute site paths. */
export function rewriteLinks(html: string): string {
  return html
    .replace(/href="([^"]*)"/g, (_match, href: string) => `href="${rewriteHref(href)}"`)
    .replace(/src="([^"]*)"/g, (_match, src: string) => `src="${rewriteSrc(src)}"`)
    .replace(
      /<img\b(?![^>]*\bloading=)/g,
      '<img loading="lazy" decoding="async"',
    );
}

/** Normalise a `Label|URL` toc_extra value so its URL uses a clean path. */
export function rewriteTocExtra(value: string): string {
  if (!value) return "";

  const [label, href] = value.split("|");
  if (!href) return value;

  return `${label}|${rewriteHref(href)}`;
}

/** Render Markdown body to themed-ready HTML. */
export function renderMarkdown(body: string): string {
  return rewriteLinks(marked.parse(body, { async: false }) as string);
}
