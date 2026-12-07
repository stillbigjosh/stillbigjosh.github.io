import generatedWriteups from "../generated/writeups.json";
import { series, type SeriesDef } from "../data/series";

export const SITE_URL = "https://stillbigjosh.com";

export interface WriteupMeta {
  slug: string;
  file: string;
  title: string;
  kicker: string;
  tags: string;
  lead: string;
  toc_extra: string;
}

export const writeups = generatedWriteups as WriteupMeta[];

export function getWriteup(slug: string): WriteupMeta | undefined {
  return writeups.find((writeup) => writeup.slug === slug);
}

export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

export function slugify(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

export function estimateReadTime(body: string): string {
  const words = body
    .replace(/[#*`>!\[\]()\-]/g, " ")
    .split(/\s+/)
    .filter(Boolean).length;

  return `~${Math.max(1, Math.round(words / 200))} min read`;
}

export function writeupUrl(slug: string): string {
  return `${SITE_URL}/writeup/${slug}/`;
}

export function seriesUrl(id: string): string {
  return `${SITE_URL}/series/${id}/`;
}

export function sidebarHtml(activeSlug?: string): string {
  const listed = new Set(series.flatMap((entry) => entry.parts));

  const link = (slug: string) => {
    const writeup = getWriteup(slug);
    if (!writeup) return "";

    const active = slug === activeSlug ? " class=\"active\"" : "";

    return `<li><a href="/writeup/${slug}/"${active}>${escapeHtml(
      writeup.title,
    )}<span class="nav-kicker">${escapeHtml(writeup.kicker)}</span></a></li>`;
  };

  const groups = series
    .map(
      (entry) => `<li class="sidebar-group">
      <div class="sidebar-group-label">${escapeHtml(entry.title)}</div>
      <ul class="sidebar-nav" style="gap:0">
        ${entry.parts.map(link).join("\n        ")}
      </ul>
    </li>`,
    )
    .join("\n    ");

  const unlisted = writeups.filter((writeup) => !listed.has(writeup.slug));

  if (unlisted.length === 0) return groups;

  return `${groups}
    <li class="sidebar-group">
      <div class="sidebar-group-label">More writeups</div>
      <ul class="sidebar-nav" style="gap:0">
        ${unlisted.map((writeup) => link(writeup.slug)).join("\n        ")}
      </ul>
    </li>`;
}

export function articleMetaHtml(meta: WriteupMeta, readTime: string): string {
  const tags = meta.tags
    .split("·")
    .map((tag) => tag.trim())
    .filter(Boolean)
    .join(" · ");

  const parts = [`<span>stillbigjosh</span>`];

  if (tags) {
    parts.push(`<span class="sep">·</span>`, `<span>${escapeHtml(tags)}</span>`);
  }

  parts.push(`<span class="sep">·</span>`, `<span>${escapeHtml(readTime)}</span>`);

  return parts.join("");
}

const xIcon =
  '<svg viewBox="0 0 24 24"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg>';
const linkedInIcon =
  '<svg viewBox="0 0 24 24"><path d="M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433a2.062 2.062 0 01-2.063-2.065 2.064 2.064 0 112.063 2.065zm1.782 13.019H3.555V9h3.564v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2 0 22.222 0h.003z"/></svg>';
const copyIcon =
  '<svg viewBox="0 0 24 24"><path d="M16 1H4c-1.1 0-2 .9-2 2v14h2V3h12V1zm3 4H8c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h11c1.1 0 2-.9 2-2V7c0-1.1-.9-2-2-2zm0 16H8V7h11v14z"/></svg>';

export function shareBarHtml(url: string, title: string, byline = false): string {
  const encodedUrl = encodeURIComponent(url);
  const tweetText = encodeURIComponent(byline ? `${title} by @stillbigjosh` : title);

  return `<span class="share-label">Share</span>
      <a class="share-btn" href="https://x.com/intent/tweet?url=${encodedUrl}&text=${tweetText}" target="_blank" rel="noopener">${xIcon}X</a>
      <a class="share-btn" href="https://www.linkedin.com/sharing/share-offsite/?url=${encodedUrl}" target="_blank" rel="noopener">${linkedInIcon}LinkedIn</a>
      <button class="share-btn copy-url-btn" type="button" data-url="${escapeHtml(
        url,
      )}">${copyIcon}Copy URL</button>`;
}

export function seriesHeroHtml(entry: SeriesDef): string {
  return `<p class="series-kicker">${escapeHtml(entry.kicker)}</p>
        <h1 class="series-title">${escapeHtml(entry.title)}</h1>
        <p class="series-desc">${escapeHtml(entry.desc)}</p>
        <div class="series-meta">
          <span>${entry.parts.length} parts</span>
          <span style="color: var(--border)">&middot;</span>
          <span>${escapeHtml(entry.tags)}</span>
        </div>
        <div class="share-bar" id="share-bar">${shareBarHtml(
          seriesUrl(entry.id),
          `${entry.title} - stillbigjosh`,
        )}</div>`;
}

export function seriesPartsHtml(entry: SeriesDef): string {
  return entry.parts
    .map((slug, index) => {
      const writeup = getWriteup(slug);
      if (!writeup) return "";

      return `<a href="/writeup/${slug}/" class="part-card reveal reveal-delay-${
        (index % 2) + 1
      }">
          <div class="part-num">${String(index + 1).padStart(2, "0")}</div>
          <div class="part-body">
            <p class="part-title">${escapeHtml(writeup.title)}</p>
            <p class="part-kicker">${escapeHtml(writeup.kicker)}</p>
            <p class="part-desc">${escapeHtml(writeup.lead)}</p>
            <span class="part-action">&rarr; read</span>
          </div>
        </a>`;
    })
    .join("\n        ");
}
