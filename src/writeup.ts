import "./styles/writeup.css";
import {
  articleMetaHtml,
  estimateReadTime,
  getWriteup,
  shareBarHtml,
  sidebarHtml,
  slugify,
  writeupUrl,
  type WriteupMeta,
} from "./lib/content";
import { parseFrontmatter, renderMarkdown, rewriteTocExtra } from "./lib/markdown";

interface WriteupMetaWithTime extends WriteupMeta {
  readTime?: string;
}

const markdownModules = import.meta.glob<string>("../writeups/*.md", {
  query: "?raw",
  import: "default",
});

function getSlug(): string | null {
  const pathMatch = window.location.pathname.match(/\/writeup\/([^/]+)\/?$/);
  if (pathMatch) return decodeURIComponent(pathMatch[1]);

  return new URLSearchParams(window.location.search).get("slug");
}

function readInjectedMeta(): WriteupMetaWithTime | null {
  const element = document.getElementById("writeup-meta");
  if (!element?.textContent) return null;

  try {
    return JSON.parse(element.textContent) as WriteupMetaWithTime;
  } catch {
    return null;
  }
}

function setText(id: string, value: string): void {
  const element = document.getElementById(id);
  if (!element) return;
  if (!element.textContent?.trim()) element.textContent = value;
}

function setHtml(id: string, value: string): void {
  const element = document.getElementById(id);
  if (!element) return;
  if (!element.innerHTML.trim()) element.innerHTML = value;
}

function updateHead(meta: WriteupMeta, readTime: string): void {
  const title = `${meta.title} - stillbigjosh`;
  const description = meta.lead || meta.title;

  document.title = title;

  const setMeta = (selector: string, value: string) => {
    const element = document.querySelector<HTMLMetaElement>(selector);
    if (element) element.content = value;
  };

  setMeta('meta[name="description"]', description);
  setMeta('meta[property="og:title"]', title);
  setMeta('meta[property="og:description"]', description);
  setMeta('meta[property="og:url"]', window.location.href);
  setMeta('meta[name="twitter:title"]', title);
  setMeta('meta[name="twitter:description"]', description);
  void readTime;
}

function postProcess(html: string): string {
  const div = document.createElement("div");
  div.innerHTML = html;

  div.querySelectorAll("img").forEach((img) => {
    img.setAttribute("loading", "lazy");
    img.setAttribute("decoding", "async");
  });

  div.querySelectorAll("h2").forEach((heading) => {
    if (heading.querySelector(".h-tag")) return;
    heading.innerHTML = `<span class="h-tag">##</span>${heading.innerHTML}`;
  });

  div.querySelectorAll<HTMLAnchorElement>('a[href^="http"]').forEach((anchor) => {
    anchor.target = "_blank";
    anchor.rel = "noopener";
  });

  div.querySelectorAll("pre code").forEach((code) => {
    const lines = code.innerHTML.split("\n");
    code.innerHTML = lines
      .map((line) =>
        line.trim().startsWith("#") ? `<span class="cmt">${line}</span>` : line,
      )
      .join("\n");
  });

  const paragraphs = Array.from(div.querySelectorAll("p"));

  paragraphs.forEach((paragraph, index) => {
    const image = paragraph.querySelector("img");
    if (!image) return;

    const next = paragraphs[index + 1];
    if (!next || !next.querySelector("em") || next.querySelector("img")) return;

    const figure = document.createElement("figure");
    const caption = document.createElement("figcaption");
    caption.textContent = next.querySelector("em")?.textContent ?? "";

    figure.appendChild(image.cloneNode(true));
    figure.appendChild(caption);
    paragraph.replaceWith(figure);
    next.remove();
  });

  div.querySelectorAll("blockquote").forEach((blockquote) => {
    const text = blockquote.textContent?.trim() ?? "";
    let className = "";

    if (text.startsWith("[!NOTE]")) {
      className = "note";
      blockquote.innerHTML = blockquote.innerHTML.replace("[!NOTE]", "");
    } else if (text.startsWith("[!WARN]")) {
      className = "warn";
      blockquote.innerHTML = blockquote.innerHTML.replace("[!WARN]", "");
    }

    if (className) blockquote.classList.add("callout", className);
  });

  div.querySelectorAll("table").forEach((table) => {
    table.classList.add("kv-table");
    const wrap = document.createElement("div");
    wrap.className = "table-wrap";
    table.parentNode?.insertBefore(wrap, table);
    wrap.appendChild(table);
  });

  div.querySelectorAll("hr").forEach((hr) => hr.classList.add("divider"));

  return div.innerHTML;
}

function buildToc(content: HTMLElement, meta: WriteupMetaWithTime): void {
  const headings = Array.from(content.querySelectorAll<HTMLHeadingElement>("h2, h3"));
  if (headings.length === 0) return;

  content.querySelector(".toc-card")?.remove();

  const toc = document.createElement("div");
  toc.className = "toc-card";
  toc.innerHTML = '<p class="toc-title">Table of Contents</p>';

  const list = document.createElement("ul");
  list.className = "toc-list";

  const rail = document.getElementById("toc-rail");
  if (rail) {
    rail.innerHTML = '<p class="toc-rail-title">On this page</p>';
  }

  const railList = document.createElement("ul");
  railList.className = "toc-rail-list";

  let number = 0;

  headings.forEach((heading) => {
    const label = heading.textContent?.replace("##", "").trim() ?? "";
    const id = slugify(label);
    heading.id = id;

    const item = document.createElement("li");
    const anchor = document.createElement("a");
    anchor.href = `#${id}`;

    const counter = document.createElement("span");
    counter.className = "toc-num";

    if (heading.tagName === "H2") {
      number += 1;
      counter.textContent = String(number).padStart(2, "0");
    } else {
      counter.textContent = "•";
    }

    anchor.appendChild(counter);
    anchor.appendChild(document.createTextNode(label));
    item.appendChild(anchor);
    list.appendChild(item);

    const railItem = document.createElement("li");
    const railAnchor = document.createElement("a");
    railAnchor.href = `#${id}`;
    railAnchor.textContent = label;
    if (heading.tagName === "H3") railAnchor.className = "toc-h3";
    railAnchor.dataset.target = id;
    railItem.appendChild(railAnchor);
    railList.appendChild(railItem);
  });

  if (meta.toc_extra) {
    const [text, href] = meta.toc_extra.split("|");
    const item = document.createElement("li");
    const anchor = document.createElement("a");
    anchor.href = href || "#";
    anchor.target = "_blank";
    anchor.rel = "noopener";

    const counter = document.createElement("span");
    counter.className = "toc-num";
    counter.textContent = "•";

    anchor.appendChild(counter);
    anchor.appendChild(document.createTextNode(text));
    item.appendChild(anchor);
    list.appendChild(item);
  }

  toc.appendChild(list);
  content.insertBefore(toc, content.firstChild);
  rail?.appendChild(railList);

  const railLinks = railList.querySelectorAll<HTMLAnchorElement>("a[data-target]");
  if (railLinks.length === 0) return;

  const observer = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;

        railLinks.forEach((link) => link.classList.remove("active"));
        const match = railList.querySelector<HTMLAnchorElement>(
          `a[data-target="${entry.target.id}"]`,
        );
        match?.classList.add("active");
        match?.scrollIntoView({ block: "nearest", behavior: "smooth" });
      });
    },
    { rootMargin: "0px 0px -70% 0px", threshold: 0 },
  );

  headings.forEach((heading) => observer.observe(heading));
}

function attachShareButtons(root: ParentNode = document): void {
  root.querySelectorAll<HTMLButtonElement>(".copy-url-btn").forEach((button) => {
    if (button.dataset.bound === "true") return;
    button.dataset.bound = "true";

    button.addEventListener("click", () => {
      const url = button.dataset.url || window.location.href;

      void navigator.clipboard.writeText(url).then(() => {
        const original = button.innerHTML;
        button.classList.add("copied");
        button.innerHTML = "Copied";
        window.setTimeout(() => {
          button.classList.remove("copied");
          button.innerHTML = original;
        }, 2000);
      });
    });
  });
}

function addFooterNav(content: HTMLElement, meta: WriteupMeta): void {
  const footerNav = document.createElement("div");
  footerNav.className = "article-footer-nav";
  footerNav.innerHTML =
    '<a href="#hero">&uarr; back to top</a><a href="/">&larr; back to projects</a>';
  content.appendChild(footerNav);

  const footerShare = document.createElement("div");
  footerShare.className = "share-bar share-bar-footer";
  footerShare.innerHTML = shareBarHtml(writeupUrl(meta.slug), meta.title, true);
  content.appendChild(footerShare);
}

function initLightbox(): void {
  const lightbox = document.getElementById("lightbox");
  const image = lightbox?.querySelector("img");
  const content = document.getElementById("content");

  if (!lightbox || !image || !content) return;

  content.addEventListener("click", (event) => {
    const target = event.target as HTMLElement;
    if (target.tagName !== "IMG") return;

    image.src = (target as HTMLImageElement).src;
    image.alt = (target as HTMLImageElement).alt;
    lightbox.classList.add("open");
    document.body.style.overflow = "hidden";
  });

  const close = () => {
    lightbox.classList.remove("open");
    document.body.style.overflow = "";
  };

  lightbox.addEventListener("click", close);

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && lightbox.classList.contains("open")) close();
  });
}

function initMobileSidebar(): void {
  const label = document.querySelector(".sidebar-label");
  const nav = document.getElementById("sidebar-nav");
  if (!label || !nav) return;

  label.setAttribute("role", "button");
  label.setAttribute("tabindex", "0");

  const toggle = () => {
    label.classList.toggle("open");
    nav.classList.toggle("open");
  };

  label.addEventListener("click", toggle);
  label.addEventListener("keydown", (event) => {
    const key = (event as KeyboardEvent).key;
    if (key === "Enter" || key === " ") {
      event.preventDefault();
      toggle();
    }
  });
}

async function loadMeta(slug: string): Promise<WriteupMetaWithTime | null> {
  const injected = readInjectedMeta();
  if (injected) return injected;

  const loader = markdownModules[`../writeups/${slug}.md`];
  if (!loader) return null;

  const raw = await loader();
  const { meta, body } = parseFrontmatter(raw);
  const registry = getWriteup(slug);

  return {
    slug,
    file: `writeups/${slug}.md`,
    title: meta.title || registry?.title || slug,
    kicker: meta.kicker || registry?.kicker || "Writeup",
    tags: meta.tags || registry?.tags || "",
    lead: meta.lead || registry?.lead || "",
    toc_extra: rewriteTocExtra(meta.toc_extra || ""),
    readTime: estimateReadTime(body),
  };
}

async function main(): Promise<void> {
  const slug = getSlug();
  if (!slug) {
    window.location.replace("/");
    return;
  }

  const meta = await loadMeta(slug);
  if (!meta) {
    window.location.replace("/");
    return;
  }

  const readTime = meta.readTime || "~1 min read";

  const sidebar = document.getElementById("sidebar-nav");
  if (sidebar) sidebar.innerHTML = sidebarHtml(slug);

  setText("kicker", meta.kicker);
  setText("title", meta.title);
  setHtml("meta", articleMetaHtml(meta, readTime));
  setText("lead", meta.lead);
  setHtml("share-bar", shareBarHtml(writeupUrl(meta.slug), meta.title, true));

  updateHead(meta, readTime);

  const content = document.getElementById("content");
  if (content) {
    if (content.querySelector(".skeleton")) {
      const loader = markdownModules[`../writeups/${slug}.md`];
      if (loader) {
        const raw = await loader();
        const { body } = parseFrontmatter(raw);
        content.innerHTML = renderMarkdown(body);
      }
    }

    content.innerHTML = postProcess(content.innerHTML);
    buildToc(content, meta);
    addFooterNav(content, meta);
  }

  attachShareButtons();
  initLightbox();
  initMobileSidebar();
}

void main();
