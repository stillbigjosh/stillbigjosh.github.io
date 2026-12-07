import "./styles/series.css";
import { getSeries } from "./data/series";
import {
  seriesHeroHtml,
  seriesPartsHtml,
  seriesUrl,
} from "./lib/content";

function getSeriesId(): string | null {
  const pathMatch = window.location.pathname.match(/\/series\/([^/]+)\/?$/);
  if (pathMatch) return decodeURIComponent(pathMatch[1]);

  return new URLSearchParams(window.location.search).get("series");
}

function updateHead(title: string, description: string, url: string): void {
  const pageTitle = `${title} - stillbigjosh`;

  document.title = pageTitle;
  document
    .querySelector('meta[name="description"]')
    ?.setAttribute("content", description);
  document
    .querySelector('meta[property="og:title"]')
    ?.setAttribute("content", pageTitle);
  document
    .querySelector('meta[property="og:description"]')
    ?.setAttribute("content", description);
  document
    .querySelector('meta[property="og:url"]')
    ?.setAttribute("content", url);
  document
    .querySelector('meta[name="twitter:title"]')
    ?.setAttribute("content", pageTitle);
  document
    .querySelector('meta[name="twitter:description"]')
    ?.setAttribute("content", description);
}

function attachCopyButtons(): void {
  document.querySelectorAll<HTMLButtonElement>(".copy-url-btn").forEach((button) => {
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

function initReveal(): void {
  document.querySelectorAll(".reveal").forEach((element) => {
    element.classList.add("visible");
  });
}

function main(): void {
  const id = getSeriesId();
  const entry = id ? getSeries(id) : undefined;

  if (!entry) {
    window.location.replace("/");
    return;
  }

  const hero = document.getElementById("hero");
  if (hero && hero.childElementCount === 0) {
    hero.innerHTML = seriesHeroHtml(entry);
  }

  const parts = document.getElementById("parts-list");
  if (parts && parts.childElementCount === 0) {
    parts.innerHTML = seriesPartsHtml(entry);
  }

  updateHead(entry.title, entry.desc, seriesUrl(entry.id));

  attachCopyButtons();
  initReveal();
}

main();
