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

function initParticles(): void {
  const canvas = document.getElementById("hero-particles") as HTMLCanvasElement | null;
  if (!canvas) return;

  const context = canvas.getContext("2d");
  const wrap = canvas.parentElement;
  if (!context || !wrap) return;

  interface Particle {
    x: number;
    y: number;
    vx: number;
    vy: number;
    r: number;
  }

  const count = 50;
  const maxDistance = 120;
  let width = 0;
  let height = 0;
  let particles: Particle[] = [];

  const resize = () => {
    width = canvas.width = wrap.offsetWidth;
    height = canvas.height = wrap.offsetHeight;
  };

  const init = () => {
    resize();
    particles = Array.from({ length: count }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      vx: (Math.random() - 0.5) * 0.4,
      vy: (Math.random() - 0.5) * 0.4,
      r: Math.random() * 1.8 + 0.6,
    }));
  };

  const draw = () => {
    context.clearRect(0, 0, width, height);

    for (let i = 0; i < count; i += 1) {
      const particle = particles[i];
      particle.x += particle.vx;
      particle.y += particle.vy;

      if (particle.x < 0) particle.x = width;
      if (particle.x > width) particle.x = 0;
      if (particle.y < 0) particle.y = height;
      if (particle.y > height) particle.y = 0;

      context.beginPath();
      context.arc(particle.x, particle.y, particle.r, 0, Math.PI * 2);
      context.fillStyle = "rgba(216, 166, 87, 0.5)";
      context.fill();

      for (let j = i + 1; j < count; j += 1) {
        const other = particles[j];
        const dx = particle.x - other.x;
        const dy = particle.y - other.y;
        const distance = Math.sqrt(dx * dx + dy * dy);

        if (distance < maxDistance) {
          context.beginPath();
          context.moveTo(particle.x, particle.y);
          context.lineTo(other.x, other.y);
          context.strokeStyle = `rgba(216, 166, 87, ${0.15 * (1 - distance / maxDistance)})`;
          context.lineWidth = 0.5;
          context.stroke();
        }
      }
    }

    window.requestAnimationFrame(draw);
  };

  init();
  draw();
  window.addEventListener("resize", resize);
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
  initParticles();
}

main();
