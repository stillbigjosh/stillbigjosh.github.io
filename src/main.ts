import "./styles/style.css";

function initTyping(): void {
  const el = document.getElementById("hero-prompt");
  if (!el) return;

  const text = "root@stillbigjosh:~$ ./whoami";
  let index = 0;

  const type = () => {
    if (index <= text.length) {
      el.textContent = text.slice(0, index) + (index < text.length ? "▌" : "");
      index += 1;
      window.setTimeout(type, index === text.length ? 0 : 60);
    }
  };

  window.setTimeout(type, 400);
}

function initReveal(): void {
  const reveals = document.querySelectorAll<HTMLElement>(".reveal");

  const observer = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("visible");
          observer.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.12, rootMargin: "0px 0px -40px 0px" },
  );

  reveals.forEach((el) => observer.observe(el));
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

  const count = 40;
  const maxDistance = 110;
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
      vx: (Math.random() - 0.5) * 0.35,
      vy: (Math.random() - 0.5) * 0.35,
      r: Math.random() * 1.6 + 0.5,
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

function initSidebars(): void {
  const leftToggle = document.getElementById("sb-toggle");
  const rightToggle = document.getElementById("sr-toggle");
  const left = document.getElementById("sidebar");
  const right = document.getElementById("sidebar-right");
  const overlay = document.getElementById("sb-overlay");

  if (!leftToggle || !rightToggle || !left || !right || !overlay) return;

  const closeAll = () => {
    left.classList.remove("open");
    right.classList.remove("open");
    overlay.classList.remove("open");
  };

  leftToggle.addEventListener("click", () => {
    if (left.classList.contains("open")) {
      closeAll();
    } else {
      closeAll();
      left.classList.add("open");
      overlay.classList.add("open");
    }
  });

  rightToggle.addEventListener("click", () => {
    if (right.classList.contains("open")) {
      closeAll();
    } else {
      closeAll();
      right.classList.add("open");
      overlay.classList.add("open");
    }
  });

  overlay.addEventListener("click", closeAll);
}

initTyping();
initReveal();
initParticles();
initSidebars();
