// Lightweight Spider-Verse enhancement for hugo-theme-reimu
(function () {
  "use strict";

  const prefersReduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // Subtle hero banner parallax on desktop
  if (!prefersReduced && window.innerWidth >= 960) {
    let ticking = false;
    window.addEventListener(
      "scroll",
      function () {
        if (ticking) return;
        ticking = true;
        window.requestAnimationFrame(function () {
          const heroImg = document.querySelector("#header img");
          if (heroImg) {
            const y = Math.min(window.scrollY, 500);
            heroImg.style.transform =
              "translate3d(0, " + (y * 0.18).toFixed(1) + "px, 0) scale(1.03)";
          }
          ticking = false;
        });
      },
      { passive: true }
    );
  }
})();
