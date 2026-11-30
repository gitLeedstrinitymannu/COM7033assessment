// 8. Dynamic Theme & Layout Format Switcher (persisted in localStorage)
  const rootEl = document.documentElement;
  const savedTheme = localStorage.getItem("portal_theme") || "navy";
  const savedDensity = localStorage.getItem("portal_density") || "comfortable";

  const applyTheme = (theme) => {
    rootEl.setAttribute("data-theme", theme);
    localStorage.setItem("portal_theme", theme);
    document.querySelectorAll("[data-set-theme]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.setTheme === theme);
    });
  };

  const densityBtn = document.getElementById("toggle-density");
  const applyDensity = (density) => {
    rootEl.setAttribute("data-density", density);
    localStorage.setItem("portal_density", density);
    if (densityBtn) {
      densityBtn.textContent = density === "compact" ? "Spacious View" : "Compact View";
    }
  };

  applyTheme(savedTheme);
  applyDensity(savedDensity);

  document.querySelectorAll("[data-set-theme]").forEach((btn) => {
    btn.addEventListener("click", () => applyTheme(btn.dataset.setTheme));
  });

  if (densityBtn) {
    densityBtn.addEventListener("click", () => {
      const next = rootEl.getAttribute("data-density") === "compact" ? "comfortable" : "compact";
      applyDensity(next);
    });
  }