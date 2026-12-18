// Applies the saved appearance and accent color before first paint to avoid a flash.
(function () {
  try {
    var mode = localStorage.getItem("nexapass-theme") || "system";
    if (mode === "light" || mode === "dark") {
      document.documentElement.dataset.theme = mode;
    }
    var accent = localStorage.getItem("nexapass-accent");
    if (accent) document.documentElement.dataset.accent = accent;
  } catch (e) {}
})();
