// Applies the saved appearance before first paint to avoid a light/dark flash.
(function () {
  try {
    var mode = localStorage.getItem("nexapass-theme") || "system";
    if (mode === "light" || mode === "dark") {
      document.documentElement.dataset.theme = mode;
    }
  } catch (e) {}
})();
