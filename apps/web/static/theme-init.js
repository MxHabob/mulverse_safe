(function () {
  try {
    var root = document.documentElement;
    var mode = localStorage.getItem("safe.theme") || "system";
    var isDark =
      mode === "dark" ||
      (mode === "system" &&
        window.matchMedia &&
        window.matchMedia("(prefers-color-scheme: dark)").matches);
    root.classList.toggle("dark", isDark);
    root.style.colorScheme = isDark ? "dark" : "light";

    var locale = localStorage.getItem("PARAGLIDE_LOCALE") || "ar";
    if (locale !== "ar" && locale !== "en") locale = "ar";
    root.lang = locale;
    root.dir = locale === "ar" ? "rtl" : "ltr";
  } catch (_) {}
})();
