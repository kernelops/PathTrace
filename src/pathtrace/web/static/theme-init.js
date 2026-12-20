// Sets data-theme before the first paint, so a dark-mode user never sees a flash of the light page.
// The choice the user made (header toggle) is stored under "pathtrace.theme"; with none, follow the system.
(function () {
  var theme = "light";
  try {
    var stored = window.localStorage.getItem("pathtrace.theme");
    if (stored === "light" || stored === "dark") {
      theme = stored;
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      theme = "dark";
    }
  } catch {
    // storage can be blocked; fall back to the system choice
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) theme = "dark";
  }
  document.documentElement.setAttribute("data-theme", theme);
  document.documentElement.style.colorScheme = theme;
})();
