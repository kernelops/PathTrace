// Sets data-theme before the first paint, so a dark-mode user never sees a flash of the light page.
// The choice the user made (the Light, Dark and System switch in the top bar) is stored under
// "pathtrace.theme" as light, dark or system. With "system", or nothing stored, follow the system.
(function () {
  var theme = "light";
  var dark = function () {
    return !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
  };
  try {
    var stored = window.localStorage.getItem("pathtrace.theme");
    if (stored === "light" || stored === "dark") {
      theme = stored;
    } else if (dark()) {
      theme = "dark";
    }
  } catch {
    // storage can be blocked; fall back to the system choice
    if (dark()) theme = "dark";
  }
  document.documentElement.setAttribute("data-theme", theme);
  document.documentElement.style.colorScheme = theme;
})();
