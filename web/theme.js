// Applies the saved theme before first paint to avoid a flash of the wrong theme.
(function () {
  var t = "system";
  try { t = localStorage.getItem("cybervault-theme") || "system"; } catch (e) {}
  if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
  else document.documentElement.removeAttribute("data-theme");
})();
