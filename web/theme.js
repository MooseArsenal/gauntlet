// Applies the saved light/dark choice before the page paints, and wires the
// top-bar toggle (#btnTheme) on every page. Loaded from <head>, from this
// origin, so the strict Content-Security-Policy allows it. The theme is the
// only preference this file keeps, in localStorage under "gauntlet-theme";
// it never reads or writes a session token.
(function () {
  "use strict";
  var KEY = "gauntlet-theme";
  function saved() { try { return localStorage.getItem(KEY) === "dark" ? "dark" : "light"; } catch (e) { return "light"; } }
  function current() { return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light"; }
  function label(t) {
    var buttons = document.querySelectorAll("#btnTheme");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].setAttribute("aria-pressed", t === "dark" ? "true" : "false");
      buttons[i].title = t === "dark" ? "Switch to light theme" : "Switch to dark theme";
    }
  }
  function apply(t) {
    if (t === "dark") document.documentElement.setAttribute("data-theme", "dark");
    else document.documentElement.removeAttribute("data-theme");
    label(t);
  }
  function toggle() {
    var next = current() === "dark" ? "light" : "dark";
    try { localStorage.setItem(KEY, next); } catch (e) { /* private mode: lasts for this page only */ }
    apply(next);
    return next;
  }
  apply(saved());
  document.addEventListener("DOMContentLoaded", function () {
    var buttons = document.querySelectorAll("#btnTheme");
    for (var i = 0; i < buttons.length; i++) buttons[i].addEventListener("click", toggle);
    label(current());
  });
  // Another tab changed the theme: follow it.
  window.addEventListener("storage", function (e) { if (e.key === KEY) apply(saved()); });
  window.gauntletTheme = { current: current, toggle: toggle };
}());
