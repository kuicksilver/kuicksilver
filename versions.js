(function () {
  "use strict";
  var s = document.currentScript, root = s.getAttribute("data-root"), own = s.getAttribute("data-version");
  var page = s.getAttribute("data-page"), versions = [["dev", ""], ["0.3.0-rc1", "prerelease, latest"]];
  var verified = ["0.3.0-rc1", "dev"], site = document.querySelector(".ksl-head nav");
  if (site && verified.indexOf(own) >= 0) {
    var api = site.querySelector("[aria-current]"), v = document.createElement("a");
    v.href = api.getAttribute("href").replace(/api\/index\.html$/, "verify/index.html");
    v.textContent = "Verification";
    site.insertBefore(v, api.nextSibling);
  }
  if (!versions.some(function (v) { return v[0] === own; })) versions.unshift([own, ""]);
  var menu = document.createElement("select");
  menu.setAttribute("aria-label", "Version");
  versions.forEach(function (v) {
    var o = document.createElement("option");
    o.value = v[0]; o.textContent = v[0] + (v[1] ? " (" + v[1] + ")" : ""); o.selected = v[0] === own;
    menu.appendChild(o);
  });
  menu.addEventListener("change", function () {
    var to = root + menu.value + "/", go = function (p) { location.href = to + p; };
    fetch(to + page, { method: "HEAD" }).then(function (r) { go(r.ok ? page : "api/index.html"); },
                                              function () { go("api/index.html"); });
  });
  // back to this page from the browser's cache: the menu names its version again
  window.addEventListener("pageshow", function () { menu.value = own; });
  if (s.previousSibling && s.parentNode.className === "version") s.parentNode.removeChild(s.previousSibling);   // the plain number
  s.parentNode.insertBefore(menu, s);
})();
