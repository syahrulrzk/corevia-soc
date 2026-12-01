// Status loading pada tombol submit di semua form login Keycloak.
(function () {
  var label = function () { return document.body && document.body.getAttribute("data-cv-loading"); };

  document.addEventListener("submit", function (event) {
    if (event.defaultPrevented) return;
    var form = event.target;
    var button = event.submitter || form.querySelector("button[type=submit], input[type=submit]");
    if (!button || !button.classList.contains("pf-m-primary")) return;
    if (form.getAttribute("aria-busy") === "true") { event.preventDefault(); return; } // cegah submit ganda
    form.setAttribute("aria-busy", "true");
    button.setAttribute("aria-busy", "true");
    button.classList.add("cv-loading");
    if (button.tagName === "BUTTON" && label()) {
      button.setAttribute("data-cv-label", button.textContent);
      button.textContent = label();
    }
  }, true);

  // Tombol Back dari bfcache: kembalikan tombol ke keadaan normal.
  window.addEventListener("pageshow", function (event) {
    if (!event.persisted) return;
    document.querySelectorAll(".cv-loading").forEach(function (button) {
      button.classList.remove("cv-loading");
      button.removeAttribute("aria-busy");
      button.disabled = false;
      if (button.hasAttribute("data-cv-label")) button.textContent = button.getAttribute("data-cv-label");
      if (button.form) button.form.removeAttribute("aria-busy");
    });
  });
})();
