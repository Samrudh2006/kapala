/* Which build is this page? Read from the record the deploy serves, never baked in: a page
 * that carries its own stamp can claim a build it is not, and one that reads the record says
 * what the served record says. tools/build_reader_check.js runs this file against a stub DOM
 * and fails if any field renders undefined, NaN or an object.
 *
 * This is its own file because kapala's page script is inline: a check that loaded a script
 * the page never runs would pass while a reader met "build record loading" forever, which is
 * exactly what happened when this lived in app.js - a file no page here loads. */
(function () {
  "use strict";

  function renderBuildLine() {
    var el = document.getElementById("build-line");
    if (!el || typeof fetch !== "function") return;
    fetch("build.json?t=" + Date.now()).then(function (r) {
      if (!r.ok) throw new Error("build.json " + r.status);
      return r.json();
    }).then(function (b) {
      var sha = String((b && (b.commit || b.sha)) || "");
      var when = String((b && b.generated) || "");
      var files = b && b.files ? Object.keys(b.files).length : 0;
      if (!sha || !when || !files) {
        el.textContent = "build record is incomplete: no commit, time or file count to show";
        return;
      }
      // A count says how many files the record covers; it does not say whether the page a
      // reader is looking at is the one the record describes. The hash of index.html does,
      // and it comes from the record the page already fetches - never computed here, so
      // there is one writer of that fact.
      var page = (b && b.files && b.files["index.html"]) ? String(b.files["index.html"]) : "";
      el.textContent = "build " + sha.slice(0, 7) + " generated " + when + ", " + files + " files hashed"
        + (page ? " \u00b7 page " + page.slice(0, 7) : "");
    }).catch(function () {
      el.textContent = "build record unavailable";
    });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", renderBuildLine);
  else renderBuildLine();
})();
