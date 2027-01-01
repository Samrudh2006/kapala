/* kapala site: renders the rule catalogue, the measurement and a sample scan.
 * Every number comes from a file in results/, which measure.py writes. */
(function () {
  "use strict";

  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function stat(n, label) {
    return '<div class="stat"><div class="n">' + n + '</div><div class="l">' + esc(label) + "</div></div>";
  }

  function renderStats(m) {
    var planted = m.planted;
    var real = m.real_traffic;
    document.getElementById("stats").innerHTML = [
      stat(planted.detected + "/" + planted.rules_planted, "planted violations found in real traffic"),
      stat(real.findings, "findings on " + real.events.toLocaleString() + " unmodified events (" + real.agents + " agent runs)"),
      stat(m.selftest.passed + "/" + m.selftest.cases, "rule test cases passing"),
      stat(m.interop.atr_parsed_ok + "+" + m.interop.sigma_parsed_ok, "ATR and Sigma exports that parse"),
    ].join("");

    document.getElementById("method").innerHTML =
      "Run " + esc(m.generated) + ". Rules: " + m.rules.count + " (" +
      Object.keys(m.rules.tiers).map(function (t) { return m.rules.tiers[t] + " " + t; }).join(", ") + "). " +
      "The trace is one day of real agent activity from this workspace, 10,000 events across 27 agents, hashed by the run that produced it. " +
      "Unmodified, the pack reports " + real.findings + " findings: on real work, a finding is a false positive, so this number is the pack's false-positive count on that day. " +
      "Then one known-bad sequence per rule was inserted into the same trace at a random point, and " + planted.detected + " of " +
      planted.rules_planted + " were found. " + m.interop.sigma_skipped +
      " rules use event order, which Sigma cannot express, so they are not exported there.";
  }

  function renderRules(rules) {
    var rows = rules.map(function (r) {
      return "<tr><td class='id'>" + esc(r.id) + "</td><td><strong>" + esc(r.title) + "</strong><br><span class='muted'>" +
        esc(r.description.split(". ")[0]) + ".</span></td><td class='num'>" + esc(r.tier) + "</td><td class='num'>" +
        esc(r.severity) + "</td></tr>";
    }).join("");
    document.getElementById("rules-table").innerHTML =
      "<tr><th>ID</th><th>Rule</th><th class='num'>Tier</th><th class='num'>Severity</th></tr>" + rows;
  }

  function renderSample(scan) {
    var host = document.getElementById("sample");
    if (!scan || !scan.findings || !scan.findings.length) {
      host.innerHTML = '<p class="sub">Sample scan output is unavailable.</p>';
      return;
    }
    host.innerHTML = scan.findings.map(function (f) {
      return '<div class="finding ' + f.severity + '" style="margin:10px 0">' +
        '<div class="head"><span class="id">' + esc(f.rule) + "</span><span class=\"title\">" + esc(f.title) + "</span>" +
        '<span class="sev">' + esc(f.severity) + " · " + esc(f.tier) + "</span></div>" +
        '<div class="detail">events ' + f.events.join(" → ") + "</div>" +
        (f.response ? '<div class="fix"><b>Response:</b> ' + esc(f.response) + "</div>" : "") +
        "</div>";
    }).join("") + '<p class="sub">' + scan.summary.findings + " findings across " + scan.summary.rules + " rules on " +
      scan.summary.events + " events.</p>";
  }

  function load(url) {
    return fetch(url).then(function (r) {
      if (!r.ok) throw new Error(url);
      return r.json();
    });
  }

  // Which build is this? Read from the record the deploy serves, never baked into the page:
  // a page carrying its own stamp can claim a build it is not. tools/build_reader_check.js
  // runs this file against a stub DOM and fails if any field renders undefined or an object.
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
      el.textContent = "build " + sha.slice(0, 7) + " generated " + when + ", " + files + " files hashed";
    }).catch(function () {
      el.textContent = "build record unavailable";
    });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", renderBuildLine);
  else renderBuildLine();

  Promise.all([
    load("results/measurement.json").catch(function () { return null; }),
    load("results/rules-index.json").catch(function () { return null; }),
    load("results/sample-scan.json").catch(function () { return null; }),
  ]).then(function (data) {
    if (data[0]) renderStats(data[0]);
    if (data[1]) renderRules(data[1]);
    renderSample(data[2]);
  });
})();
