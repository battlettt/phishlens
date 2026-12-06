/* PhishLens Link Guard popup UI.
 * Displays the latest right-clicked link inspection or analyzes a pasted URL locally.
 */
(function () {
  "use strict";

  function verdictTone(level) {
    if (level === PhishLens.LIKELY_PHISHING) return "bad";
    if (level === PhishLens.SUSPICIOUS) return "warn";
    return "ok";
  }

  function severityClass(sev) {
    if (sev === "high") return "bad";
    if (sev === "medium") return "warn";
    return "low";
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function reportToPayload(report) {
    var asciiHost = report.host ? PhishLens.toAscii(report.host) : "";
    var unicodeHost = report.host ? PhishLens.toUnicode(report.host) : "";
    return {
      defanged: report.defanged,
      host: asciiHost ? PhishLens.defangDomain(asciiHost) : "",
      unicodeHost: unicodeHost ? PhishLens.defangDomain(unicodeHost) : "",
      displayText: report.display_text ? PhishLens.defangText(report.display_text) : null,
      verdict: {
        level: report.verdict.level,
        points: report.verdict.points,
        summary: PhishLens.defangText(report.verdict.summary),
        reasons: report.verdict.reasons.map(function (f) {
          return {
            severity: f.severity,
            title: PhishLens.defangText(f.title),
            detail: PhishLens.defangText(f.detail)
          };
        }),
        advice: report.verdict.advice.map(function (tip) {
          return PhishLens.defangText(tip);
        })
      }
    };
  }

  function renderInspection(container, payload) {
    container.textContent = "";
    var tone = verdictTone(payload.verdict.level);

    var banner = el("section", "verdict-banner " + tone);
    banner.appendChild(el("span", "badge " + tone, payload.verdict.level));
    banner.appendChild(el("p", "verdict-summary", payload.verdict.summary));
    container.appendChild(banner);

    var meta = el("section", "section");
    meta.appendChild(el("h2", null, "Inspected link (defanged)"));
    var linkRow = el("div", "meta-row");
    linkRow.appendChild(el("span", "meta-label", "Link:"));
    linkRow.appendChild(el("code", null, payload.defanged));
    meta.appendChild(linkRow);

    if (payload.host) {
      var siteRow = el("div", "meta-row");
      siteRow.appendChild(el("span", "meta-label", "Real site:"));
      var siteText = payload.host === payload.unicodeHost
        ? payload.host
        : payload.host + " (displays as " + payload.unicodeHost + ")";
      siteRow.appendChild(el("code", null, siteText));
      meta.appendChild(siteRow);
    }

    if (payload.displayText) {
      var dispRow = el("div", "meta-row");
      dispRow.appendChild(el("span", "meta-label", "Shown as:"));
      dispRow.appendChild(document.createTextNode('"' + payload.displayText + '"'));
      meta.appendChild(dispRow);
    }
    container.appendChild(meta);

    var reasonsSec = el("section", "section");
    reasonsSec.appendChild(el("h2", null, "Why"));
    if (!payload.verdict.reasons.length) {
      reasonsSec.appendChild(el("p", "finding-detail", "No warning signs found."));
    } else {
      var list = el("ol", "finding-list");
      payload.verdict.reasons.forEach(function (f) {
        var li = el("li");
        li.appendChild(el("span", "badge " + severityClass(f.severity), f.severity.toUpperCase()));
        li.appendChild(document.createTextNode(" "));
        li.appendChild(el("span", "finding-title", f.title));
        li.appendChild(el("div", "finding-detail", f.detail));
        list.appendChild(li);
      });
      reasonsSec.appendChild(list);
    }
    container.appendChild(reasonsSec);

    var adviceSec = el("section", "section");
    adviceSec.appendChild(el("h2", null, "What to do"));
    var ul = el("ul", "advice-list");
    payload.verdict.advice.forEach(function (tip) {
      ul.appendChild(el("li", null, tip));
    });
    adviceSec.appendChild(ul);
    container.appendChild(adviceSec);
  }

  function renderEmpty(container) {
    container.textContent = "";
    var p = el("p", "empty",
      "Right-click any link on any webpage or webmail and choose Inspect link with PhishLens, or paste a link above.");
    container.appendChild(p);
  }

  document.addEventListener("DOMContentLoaded", function () {
    var container = document.getElementById("app");
    var form = document.getElementById("inspect-form");
    var input = document.getElementById("link-input");
    var clearBtn = document.getElementById("clear-btn");

    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.session) {
      chrome.storage.session.get(["lastInspection"]).then(function (data) {
        if (data && data.lastInspection) {
          renderInspection(container, data.lastInspection);
        }
      });
    }

    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var raw = input.value.trim();
      if (!raw) return;
      var reports = PhishLens.analyzeText(raw);
      if (!reports.length) return;
      var payload = reportToPayload(reports[0]);
      renderInspection(container, payload);
      if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.session) {
        chrome.storage.session.set({ lastInspection: payload });
      }
    });

    clearBtn.addEventListener("click", function () {
      input.value = "";
      renderEmpty(container);
      if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.session) {
        chrome.storage.session.remove(["lastInspection"]);
      }
      if (typeof chrome !== "undefined" && chrome.action) {
        chrome.action.setBadgeText({ text: "" });
      }
    });
  });
})();
