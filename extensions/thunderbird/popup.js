/* PhishLens Thunderbird MailExtension popup controller.
 * Reads the currently open message via browser.messages.getFull() and runs
 * the local PhishLens engine with zero network calls.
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

  function formatPlainReport(report) {
    var lines = [
      "PhishLens Thunderbird Report",
      "============================",
      "VERDICT: " + report.verdict.level,
      PhishLens.defangText(report.verdict.summary),
      ""
    ];
    if (report.from_addr && report.from_addr.address) {
      lines.push("From: " + PhishLens.defangEmail(report.from_addr.address));
    }
    if (report.return_path) {
      lines.push("Return-Path: " + PhishLens.defangEmail(report.return_path));
    }
    if (report.subject) {
      lines.push("Subject: " + PhishLens.defangText(report.subject));
    }
    lines.push("");
    lines.push("Authentication:");
    ["SPF", "DKIM", "DMARC"].forEach(function (name) {
      var chk = report.auth[name];
      if (chk) lines.push("  " + name + ": " + chk.status + " - " + PhishLens.defangText(chk.explanation));
    });
    if (report.verdict.reasons.length) {
      lines.push("");
      lines.push("Why:");
      report.verdict.reasons.forEach(function (f, i) {
        lines.push("  " + (i + 1) + ". [" + f.severity.toUpperCase() + "] " + PhishLens.defangText(f.title));
        lines.push("     " + PhishLens.defangText(f.detail));
      });
    }
    if (report.links.length) {
      lines.push("");
      lines.push("Links (" + report.links.length + "):");
      report.links.forEach(function (link, i) {
        lines.push("  " + (i + 1) + ". " + link.defanged + " [" + link.verdict.level + "]");
      });
    }
    return PhishLens.defangText(lines.join("\n"));
  }

  function renderReport(container, report) {
    container.textContent = "";
    var tone = verdictTone(report.verdict.level);

    var banner = el("section", "verdict-banner " + tone);
    banner.appendChild(el("span", "badge " + tone, report.verdict.level));
    banner.appendChild(el("p", "verdict-summary", PhishLens.defangText(report.verdict.summary)));
    container.appendChild(banner);

    var meta = el("section", "section");
    meta.appendChild(el("h2", null, "Sender details"));
    if (report.from_addr && report.from_addr.address) {
      var fromRow = el("div", "meta-row");
      fromRow.appendChild(el("span", "meta-label", "From:"));
      var fromText = report.from_addr.display
        ? '"' + PhishLens.defangText(report.from_addr.display) + '" <' + PhishLens.defangEmail(report.from_addr.address) + ">"
        : PhishLens.defangEmail(report.from_addr.address);
      fromRow.appendChild(document.createTextNode(fromText));
      meta.appendChild(fromRow);
    }
    if (report.reply_to && report.reply_to.length) {
      var rtRow = el("div", "meta-row");
      rtRow.appendChild(el("span", "meta-label", "Reply-To:"));
      rtRow.appendChild(document.createTextNode(
        report.reply_to.map(function (r) { return PhishLens.defangEmail(r.address); }).join(", ")
      ));
      meta.appendChild(rtRow);
    }
    if (report.return_path) {
      var rpRow = el("div", "meta-row");
      rpRow.appendChild(el("span", "meta-label", "Return-Path:"));
      rpRow.appendChild(document.createTextNode(PhishLens.defangEmail(report.return_path)));
      meta.appendChild(rpRow);
    }
    if (report.subject) {
      var subjRow = el("div", "meta-row");
      subjRow.appendChild(el("span", "meta-label", "Subject:"));
      subjRow.appendChild(document.createTextNode(PhishLens.defangText(report.subject)));
      meta.appendChild(subjRow);
    }
    container.appendChild(meta);

    var authSec = el("section", "section");
    authSec.appendChild(el("h2", null, "Authentication"));
    var table = el("table", "auth-table");
    ["SPF", "DKIM", "DMARC"].forEach(function (name) {
      var chk = report.auth[name];
      if (!chk) return;
      var tr = el("tr");
      tr.appendChild(el("th", null, name));
      tr.appendChild(el("td", "auth-status", chk.status));
      tr.appendChild(el("td", null, PhishLens.defangText(chk.explanation)));
      table.appendChild(tr);
    });
    authSec.appendChild(table);
    container.appendChild(authSec);

    var reasonsSec = el("section", "section");
    reasonsSec.appendChild(el("h2", null, "Why"));
    if (!report.verdict.reasons.length) {
      reasonsSec.appendChild(el("p", "finding-detail", "No warning signs found."));
    } else {
      var list = el("ol", "finding-list");
      report.verdict.reasons.forEach(function (f) {
        var li = el("li");
        li.appendChild(el("span", "badge " + severityClass(f.severity), f.severity.toUpperCase()));
        li.appendChild(document.createTextNode(" "));
        li.appendChild(el("span", "finding-title", PhishLens.defangText(f.title)));
        li.appendChild(el("div", "finding-detail", PhishLens.defangText(f.detail)));
        list.appendChild(li);
      });
      reasonsSec.appendChild(list);
    }
    container.appendChild(reasonsSec);

    if (report.links.length) {
      var linksSec = el("section", "section");
      linksSec.appendChild(el("h2", null, "Links found (" + report.links.length + ")"));
      var ul = el("ul", "link-list");
      report.links.forEach(function (link) {
        var li = el("li");
        li.appendChild(el("code", null, link.defanged));
        li.appendChild(document.createTextNode(" "));
        li.appendChild(el("span", "badge " + verdictTone(link.verdict.level), link.verdict.level));
        if (link.display_text) {
          li.appendChild(el("div", "finding-detail", 'Shown as: "' + PhishLens.defangText(link.display_text) + '"'));
        }
        ul.appendChild(li);
      });
      linksSec.appendChild(ul);
      container.appendChild(linksSec);
    }

    var adviceSec = el("section", "section");
    adviceSec.appendChild(el("h2", null, "What to do"));
    var adviceList = el("ul", "advice-list");
    report.verdict.advice.forEach(function (tip) {
      adviceList.appendChild(el("li", null, PhishLens.defangText(tip)));
    });
    adviceSec.appendChild(adviceList);
    container.appendChild(adviceSec);
  }

  function showError(container, message) {
    container.textContent = "";
    container.appendChild(el("p", "error-box", message));
  }

  async function inspectDisplayedMessage() {
    var container = document.getElementById("app");
    var copyBtn = document.getElementById("copy-btn");
    try {
      var tabs = await browser.tabs.query({ active: true, currentWindow: true });
      if (!tabs.length) {
        showError(container, "No active Thunderbird tab was found.");
        return;
      }
      var displayed = await browser.messageDisplay.getDisplayedMessage(tabs[0].id);
      if (!displayed) {
        showError(container, "Open an email first, then click Inspect with PhishLens.");
        return;
      }
      var full = await browser.messages.getFull(displayed.id);
      var report;
      try {
        report = PhishLens.analyzeThunderbirdMessage(full);
      } catch (_err) {
        var raw = await browser.messages.getRaw(displayed.id);
        report = PhishLens.analyzeHeaders(raw);
      }
      renderReport(container, report);
      copyBtn.hidden = false;
      copyBtn.addEventListener("click", function () {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(formatPlainReport(report)).then(function () {
            copyBtn.textContent = "Copied defanged report";
          });
        }
      });
    } catch (err) {
      showError(container, "Could not inspect this message: " + (err && err.message ? err.message : String(err)));
    }
  }

  if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", inspectDisplayedMessage);
  }
})();
