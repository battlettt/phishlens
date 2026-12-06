/* PhishLens Link Guard MV3 service worker.
 *
 * Registers the "Inspect link with PhishLens" context menu on every link.
 * Scoring happens 100% locally via engine.js without ever opening, prefetching,
 * or resolving the link. Results are kept only in RAM via chrome.storage.session.
 */

if (typeof importScripts === "function") {
  importScripts("engine.js");
}

var MENU_ID = "phishlens-inspect-link";

function badgeForVerdict(level) {
  if (level === PhishLens.LIKELY_PHISHING) {
    return { text: "PHISH", color: "#b42318" };
  }
  if (level === PhishLens.SUSPICIOUS) {
    return { text: "WARN", color: "#a15c00" };
  }
  return { text: "SAFE", color: "#137333" };
}

function inspectLinkLocally(linkUrl, displayText) {
  var label = displayText && String(displayText).trim() ? String(displayText).trim() : null;
  var report = PhishLens.analyzeUrl(linkUrl, label);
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
    },
    inspectedAt: new Date().toISOString()
  };
}

if (typeof chrome !== "undefined" && chrome.runtime && chrome.contextMenus) {
  chrome.runtime.onInstalled.addListener(function () {
    chrome.contextMenus.removeAll(function () {
      chrome.contextMenus.create({
        id: MENU_ID,
        title: "Inspect link with PhishLens",
        contexts: ["link"]
      });
    });
  });

  chrome.contextMenus.onClicked.addListener(function (info) {
    if (info.menuItemId !== MENU_ID || !info.linkUrl) return;
    var payload = inspectLinkLocally(info.linkUrl, info.selectionText || null);
    var badge = badgeForVerdict(payload.verdict.level);

    if (chrome.action) {
      chrome.action.setBadgeText({ text: badge.text });
      chrome.action.setBadgeBackgroundColor({ color: badge.color });
    }

    var savePromise = (chrome.storage && chrome.storage.session)
      ? chrome.storage.session.set({ lastInspection: payload })
      : Promise.resolve();

    savePromise.then(function () {
      if (chrome.windows && chrome.windows.create) {
        chrome.windows.create({
          url: chrome.runtime.getURL("popup.html?source=context"),
          type: "popup",
          width: 460,
          height: 600
        });
      }
    });
  });
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    MENU_ID: MENU_ID,
    badgeForVerdict: badgeForVerdict,
    inspectLinkLocally: inspectLinkLocally
  };
}
