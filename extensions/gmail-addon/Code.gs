/* PhishLens Google Workspace Add-on for Gmail.
 *
 * Contextual trigger that reads the currently open message via
 * GmailApp.getMessageById(messageId).getRawContent() using the read-only
 * current.message.readonly scope, runs the shared PhishLens engine locally
 * inside Apps Script (zero external HTTP / UrlFetchApp calls), and renders a
 * defanged CardService verdict card in Gmail's right sidebar.
 *
 * Requires Engine.gs (copied from extensions/shared/engine.js) in the same
 * Apps Script project so the global PhishLens engine is available.
 */

function _escapeCardHtml(text) {
  return String(text || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function _verdictColor(level) {
  if (level === PhishLens.LIKELY_PHISHING) return "#b42318";
  if (level === PhishLens.SUSPICIOUS) return "#a15c00";
  return "#137333";
}

function buildErrorCard(message) {
  return CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle("PhishLens")
        .setSubtitle("Could not inspect message")
    )
    .addSection(
      CardService.newCardSection().addWidget(
        CardService.newTextParagraph().setText(_escapeCardHtml(message))
      )
    )
    .build();
}

function buildVerdictCard(report) {
  var level = report.verdict.level;
  var color = _verdictColor(level);
  var fromLine = report.from_addr && report.from_addr.address
    ? PhishLens.defangEmail(report.from_addr.address)
    : "Unknown sender";

  var builder = CardService.newCardBuilder().setHeader(
    CardService.newCardHeader()
      .setTitle("VERDICT: " + level)
      .setSubtitle("From: " + fromLine)
  );

  // Verdict summary and sender details
  var summarySection = CardService.newCardSection().setHeader("Verdict");
  summarySection.addWidget(
    CardService.newTextParagraph().setText(
      '<b><font color="' + color + '">' + _escapeCardHtml(level) + "</font></b><br>" +
      _escapeCardHtml(PhishLens.defangText(report.verdict.summary))
    )
  );
  if (report.subject) {
    summarySection.addWidget(
      CardService.newDecoratedText()
        .setTopLabel("Subject")
        .setText(_escapeCardHtml(PhishLens.defangText(report.subject)))
        .setWrapText(true)
    );
  }
  if (report.return_path) {
    summarySection.addWidget(
      CardService.newDecoratedText()
        .setTopLabel("Return-Path")
        .setText(_escapeCardHtml(PhishLens.defangEmail(report.return_path)))
        .setWrapText(true)
    );
  }
  if (report.reply_to && report.reply_to.length) {
    summarySection.addWidget(
      CardService.newDecoratedText()
        .setTopLabel("Reply-To")
        .setText(_escapeCardHtml(
          report.reply_to.map(function (r) { return PhishLens.defangEmail(r.address); }).join(", ")
        ))
        .setWrapText(true)
    );
  }
  builder.addSection(summarySection);

  // Authentication section (SPF, DKIM, DMARC)
  var authSection = CardService.newCardSection().setHeader("Authentication");
  ["SPF", "DKIM", "DMARC"].forEach(function (name) {
    var chk = report.auth[name];
    if (!chk) return;
    authSection.addWidget(
      CardService.newDecoratedText()
        .setTopLabel(name)
        .setText("<b>" + _escapeCardHtml(chk.status) + "</b>")
        .setBottomLabel(_escapeCardHtml(PhishLens.defangText(chk.explanation)))
        .setWrapText(true)
    );
  });
  builder.addSection(authSection);

  // Findings ("Why")
  var whySection = CardService.newCardSection().setHeader("Why (most serious first)");
  if (!report.verdict.reasons.length) {
    whySection.addWidget(
      CardService.newTextParagraph().setText("No warning signs found.")
    );
  } else {
    report.verdict.reasons.forEach(function (finding, idx) {
      whySection.addWidget(
        CardService.newTextParagraph().setText(
          "<b>" + (idx + 1) + ". [" + _escapeCardHtml(finding.severity.toUpperCase()) + "] " +
          _escapeCardHtml(PhishLens.defangText(finding.title)) + "</b><br>" +
          _escapeCardHtml(PhishLens.defangText(finding.detail))
        )
      );
    });
  }
  builder.addSection(whySection);

  // Extracted links (always defanged)
  if (report.links && report.links.length) {
    var linksSection = CardService.newCardSection().setHeader(
      "Links found (" + report.links.length + ")"
    );
    report.links.slice(0, 15).forEach(function (link) {
      var detail = "Verdict: " + link.verdict.level;
      if (link.display_text) {
        detail += ' | Shown as: "' + PhishLens.defangText(link.display_text) + '"';
      }
      linksSection.addWidget(
        CardService.newDecoratedText()
          .setText(_escapeCardHtml(link.defanged))
          .setBottomLabel(_escapeCardHtml(detail))
          .setWrapText(true)
      );
    });
    builder.addSection(linksSection);
  }

  // Plain-English advice
  var adviceSection = CardService.newCardSection().setHeader("What to do");
  var adviceHtml = report.verdict.advice.map(function (tip) {
    return "- " + _escapeCardHtml(PhishLens.defangText(tip));
  }).join("<br>");
  adviceSection.addWidget(CardService.newTextParagraph().setText(adviceHtml));
  adviceSection.addWidget(
    CardService.newTextParagraph().setText(
      "<i>Analyzed inside Gmail with no external network requests. All URLs and domains are defanged.</i>"
    )
  );
  builder.addSection(adviceSection);

  return builder.build();
}

function onGmailMessageOpen(e) {
  try {
    if (!e || !e.gmail || !e.gmail.messageId) {
      return buildErrorCard("Open an email message in Gmail to inspect it with PhishLens.");
    }
    if (e.gmail.accessToken) {
      GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken);
    }
    var message = GmailApp.getMessageById(e.gmail.messageId);
    if (!message) {
      return buildErrorCard("Could not load the selected Gmail message.");
    }
    var raw = message.getRawContent();
    var report = PhishLens.analyzeHeaders(raw);
    return buildVerdictCard(report);
  } catch (err) {
    return buildErrorCard("Inspection error: " + (err && err.message ? err.message : String(err)));
  }
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    onGmailMessageOpen: onGmailMessageOpen,
    buildVerdictCard: buildVerdictCard,
    buildErrorCard: buildErrorCard
  };
}
