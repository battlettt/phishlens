/* PhishLens shared zero-dependency forensics engine.
 *
 * Pure lexical analysis for email headers, raw RFC 5322 messages, Thunderbird
 * message trees, and URLs. Zero network calls, zero DOM dependency, zero
 * external libraries. Designed for exact verdict and finding parity with the
 * Python engine in phishlens/.
 *
 * Compatible with:
 *   - Node.js (CommonJS require)
 *   - Thunderbird MailExtension (browser/globalThis)
 *   - Chrome / Edge MV3 Service Worker & Popup (importScripts / globalThis)
 *   - Google Apps Script V8 runtime (top-level var PhishLens)
 */

var PhishLens = (function () {
  "use strict";

  // --- Constants -------------------------------------------------------------

  var INFO = "info";
  var LOW = "low";
  var MEDIUM = "medium";
  var HIGH = "high";

  var POINTS = { info: 0, low: 1, medium: 2, high: 4 };
  var RANK = { info: 0, low: 1, medium: 2, high: 3 };

  var LOOKS_SAFE = "LOOKS SAFE";
  var SUSPICIOUS = "SUSPICIOUS";
  var LIKELY_PHISHING = "LIKELY PHISHING";

  var PHISHING_POINTS = 6;
  var SUSPICIOUS_POINTS = 2;

  var PASS = "pass";
  var FAILS = new Set(["fail", "softfail", "permerror"]);
  var KNOWN_HEADERS = new Set([
    "from", "received", "authentication-results", "return-path", "message-id",
    "reply-to", "to", "subject", "date", "dkim-signature", "received-spf"
  ]);

  var ROLE_WORDS = [
    "support", "security", "admin", "administrator", "helpdesk", "help desk",
    "service desk", "it department", "it support", "it team", "billing",
    "accounts", "payroll", "human resources", "postmaster", "webmaster",
    "mail delivery", "account team", "verification", "customer service"
  ];

  var MULTI_LABEL_SUFFIXES = new Set([
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "org.nz", "net.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr", "co.in", "net.in", "org.in", "gov.in",
    "co.za", "org.za", "com.br", "net.br", "org.br", "gov.br",
    "com.cn", "net.cn", "org.cn", "gov.cn", "com.hk", "com.tw", "com.sg",
    "com.mx", "com.ar", "com.tr", "com.ua", "com.pl", "com.ru", "com.my",
    "com.ph", "com.vn", "com.pk", "com.ng", "com.eg", "com.sa", "co.il",
    "co.id", "or.id", "co.th", "in.th"
  ]);

  var FREE_MAIL_DOMAINS = new Set([
    "gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "rocketmail.com",
    "outlook.com", "hotmail.com", "live.com", "msn.com", "aol.com",
    "icloud.com", "me.com", "mac.com", "mail.com", "gmx.com", "gmx.de", "gmx.net",
    "proton.me", "protonmail.com", "yandex.ru", "yandex.com", "zoho.com",
    "mail.ru", "qq.com", "163.com", "126.com", "web.de", "tutanota.com"
  ]);

  var PROVIDER_INFRASTRUCTURE = {
    "gmail.com": ["google.com"],
    "googlemail.com": ["google.com"],
    "outlook.com": ["outlook.com", "hotmail.com", "live.com", "office365.com"],
    "hotmail.com": ["outlook.com", "hotmail.com", "live.com"],
    "live.com": ["outlook.com", "hotmail.com", "live.com"],
    "msn.com": ["outlook.com", "hotmail.com"],
    "yahoo.com": ["yahoo.com", "yahoodns.net", "yahoo.net"],
    "ymail.com": ["yahoo.com", "yahoodns.net"],
    "aol.com": ["aol.com", "yahoo.com", "yahoodns.net"],
    "icloud.com": ["apple.com", "icloud.com"],
    "me.com": ["apple.com", "icloud.com"]
  };

  function makeBrand(key, name, domains, aliases) {
    return {
      key: key,
      name: name,
      domains: new Set(domains),
      sortedDomains: domains.slice().sort(),
      aliases: aliases || []
    };
  }

  var BRANDS = [
    makeBrand("paypal", "PayPal", ["paypal.com", "paypal.me", "paypalobjects.com"]),
    makeBrand("microsoft", "Microsoft",
      ["microsoft.com", "microsoftonline.com", "office.com", "office365.com",
        "outlook.com", "live.com", "sharepoint.com", "azure.com", "msn.com"],
      ["office365", "microsoft365", "outlook", "onedrive", "sharepoint"]),
    makeBrand("apple", "Apple", ["apple.com", "icloud.com", "me.com"],
      ["appleid", "icloud", "itunes"]),
    makeBrand("amazon", "Amazon",
      ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca", "amazon.fr",
        "amazon.it", "amazon.es", "amazon.co.jp", "amazon.in", "amazon.com.au",
        "amazon.com.br", "amazon.com.mx", "amazon.nl"]),
    makeBrand("google", "Google", ["google.com", "youtube.com", "gmail.com", "google.co.uk"],
      ["gmail"]),
    makeBrand("netflix", "Netflix", ["netflix.com"]),
    makeBrand("docusign", "DocuSign", ["docusign.com", "docusign.net"]),
    makeBrand("dropbox", "Dropbox", ["dropbox.com", "dropboxmail.com"]),
    makeBrand("linkedin", "LinkedIn", ["linkedin.com"]),
    makeBrand("facebook", "Facebook", ["facebook.com", "facebookmail.com", "fb.com", "meta.com"]),
    makeBrand("instagram", "Instagram", ["instagram.com"]),
    makeBrand("coinbase", "Coinbase", ["coinbase.com"]),
    makeBrand("github", "GitHub", ["github.com", "githubusercontent.com"]),
    makeBrand("adobe", "Adobe", ["adobe.com"]),
    makeBrand("wellsfargo", "Wells Fargo", ["wellsfargo.com", "wf.com"]),
    makeBrand("bankofamerica", "Bank of America", ["bankofamerica.com", "bofa.com"]),
    makeBrand("chase", "Chase", ["chase.com", "jpmorganchase.com"]),
    makeBrand("fedex", "FedEx", ["fedex.com"]),
    makeBrand("dhl", "DHL", ["dhl.com", "dhl.de"]),
    makeBrand("ups", "UPS", ["ups.com"]),
    makeBrand("usps", "USPS", ["usps.com"]),
    makeBrand("irs", "IRS", ["irs.gov"])
  ];

  var CONFUSABLES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0501": "d",
    "\u0455": "s", "\u04bb": "h", "\u051b": "q", "\u04cf": "l", "\u043a": "k",
    "\u043c": "m", "\u0442": "t", "\u0432": "b", "\u043d": "h", "\u0578": "n",
    "\u057d": "u", "\u03b1": "a", "\u03bf": "o", "\u03bd": "v", "\u03c1": "p",
    "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03c4": "t", "\u03c5": "u",
    "\u03f2": "c", "\u0131": "i", "\u0261": "g", "\u0269": "i", "\u029f": "l"
  };

  var ASCII_LOOKALIKES = {
    "0": "o", "1": "l", "i": "l", "|": "l", "!": "l", "3": "e",
    "5": "s", "4": "a", "@": "a", "$": "s", "7": "t"
  };

  var SHORTENERS = new Set([
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy",
    "bl.ink", "t.ly", "s.id", "lnkd.in", "qrco.de", "v.gd", "shorte.st",
    "adf.ly", "tr.im", "x.co", "soo.gd", "clck.ru", "u.to", "trib.al", "ift.tt",
    "dlvr.it", "short.io", "surl.li", "linktr.ee", "urlz.fr", "2no.co"
  ]);

  var SUSPICIOUS_TLDS = new Set([
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click",
    "link", "country", "kim", "men", "loan", "download", "racing", "review",
    "stream", "gdn", "bid", "win", "date", "faith", "party", "science",
    "cricket", "accountant", "rest", "cam", "icu", "buzz", "cyou", "monster",
    "sbs", "quest", "cfd", "bond", "lol", "mom", "fit", "beauty", "hair"
  ]);

  var TRACKING_DOMAINS = new Set([
    "list-manage.com", "mcsv.net", "sendgrid.net", "mandrillapp.com", "rs6.net",
    "exacttarget.com", "hubspotlinks.com", "hs-sites.com", "klclick.com",
    "klclick1.com", "mailgun.org", "createsend.com", "cmail19.com", "cmail20.com",
    "mailchimp.com", "awstrack.me", "sparkpostmail.com", "safelinks.protection.outlook.com"
  ]);

  var LOGIN_WORDS = [
    "login", "log-in", "signin", "sign-in", "logon", "verify", "account",
    "password", "passwd", "secure", "update", "banking", "wallet", "auth",
    "webscr", "confirm", "credential", "unlock", "billing", "payment"
  ];

  var FILE_EXTENSIONS = new Set([
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt",
    "htm", "html", "php", "asp", "aspx", "jpg", "jpeg", "png",
    "gif", "exe", "csv", "rtf", "odt"
  ]);

  var TRACKING_TITLE = "The link text and the real destination differ (tracking link)";
  var DANGEROUS_SCHEMES = new Set(["javascript", "data", "vbscript"]);
  var OPAQUE_SCHEMES = new Set(["mailto", "tel", "sms", "javascript", "data", "vbscript", "about"]);
  var NORMAL_PORTS = { http: 80, https: 443, ftp: 21 };
  var INVISIBLE_RE = /[\u00ad\u200b-\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]/;
  var HIDDEN_CSS_RE = /(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em|%)?|opacity\s*:\s*0(?:\.0+)?|max-height\s*:\s*0(?:px)?|line-height\s*:\s*0)/i;
  var HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;
  var HIDDEN_ATTR_RE = /\shidden(?:\s|=|>|\/)/i;

  var SUMMARIES = {
    "email|LIKELY PHISHING":
      "This email shows strong signs of phishing. It is very likely not from who it " +
      "claims to be, or it tries to send you somewhere dangerous.",
    "email|SUSPICIOUS":
      "This email has warning signs. It may turn out to be harmless, but treat it with " +
      "caution until you have checked it another way.",
    "email|LOOKS SAFE":
      "No warning signs were found in the pasted headers and links. The sender checks " +
      "that could be verified are consistent with who the email says it is from.",
    "link|LIKELY PHISHING":
      "This link shows strong signs of phishing. It is built to look like somewhere " +
      "you trust while really going somewhere else, or it hides where it goes.",
    "link|SUSPICIOUS":
      "This link has warning signs. It may be harmless, but do not open it until you " +
      "have confirmed where it really goes.",
    "link|LOOKS SAFE":
      "No warning signs were found in how this link is written."
  };

  var ADVICE = {
    "email|LIKELY PHISHING": [
      "Do not click any links, open any attachments, or reply.",
      "Do not enter passwords, codes, or payment details anywhere this email points you.",
      "Report it: use your email app's 'Report phishing' button or forward it to your " +
        "IT or security team, then delete it.",
      "If you already clicked or typed a password, change that password on the real " +
        "website (type the address yourself) and tell your IT team or bank."
    ],
    "email|SUSPICIOUS": [
      "Do not click links or open attachments yet.",
      "Check it another way: type the company's web address yourself, or contact the " +
        "sender using a phone number or address you already trust.",
      "If you cannot confirm it is genuine, report it as phishing."
    ],
    "email|LOOKS SAFE": [
      "Nothing here looks wrong, but PhishLens can only judge the text you pasted.",
      "Stay careful with unexpected requests for passwords, payments, or gift cards, " +
        "even from senders that pass these checks."
    ],
    "link|LIKELY PHISHING": [
      "Do not open this link.",
      "Do not enter passwords, codes, or payment details on the page it leads to.",
      "If it came in an email or message, report it as phishing and delete it.",
      "If you need the real site, type its address yourself or use a bookmark."
    ],
    "link|SUSPICIOUS": [
      "Do not open this link until you know where it really goes.",
      "Go to the site by typing its address yourself instead of using this link.",
      "If someone sent it to you unexpectedly, ask them through another channel."
    ],
    "link|LOOKS SAFE": [
      "The link looks normal, but PhishLens only checks how it is written, not the " +
        "page behind it.",
      "Still make sure the site name is one you expect before signing in."
    ]
  };

  // --- Defanging -------------------------------------------------------------

  var DEFANGED_SCHEMES = { http: "hxxp", https: "hxxps", ftp: "fxp", ftps: "fxps" };
  var SCHEME_RE = /^([A-Za-z][A-Za-z0-9+.-]*):/;

  function defangDots(text) {
    return String(text).replace(/(?<!\[)\.(?!\])/g, "[.]");
  }

  function defangDomain(domain) {
    return defangDots(domain);
  }

  function defangEmail(address) {
    return defangDots(address);
  }

  function defangUrl(url) {
    var s = String(url).trim();
    var m = SCHEME_RE.exec(s);
    if (m) {
      var scheme = m[1].toLowerCase();
      if (scheme !== "hxxp" && scheme !== "hxxps" && scheme !== "fxp" && scheme !== "fxps") {
        var rest = s.slice(m[0].length);
        if (DEFANGED_SCHEMES[scheme]) {
          s = DEFANGED_SCHEMES[scheme] + ":" + rest;
        } else {
          s = scheme + "[:]" + rest;
        }
      }
    }
    return defangDots(s);
  }

  function defangText(text) {
    var out = String(text).replace(/\b(?:https?|ftps?)(?=:)/gi, function (word) {
      var lw = word.toLowerCase();
      if (lw[0] === "f") {
        return lw.endsWith("s") ? "fxps" : "fxp";
      }
      return lw.endsWith("s") ? "hxxps" : "hxxp";
    });
    out = out.replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, function (m) {
      return defangDots(m);
    });
    return out.replace(/(?<=[A-Za-z0-9-])\.(?=[A-Za-z][A-Za-z0-9-])/g, "[.]");
  }

  // --- Punycode (RFC 3492) ---------------------------------------------------

  var PC_BASE = 36;
  var PC_TMIN = 1;
  var PC_TMAX = 26;
  var PC_SKEW = 38;
  var PC_DAMP = 700;
  var PC_INITIAL_BIAS = 72;
  var PC_INITIAL_N = 128;

  function pcAdapt(delta, numPoints, firstTime) {
    delta = firstTime ? Math.floor(delta / PC_DAMP) : (delta >> 1);
    delta += Math.floor(delta / numPoints);
    var k = 0;
    while (delta > (((PC_BASE - PC_TMIN) * PC_TMAX) >> 1)) {
      delta = Math.floor(delta / (PC_BASE - PC_TMIN));
      k += PC_BASE;
    }
    return k + Math.floor(((PC_BASE - PC_TMIN + 1) * delta) / (delta + PC_SKEW));
  }

  function pcBasicToDigit(code) {
    if (code - 48 < 10) return code - 22;
    if (code - 65 < 26) return code - 65;
    if (code - 97 < 26) return code - 97;
    return PC_BASE;
  }

  function pcDigitToBasic(digit) {
    return digit + 22 + 75 * (digit < 26 ? 1 : 0);
  }

  function punycodeDecode(input) {
    var output = [];
    var basic = input.lastIndexOf("-");
    if (basic < 0) basic = 0;
    for (var j = 0; j < basic; j++) {
      var c = input.charCodeAt(j);
      if (c >= 0x80) throw new Error("Invalid punycode");
      output.push(c);
    }
    var n = PC_INITIAL_N;
    var i = 0;
    var bias = PC_INITIAL_BIAS;
    var idx = basic > 0 ? basic + 1 : 0;
    while (idx < input.length) {
      var oldi = i;
      var w = 1;
      for (var k = PC_BASE; ; k += PC_BASE) {
        if (idx >= input.length) throw new Error("Invalid punycode");
        var digit = pcBasicToDigit(input.charCodeAt(idx++));
        if (digit >= PC_BASE) throw new Error("Invalid punycode");
        i += digit * w;
        var t = k <= bias ? PC_TMIN : (k >= bias + PC_TMAX ? PC_TMAX : k - bias);
        if (digit < t) break;
        w *= (PC_BASE - t);
      }
      var outLen = output.length + 1;
      bias = pcAdapt(i - oldi, outLen, oldi === 0);
      n += Math.floor(i / outLen);
      i %= outLen;
      output.splice(i++, 0, n);
    }
    return String.fromCodePoint.apply(null, output);
  }

  function punycodeEncode(input) {
    var codePoints = Array.from(input).map(function (ch) { return ch.codePointAt(0); });
    var output = [];
    for (var idx = 0; idx < codePoints.length; idx++) {
      if (codePoints[idx] < 0x80) output.push(String.fromCharCode(codePoints[idx]));
    }
    var basicLen = output.length;
    var handled = basicLen;
    if (basicLen > 0) output.push("-");
    var n = PC_INITIAL_N;
    var delta = 0;
    var bias = PC_INITIAL_BIAS;
    while (handled < codePoints.length) {
      var m = 0x10ffff + 1;
      for (var i = 0; i < codePoints.length; i++) {
        if (codePoints[i] >= n && codePoints[i] < m) m = codePoints[i];
      }
      delta += (m - n) * (handled + 1);
      n = m;
      for (var j = 0; j < codePoints.length; j++) {
        var cp = codePoints[j];
        if (cp < n) delta++;
        if (cp === n) {
          var q = delta;
          for (var k = PC_BASE; ; k += PC_BASE) {
            var t = k <= bias ? PC_TMIN : (k >= bias + PC_TMAX ? PC_TMAX : k - bias);
            if (q < t) break;
            output.push(String.fromCharCode(pcDigitToBasic(t + ((q - t) % (PC_BASE - t)))));
            q = Math.floor((q - t) / (PC_BASE - t));
          }
          output.push(String.fromCharCode(pcDigitToBasic(q)));
          bias = pcAdapt(delta, handled + 1, handled === basicLen);
          delta = 0;
          handled++;
        }
      }
      delta++;
      n++;
    }
    return output.join("");
  }

  // --- IP & Domain helpers ---------------------------------------------------

  function normalizeHost(host) {
    var h = String(host || "").trim().toLowerCase().replace(/\.+$/, "");
    if (h.startsWith("[") && h.endsWith("]")) {
      h = h.slice(1, -1);
    }
    return h;
  }

  function parseIpv4(host) {
    var parts = host.split(".");
    if (parts.length !== 4) return null;
    var nums = [];
    for (var i = 0; i < 4; i++) {
      if (!/^(?:0|[1-9]\d{0,2})$/.test(parts[i])) return null;
      var v = parseInt(parts[i], 10);
      if (v > 255) return null;
      nums.push(v);
    }
    return nums;
  }

  function parseIpv6(host) {
    if (host.indexOf(":") === -1) return null;
    var s = host;
    if (s.indexOf(":::") !== -1) return null;
    var halves = s.split("::");
    if (halves.length > 2) return null;

    function parseGroups(part) {
      if (!part) return [];
      var items = part.split(":");
      var out = [];
      for (var i = 0; i < items.length; i++) {
        var item = items[i];
        if (i === items.length - 1 && item.indexOf(".") !== -1) {
          var v4 = parseIpv4(item);
          if (!v4) return null;
          out.push((v4[0] << 8) | v4[1]);
          out.push((v4[2] << 8) | v4[3]);
        } else if (/^[0-9a-f]{1,4}$/i.test(item)) {
          out.push(parseInt(item, 16));
        } else {
          return null;
        }
      }
      return out;
    }

    var left = parseGroups(halves[0]);
    if (!left) return null;
    if (halves.length === 1) {
      return left.length === 8 ? left : null;
    }
    var right = parseGroups(halves[1]);
    if (!right) return null;
    var missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    var groups = left.slice();
    for (var k = 0; k < missing; k++) groups.push(0);
    return groups.concat(right);
  }

  function formatIpv6(groups) {
    var bestStart = -1;
    var bestLen = 0;
    var curStart = -1;
    var curLen = 0;
    for (var i = 0; i < 8; i++) {
      if (groups[i] === 0) {
        if (curStart === -1) curStart = i;
        curLen++;
        if (curLen > bestLen) {
          bestStart = curStart;
          bestLen = curLen;
        }
      } else {
        curStart = -1;
        curLen = 0;
      }
    }
    if (bestLen < 2) {
      return groups.map(function (g) { return g.toString(16); }).join(":");
    }
    var left = groups.slice(0, bestStart).map(function (g) { return g.toString(16); }).join(":");
    var right = groups.slice(bestStart + bestLen).map(function (g) { return g.toString(16); }).join(":");
    return left + "::" + right;
  }

  function isIp(host) {
    var h = normalizeHost(host);
    return parseIpv4(h) !== null || parseIpv6(h) !== null;
  }

  function isPrivateIp(ip) {
    var h = normalizeHost(ip);
    var v4 = parseIpv4(h);
    if (v4) {
      if (v4[0] === 10) return true;
      if (v4[0] === 172 && v4[1] >= 16 && v4[1] <= 31) return true;
      if (v4[0] === 192 && v4[1] === 168) return true;
      if (v4[0] === 127) return true;
      if (v4[0] === 169 && v4[1] === 254) return true;
      if (v4[0] === 100 && v4[1] >= 64 && v4[1] <= 127) return true;
      return false;
    }
    var v6 = parseIpv6(h);
    if (v6) {
      var isLoopback = v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0 &&
        v6[4] === 0 && v6[5] === 0 && v6[6] === 0 && v6[7] === 1;
      if (isLoopback) return true;
      if ((v6[0] & 0xfe00) === 0xfc00) return true; // fc00::/7
      if ((v6[0] & 0xffc0) === 0xfe80) return true; // fe80::/10
    }
    return false;
  }

  function toUnicode(host) {
    return normalizeHost(host).split(".").map(function (label) {
      if (label.startsWith("xn--")) {
        try {
          return punycodeDecode(label.slice(4));
        } catch (_err) {
          return label;
        }
      }
      return label;
    }).join(".");
  }

  function toAscii(host) {
    return normalizeHost(host).split(".").map(function (label) {
      if (hasNonAscii(label)) {
        try {
          return "xn--" + punycodeEncode(label);
        } catch (_err) {
          return label;
        }
      }
      return label;
    }).join(".");
  }

  function hasNonAscii(text) {
    for (var i = 0; i < text.length; i++) {
      if (text.charCodeAt(i) > 127) return true;
    }
    return false;
  }

  function registrableDomain(host) {
    var h = normalizeHost(host);
    if (!h || isIp(h)) return h;
    var labels = h.split(".").filter(Boolean);
    if (labels.length >= 3 && MULTI_LABEL_SUFFIXES.has(labels.slice(-2).join("."))) {
      return labels.slice(-3).join(".");
    }
    return labels.slice(-2).join(".");
  }

  function subdomainLabels(host) {
    var h = normalizeHost(host);
    if (!h || isIp(h)) return [];
    var labels = h.split(".");
    var regLen = registrableDomain(h).split(".").length;
    return labels.slice(0, Math.max(0, labels.length - regLen));
  }

  function tld(host) {
    var h = normalizeHost(host);
    if (isIp(h)) return "";
    var idx = h.lastIndexOf(".");
    return idx === -1 ? h : h.slice(idx + 1);
  }

  function sameOrganization(a, b) {
    if (!a || !b) return false;
    return registrableDomain(toAscii(a)) === registrableDomain(toAscii(b));
  }

  function isFreeMail(domain) {
    return FREE_MAIL_DOMAINS.has(registrableDomain(domain));
  }

  function brandOwning(host) {
    var reg = registrableDomain(toAscii(host));
    for (var i = 0; i < BRANDS.length; i++) {
      if (BRANDS[i].domains.has(reg)) return BRANDS[i];
    }
    return null;
  }

  function skeleton(text) {
    var s = String(text).toLowerCase();
    var mapped = "";
    for (var i = 0; i < s.length; i++) {
      mapped += CONFUSABLES[s[i]] || s[i];
    }
    mapped = mapped.normalize("NFKD").replace(/\p{Mn}/gu, "");
    var out = "";
    for (var j = 0; j < mapped.length; j++) {
      out += ASCII_LOOKALIKES[mapped[j]] || mapped[j];
    }
    return out.replace(/rn/g, "m").replace(/vv/g, "w");
  }

  function editDistance(a, b) {
    var alen = a.length;
    var blen = b.length;
    var rows = [];
    for (var i = 0; i <= alen; i++) {
      var row = new Array(blen + 1);
      row[0] = i;
      rows.push(row);
    }
    for (var j = 0; j <= blen; j++) rows[0][j] = j;
    for (var r = 1; r <= alen; r++) {
      for (var c = 1; c <= blen; c++) {
        var cost = a[r - 1] === b[c - 1] ? 0 : 1;
        var val = Math.min(rows[r - 1][c] + 1, rows[r][c - 1] + 1, rows[r - 1][c - 1] + cost);
        if (r > 1 && c > 1 && a[r - 1] === b[c - 2] && a[r - 2] === b[c - 1]) {
          val = Math.min(val, rows[r - 2][c - 2] + 1);
        }
        rows[r][c] = val;
      }
    }
    return rows[alen][blen];
  }

  function explainLookalike(lookalike, host) {
    var real = lookalike.brand.sortedDomains.slice(0, 2).join(" or ");
    if (lookalike.kind === "lookalike") {
      return "'" + host + "' is spelled to look like " + lookalike.brand.name +
        "'s real domain (" + real + "), but it is a different domain: " + lookalike.domain + ".";
    }
    if (lookalike.kind === "subdomain") {
      return "'" + host + "' puts the name " + lookalike.brand.name +
        " at the front, but the part that decides where it really goes is " + lookalike.domain +
        ", which " + lookalike.brand.name + " does not own.";
    }
    return "'" + host + "' uses the name " + lookalike.brand.name + ", but " +
      lookalike.domain + " is not one of " + lookalike.brand.name + "'s real domains (" + real + ").";
  }

  function labelMatch(label, brand) {
    var key = brand.key;
    var tokens = label.split(/[-_]/).filter(Boolean);
    if (label === key || tokens.indexOf(key) !== -1) return "contains";
    if (key.length >= 6 && label.indexOf(key) !== -1) return "contains";
    var keySkel = skeleton(key);
    var candidates = [label].concat(tokens);
    for (var i = 0; i < candidates.length; i++) {
      var candidate = candidates[i];
      if (candidate === key) continue;
      if (skeleton(candidate) === keySkel) return "lookalike";
      if (key.length >= 6 && (editDistance(candidate, key) === 1 ||
          editDistance(skeleton(candidate), keySkel) === 1)) {
        return "lookalike";
      }
    }
    return null;
  }

  function brandLookalike(host) {
    var h = normalizeHost(host);
    if (!h || isIp(h) || brandOwning(h)) return null;
    var uni = toUnicode(h);
    var reg = registrableDomain(toAscii(h));
    var main = registrableDomain(uni).split(".")[0];
    for (var i = 0; i < BRANDS.length; i++) {
      var kind = labelMatch(main, BRANDS[i]);
      if (kind) return { brand: BRANDS[i], kind: kind, domain: reg };
    }
    var subs = subdomainLabels(uni);
    for (var s = 0; s < subs.length; s++) {
      for (var b = 0; b < BRANDS.length; b++) {
        if (labelMatch(subs[s], BRANDS[b])) {
          return { brand: BRANDS[b], kind: "subdomain", domain: reg };
        }
      }
    }
    return null;
  }

  function brandInText(text) {
    var lowered = String(text || "").toLowerCase();
    var compact = lowered.replace(/[^a-z0-9]/g, "");
    var words = new Set(lowered.match(/[a-z0-9]+/g) || []);
    for (var i = 0; i < BRANDS.length; i++) {
      var brand = BRANDS[i];
      var names = [brand.key].concat(brand.aliases);
      for (var j = 0; j < names.length; j++) {
        var name = names[j];
        if (name.length <= 4) {
          if (words.has(name)) return brand;
        } else if (compact.indexOf(name) !== -1) {
          return brand;
        }
      }
    }
    return null;
  }

  // --- Verdict ---------------------------------------------------------------

  function decide(findings, subject) {
    var subj = subject || "email";
    var warnings = findings.filter(function (f) { return f.severity !== INFO; });
    warnings.sort(function (a, b) { return RANK[b.severity] - RANK[a.severity]; });
    var notes = findings.filter(function (f) { return f.severity === INFO; });
    var points = warnings.reduce(function (acc, f) { return acc + POINTS[f.severity]; }, 0);
    var hasHigh = warnings.some(function (f) { return f.severity === HIGH; });
    var level;
    if (hasHigh || points >= PHISHING_POINTS) {
      level = LIKELY_PHISHING;
    } else if (points >= SUSPICIOUS_POINTS) {
      level = SUSPICIOUS;
    } else {
      level = LOOKS_SAFE;
    }
    var key = subj + "|" + level;
    return {
      level: level,
      summary: SUMMARIES[key],
      reasons: warnings,
      notes: notes,
      advice: ADVICE[key].slice(),
      points: points
    };
  }

  function worst(findings) {
    var best = INFO;
    for (var i = 0; i < findings.length; i++) {
      if (RANK[findings[i].severity] > RANK[best]) best = findings[i].severity;
    }
    return best;
  }

  // --- URL analysis ----------------------------------------------------------

  function safeUnquote(text) {
    var s = String(text || "");
    try {
      return decodeURIComponent(s);
    } catch (_err) {
      return s.replace(/%([0-9a-fA-F]{2})/g, function (_m, hex) {
        return String.fromCharCode(parseInt(hex, 16));
      });
    }
  }

  function refang(text) {
    return String(text || "")
      .replace(/\bhxxp/gi, "http")
      .replace(/\bfxp/gi, "ftp")
      .replace(/\[\.\]/g, ".")
      .replace(/\(\.\)/g, ".")
      .replace(/\[dot\]/g, ".")
      .replace(/\[:\/\/\]/g, "://")
      .replace(/\[:\]/g, ":");
  }

  function parseUrl(raw) {
    var stripped = String(raw || "").trim().replace(/^[<>"']+|[<>"']+$/g, "");
    var text = refang(stripped);
    var scheme = "";
    var rest = text;
    var m = SCHEME_RE.exec(text);
    if (m) {
      var candidate = m[1].toLowerCase();
      var after = text.slice(m[0].length);
      var prefix2 = after.slice(0, 2);
      if (prefix2 === "//" || prefix2 === "\\\\" || prefix2 === "/\\" || prefix2 === "\\/" ||
          OPAQUE_SCHEMES.has(candidate)) {
        scheme = candidate;
        rest = after;
      }
    }
    if (OPAQUE_SCHEMES.has(scheme)) {
      var opHost = "";
      if (scheme === "mailto") {
        var beforeQ = rest.split("?")[0];
        var atIdx = beforeQ.lastIndexOf("@");
        opHost = atIdx === -1 ? "" : beforeQ.slice(atIdx + 1);
      }
      return {
        original: raw,
        scheme: scheme,
        userinfo: "",
        host: normalizeHost(opHost),
        port: "",
        rest: rest
      };
    }
    rest = rest.replace(/^[/\\]+/, "");
    var authMatch = /^[^/\\?#]*/.exec(rest);
    var authority = authMatch ? authMatch[0] : "";
    var remainder = rest.slice(authority.length);
    var atPos = authority.lastIndexOf("@");
    var userinfo = atPos === -1 ? "" : authority.slice(0, atPos);
    var hostport = atPos === -1 ? authority : authority.slice(atPos + 1);
    var host = "";
    var port = "";
    if (hostport.startsWith("[")) {
      var closeIdx = hostport.indexOf("]");
      if (closeIdx !== -1) {
        host = hostport.slice(1, closeIdx);
        var tail = hostport.slice(closeIdx + 1);
        port = tail.startsWith(":") ? tail.slice(1) : "";
      } else {
        host = hostport.slice(1);
      }
    } else if ((hostport.match(/:/g) || []).length === 1) {
      var splitIdx = hostport.indexOf(":");
      host = hostport.slice(0, splitIdx);
      port = hostport.slice(splitIdx + 1);
    } else {
      host = hostport;
    }
    return {
      original: raw,
      scheme: scheme,
      userinfo: userinfo,
      host: host.toLowerCase().replace(/\.+$/, ""),
      port: port,
      rest: remainder
    };
  }

  function ipLiteral(host) {
    var v4 = parseIpv4(host);
    if (v4) return [v4.join("."), false];
    var v6 = parseIpv6(host);
    if (v6) return [formatIpv6(v6), false];

    if (/^\d{4,10}$/.test(host)) {
      var n = Number(host);
      if (n < 4294967296) {
        return [
          ((n >>> 24) & 255) + "." + ((n >>> 16) & 255) + "." +
            ((n >>> 8) & 255) + "." + (n & 255),
          true
        ];
      }
    }
    if (/^0x[0-9a-f]{1,8}$/i.test(host)) {
      var h = parseInt(host, 16);
      return [
        ((h >>> 24) & 255) + "." + ((h >>> 16) & 255) + "." +
          ((h >>> 8) & 255) + "." + (h & 255),
        true
      ];
    }
    var parts = host.split(".");
    if (parts.length === 4 && parts.every(function (p) { return /^(?:0x[0-9a-f]+|\d+)$/i.test(p); })) {
      var vals = [];
      for (var i = 0; i < 4; i++) {
        var p = parts[i];
        var v;
        if (/^0x/i.test(p)) {
          v = parseInt(p, 16);
        } else if (p.length > 1 && p.startsWith("0")) {
          if (!/^[0-7]+$/.test(p)) return [null, false];
          v = parseInt(p, 8);
        } else {
          v = parseInt(p, 10);
        }
        if (isNaN(v) || v >= 256) return [null, false];
        vals.push(v);
      }
      return [vals.join("."), true];
    }
    return [null, false];
  }

  var HOST_IN_TEXT_RE = /(?:\b[a-z][a-z0-9+.-]*:\/\/)?((?:[a-z0-9\u00a1-\ufffd](?:[a-z0-9\u00a1-\ufffd-]*[a-z0-9\u00a1-\ufffd])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]+))\b/gi;

  function hostFromText(text) {
    var refanged = refang(text);
    HOST_IN_TEXT_RE.lastIndex = 0;
    var match;
    while ((match = HOST_IN_TEXT_RE.exec(refanged)) !== null) {
      var host = match[1].toLowerCase();
      var writtenAsLink = match[0].indexOf("://") !== -1 || host.startsWith("www.");
      var ext = host.slice(host.lastIndexOf(".") + 1);
      if (writtenAsLink || !FILE_EXTENSIONS.has(ext)) {
        return host;
      }
    }
    return null;
  }

  function checkDomain(host, findings) {
    function add(sev, title, detail) {
      findings.push({ severity: sev, title: title, detail: detail });
    }
    var unicodeHost = toUnicode(host);
    var asciiHost = toAscii(host);
    var reg = registrableDomain(asciiHost);
    var shown = defangDomain(asciiHost);

    if (hasNonAscii(unicodeHost)) {
      add(MEDIUM, "The site name uses international (look-alike) characters",
        shown + " is punycode for '" + defangDomain(unicodeHost) + "'. Letters from other " +
        "alphabets can look identical to normal ones, so the name may not be what it seems.");
    }

    var lookalike = brandLookalike(asciiHost);
    if (lookalike) {
      var titles = {
        lookalike: "The site name imitates " + lookalike.brand.name,
        subdomain: lookalike.brand.name + "'s name is used as a decoy at the front of the address",
        contains: "The site name borrows the " + lookalike.brand.name + " name"
      };
      add(HIGH, titles[lookalike.kind], explainLookalike(lookalike, defangDomain(unicodeHost)));
    }

    if (SHORTENERS.has(reg) || SHORTENERS.has(asciiHost)) {
      add(MEDIUM, "The link uses a URL shortener that hides the real destination",
        defangDomain(reg) + " is a link-shortening service. PhishLens does not open links, " +
        "so the final site cannot be checked; phishers use shorteners for exactly that reason.");
    }

    var subs = subdomainLabels(asciiHost).filter(function (label) { return label !== "www"; });
    if (subs.length >= 3) {
      add(MEDIUM, "The address has an unusual number of subdomains (" + subs.length + ")",
        "The part that decides where it goes is " + defangDomain(reg) + "; the long chain " +
        "before it is usually there to bury that part out of sight.");
    }

    var hostTld = tld(asciiHost);
    if (SUSPICIOUS_TLDS.has(hostTld)) {
      add(LOW, "The site uses the ." + hostTld + " ending, which is often abused",
        "Many ." + hostTld + " domains are cheap or free to register and show " +
        "up often in phishing. This alone is not proof.");
    }

    var regLabel = registrableDomain(unicodeHost).split(".")[0];
    if ((regLabel.match(/-/g) || []).length >= 3) {
      add(LOW, "The domain name is a long string of hyphenated words",
        "Names like " + defangDomain(reg) + " are typical of throwaway phishing domains.");
    }
  }

  function checkDisplayText(text, host, findings) {
    var shown = hostFromText(text);
    if (!shown) return;
    if (sameOrganization(shown, host)) return;
    var asciiHost = toAscii(host);
    var actualReg = registrableDomain(asciiHost);
    if (TRACKING_DOMAINS.has(actualReg) || asciiHost.endsWith(".safelinks.protection.outlook.com")) {
      findings.push({
        severity: MEDIUM,
        title: TRACKING_TITLE,
        detail: "The text shows " + defangDomain(shown) + " but the link goes to " +
          defangDomain(actualReg) + ", an email click-tracking service. That is common in " +
          "newsletters, but you cannot see the final site."
      });
      return;
    }
    findings.push({
      severity: HIGH,
      title: "The link text shows one site but the link goes to another",
      detail: "You see '" + defangUrl(String(text).trim()) + "', but clicking would take you to " +
        defangDomain(host) + ". Showing a trusted address while linking elsewhere is a " +
        "classic phishing trick."
    });
  }

  function finishUrl(raw, host, displayText, findings) {
    return {
      url: raw,
      defanged: defangUrl(refang(String(raw || "").trim())),
      host: host,
      display_text: displayText || null,
      findings: findings,
      verdict: decide(findings, "link")
    };
  }

  function analyzeUrl(raw, displayText) {
    var parsed = parseUrl(raw);
    var findings = [];
    function add(sev, title, detail) {
      findings.push({ severity: sev, title: title, detail: detail });
    }
    var host = normalizeHost(safeUnquote(parsed.host));
    var shownHost = host ? defangDomain(host) : "(none)";

    if (INVISIBLE_RE.test(String(raw || "")) || INVISIBLE_RE.test(String(displayText || ""))) {
      add(HIGH, "The link hides invisible characters",
        "Zero-width or direction-override characters do not print. They can disguise " +
        "the site name or reverse how the rest of the address is read.");
    }

    if (DANGEROUS_SCHEMES.has(parsed.scheme)) {
      add(HIGH, "The link runs code or embeds content (" + parsed.scheme + ":) instead of opening a website",
        "A '" + parsed.scheme + ":' link does not go to a normal web page. Attackers use it to run " +
        "scripts or show a fake page built into the link itself.");
      return finishUrl(raw, host, displayText, findings);
    }
    if (parsed.scheme === "file") {
      add(MEDIUM, "The link points to a file on a computer or network share",
        "'file:' links open files directly. They can be used to leak your Windows " +
        "login details or run something from a shared folder.");
    }
    if (!host && !OPAQUE_SCHEMES.has(parsed.scheme)) {
      add(MEDIUM, "The link has no site name",
        "PhishLens could not find a website name in this link, which usually means " +
        "it is broken or deliberately malformed.");
      return finishUrl(raw, host, displayText, findings);
    }

    if (parsed.userinfo) {
      var fake = parsed.userinfo.split(":")[0];
      add(HIGH, "The link uses an '@' trick to hide where it really goes",
        "Everything before the '@' ('" + defangDomain(safeUnquote(fake)) + "') is ignored by " +
        "browsers. The link really goes to " + shownHost + ".");
    }

    if (host !== normalizeHost(parsed.host)) {
      add(MEDIUM, "The site name is disguised with percent-encoding",
        "The site name is written with %-codes; it decodes to " + shownHost + ". Real sites " +
        "do not need to hide their own name.");
    }

    var ipInfo = ipLiteral(host);
    var ip = ipInfo[0];
    var obfuscated = ipInfo[1];
    if (ip) {
      if (obfuscated) {
        add(HIGH, "The site is a disguised numeric IP address",
          "'" + shownHost + "' is the IP address " + defangDomain(ip) + " written in an unusual " +
          "number format so it does not look like an address. Real companies do not do this.");
      } else {
        add(MEDIUM, "The link goes to a raw IP address instead of a website name",
          "It points straight at " + defangDomain(ip) + ". Legitimate companies almost " +
          "always use their own domain name; a bare number hides who runs the server.");
      }
    } else if (host) {
      checkDomain(host, findings);
    }

    var scheme = parsed.scheme || "";
    if (parsed.port && /^\d+$/.test(parsed.port) && parseInt(parsed.port, 10) !== (NORMAL_PORTS[scheme] || -1)) {
      add(MEDIUM, "The link uses an unusual port (" + parsed.port + ")",
        "Normal websites use the standard port. A link to port " + parsed.port + " often means a " +
        "temporary or improvised server.");
    } else if (parsed.port && !/^\d+$/.test(parsed.port)) {
      add(MEDIUM, "The site part of the link is malformed",
        "The text after ':' in the site name is not a valid port number, which is a " +
        "common way to confuse link checkers.");
    }

    var lowered = safeUnquote(parsed.rest).toLowerCase();
    if (scheme === "http") {
      var word = null;
      for (var i = 0; i < LOGIN_WORDS.length; i++) {
        if (lowered.indexOf(LOGIN_WORDS[i]) !== -1) {
          word = LOGIN_WORDS[i];
          break;
        }
      }
      if (word) {
        add(MEDIUM, "A sign-in style page is served over plain http",
          "The address contains '" + word + "' but uses http, not https, so anything typed " +
          "there would travel unencrypted. Real sign-in pages always use https.");
      }
    }
    var nested = /(?:https?|hxxps?)(?::|%3a)(?:\/\/|%2f%2f)([^&\s/%]+)/.exec(lowered);
    if (nested) {
      add(LOW, "The link carries another web address inside it",
        "It contains a second address (" + defangDomain(nested[1]) + "). Sites that " +
        "forward you on like this (open redirects) are used to hide the final destination.");
    }

    if (displayText) {
      checkDisplayText(displayText, host, findings);
    }

    return finishUrl(raw, host, displayText, findings);
  }

  // --- Link extraction from plain text and HTML ------------------------------

  function decodeHtmlEntities(str) {
    return String(str || "")
      .replace(/&amp;/gi, "&")
      .replace(/&lt;/gi, "<")
      .replace(/&gt;/gi, ">")
      .replace(/&quot;/gi, '"')
      .replace(/&#39;|&apos;|&#x27;/gi, "'")
      .replace(/&nbsp;/gi, " ")
      .replace(/&#(\d+);/g, function (_m, num) {
        return String.fromCodePoint(parseInt(num, 10));
      })
      .replace(/&#x([0-9a-f]+);/gi, function (_m, hex) {
        return String.fromCodePoint(parseInt(hex, 16));
      });
  }

  function cleanPlain(url) {
    var u = url.replace(/[.,;:!?]+$/, "");
    while (u.endsWith(")") && (u.match(/\(/g) || []).length < (u.match(/\)/g) || []).length) {
      u = u.slice(0, -1);
    }
    while (u.endsWith("]") && (u.match(/\[/g) || []).length < (u.match(/\]/g) || []).length) {
      u = u.slice(0, -1);
    }
    return u;
  }

  var PLAIN_URL_RE = /\b(?:(?:https?|ftp):\/\/|www\.)[^\s<>"'`]+/gi;

  function extractLinks(text, limit) {
    var maxLinks = limit || 50;
    var found = new Map();
    var src = String(text || "");
    var plainSource = src;

    if (/<a\s/i.test(src) || /<(?:html|body|div|p|table)\b/i.test(src)) {
      var outsideParts = [];
      var anchorRe = /<a\b([^>]*)>([\s\S]*?)<\/a>/gi;
      var lastIndex = 0;
      var m;
      while ((m = anchorRe.exec(src)) !== null) {
        outsideParts.push(src.slice(lastIndex, m.index));
        lastIndex = anchorRe.lastIndex;
        var attrs = m[1];
        var inner = m[2];
        var hrefMatch = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
        if (hrefMatch) {
          var href = decodeHtmlEntities((hrefMatch[1] || hrefMatch[2] || hrefMatch[3] || "").trim());
          var label = decodeHtmlEntities(inner.replace(/<[^>]*>/g, "")).replace(/\s+/g, " ").trim();
          var sm = SCHEME_RE.exec(href);
          var scheme = sm ? sm[1].toLowerCase() : "";
          if (scheme === "http" || scheme === "https" || scheme === "ftp" || scheme === "file" ||
              DANGEROUS_SCHEMES.has(scheme) || href.toLowerCase().startsWith("www.")) {
            if (!found.has(href)) found.set(href, label || null);
          }
        }
      }
      outsideParts.push(src.slice(lastIndex));
      plainSource = decodeHtmlEntities(outsideParts.join(" ").replace(/<[^>]*>/g, " "));
    }

    PLAIN_URL_RE.lastIndex = 0;
    var pm;
    while ((pm = PLAIN_URL_RE.exec(plainSource)) !== null) {
      var cleaned = cleanPlain(pm[0]);
      if (!found.has(cleaned)) found.set(cleaned, null);
    }

    var out = [];
    found.forEach(function (label, url) {
      if (out.length < maxLinks) out.push([url, label]);
    });
    return out;
  }

  function analyzeText(text) {
    var stripped = String(text || "").trim();
    if (!stripped) return [];
    if (stripped.indexOf("<") !== -1 && /<a\s/i.test(stripped)) {
      return extractLinks(stripped).map(function (pair) {
        return analyzeUrl(pair[0], pair[1]);
      });
    }
    return [analyzeUrl(stripped, null)];
  }

  // --- MIME / RFC 5322 decoding helpers --------------------------------------

  var B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  function base64ToBytes(b64) {
    var clean = String(b64 || "").replace(/[^A-Za-z0-9+/=]/g, "");
    var out = [];
    for (var i = 0; i < clean.length; i += 4) {
      var a = B64_CHARS.indexOf(clean[i]);
      var b = B64_CHARS.indexOf(clean[i + 1]);
      var c = clean[i + 2] === "=" ? -1 : B64_CHARS.indexOf(clean[i + 2]);
      var d = clean[i + 3] === "=" ? -1 : B64_CHARS.indexOf(clean[i + 3]);
      if (a < 0 || b < 0) continue;
      out.push((a << 2) | (b >> 4));
      if (c >= 0) out.push(((b & 15) << 4) | (c >> 2));
      if (d >= 0) out.push(((c & 3) << 6) | d);
    }
    return out;
  }

  function bytesToUtf8(bytes) {
    if (typeof TextDecoder !== "undefined") {
      try {
        return new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(bytes));
      } catch (_err) {
        // Fallback to manual UTF-8 decoding below.
      }
    }
    var out = "";
    var i = 0;
    while (i < bytes.length) {
      var b0 = bytes[i++];
      if (b0 < 0x80) {
        out += String.fromCharCode(b0);
      } else if ((b0 & 0xe0) === 0xc0 && i < bytes.length) {
        var b1 = bytes[i++];
        out += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
      } else if ((b0 & 0xf0) === 0xe0 && i + 1 < bytes.length) {
        var c1 = bytes[i++];
        var c2 = bytes[i++];
        out += String.fromCharCode(((b0 & 0x0f) << 12) | ((c1 & 0x3f) << 6) | (c2 & 0x3f));
      } else if ((b0 & 0xf8) === 0xf0 && i + 2 < bytes.length) {
        var d1 = bytes[i++];
        var d2 = bytes[i++];
        var d3 = bytes[i++];
        var cp = ((b0 & 0x07) << 18) | ((d1 & 0x3f) << 12) | ((d2 & 0x3f) << 6) | (d3 & 0x3f);
        out += String.fromCodePoint(cp);
      } else {
        out += "\ufffd";
      }
    }
    return out;
  }

  function decodeQuotedPrintable(text, isHeader) {
    var s = String(text || "").replace(/=\r?\n/g, "");
    if (isHeader) s = s.replace(/_/g, " ");
    var bytes = [];
    for (var i = 0; i < s.length; i++) {
      if (s[i] === "=" && i + 2 < s.length && /^[0-9a-fA-F]{2}$/.test(s.slice(i + 1, i + 3))) {
        bytes.push(parseInt(s.slice(i + 1, i + 3), 16));
        i += 2;
      } else {
        bytes.push(s.charCodeAt(i) & 0xff);
      }
    }
    return bytesToUtf8(bytes);
  }

  function decodeMimeHeader(value) {
    var s = String(value || "");
    if (s.indexOf("=?") === -1) return s;
    // RFC 2047: remove linear whitespace between adjacent encoded-words.
    s = s.replace(/(\?=[ \t]+)(?==\?)/g, "?=");
    return s.replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, function (full, _charset, enc, payload) {
      try {
        if (enc.toLowerCase() === "b") {
          return bytesToUtf8(base64ToBytes(payload));
        }
        return decodeQuotedPrintable(payload, true);
      } catch (_err) {
        return full;
      }
    });
  }

  function unfold(value) {
    return String(value || "").replace(/\s*\r?\n\s+/g, " ").trim();
  }

  function stripComments(value) {
    var out = [];
    var depth = 0;
    var quoted = false;
    for (var i = 0; i < value.length; i++) {
      var ch = value[i];
      if (ch === '"' && depth === 0) quoted = !quoted;
      if (!quoted) {
        if (ch === "(") {
          depth++;
          continue;
        }
        if (ch === ")" && depth > 0) {
          depth--;
          continue;
        }
      }
      if (depth === 0) out.push(ch);
    }
    return out.join("");
  }

  function domainOf(value) {
    var v = String(value || "").trim().replace(/^[<>"']+|[<>"']+$/g, "");
    if (!v) return "";
    var idx = v.lastIndexOf("@");
    return idx === -1 ? normalizeHost(v) : normalizeHost(v.slice(idx + 1));
  }

  function parseSingleAddress(raw) {
    var s = unfold(raw);
    if (!s) return { display: "", address: "" };
    var angle = /<([^<>]+)>/.exec(s);
    if (angle) {
      var addr = angle[1].trim().toLowerCase();
      var disp = s.slice(0, angle.index).trim();
      if (disp.startsWith('"') && disp.endsWith('"') && disp.length >= 2) {
        disp = disp.slice(1, -1).replace(/\\(.)/g, "$1");
      }
      return { display: decodeMimeHeader(disp).trim(), address: addr };
    }
    var stripped = stripComments(s).trim();
    return { display: "", address: stripped.toLowerCase() };
  }

  function parseAddressList(values) {
    var results = [];
    for (var i = 0; i < values.length; i++) {
      var line = unfold(values[i]);
      var parts = [];
      var cur = "";
      var inQuotes = false;
      var inAngle = false;
      for (var c = 0; c < line.length; c++) {
        var ch = line[c];
        if (ch === '"' && line[c - 1] !== "\\") inQuotes = !inQuotes;
        if (!inQuotes) {
          if (ch === "<") inAngle = true;
          else if (ch === ">") inAngle = false;
        }
        if (ch === "," && !inQuotes && !inAngle) {
          parts.push(cur);
          cur = "";
        } else {
          cur += ch;
        }
      }
      if (cur.trim()) parts.push(cur);
      for (var p = 0; p < parts.length; p++) {
        var parsed = parseSingleAddress(parts[p]);
        if (parsed.address) results.push(parsed);
      }
    }
    return results;
  }

  function addressDomain(addrObj) {
    if (!addrObj || !addrObj.address || addrObj.address.indexOf("@") === -1) return "";
    return normalizeHost(addrObj.address.slice(addrObj.address.lastIndexOf("@") + 1));
  }

  function parseRawHeadersAndBody(text) {
    var normalized = String(text || "").replace(/^\ufeff/, "").replace(/\r\n/g, "\n").replace(/\r/g, "\n").replace(/^\n+/, "");
    if (normalized.startsWith("From ") && !/^From:\s/.test(normalized)) {
      var nl = normalized.indexOf("\n");
      normalized = nl === -1 ? "" : normalized.slice(nl + 1);
    }
    var sepIdx = normalized.indexOf("\n\n");
    var headerBlock = sepIdx === -1 ? normalized : normalized.slice(0, sepIdx);
    var bodyBlock = sepIdx === -1 ? "" : normalized.slice(sepIdx + 2);

    var headers = {};
    var lines = headerBlock.split("\n");
    var currentName = null;
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      if (!line) continue;
      if ((line[0] === " " || line[0] === "\t") && currentName !== null) {
        var arr = headers[currentName];
        arr[arr.length - 1] += "\n" + line;
        continue;
      }
      var colon = line.indexOf(":");
      if (colon <= 0) break;
      var name = line.slice(0, colon).trim().toLowerCase();
      if (!/^[a-z0-9-]+$/.test(name)) break;
      var val = line.slice(colon + 1).trim();
      if (!headers[name]) headers[name] = [];
      headers[name].push(val);
      currentName = name;
    }
    return { headers: headers, body: bodyBlock };
  }

  function extractMimeBody(headers, rawBody) {
    if (!rawBody) return "";
    var ct = unfold((headers["content-type"] && headers["content-type"][0]) || "text/plain");
    var cte = unfold((headers["content-transfer-encoding"] && headers["content-transfer-encoding"][0]) || "").toLowerCase();
    var ctLower = ct.toLowerCase();

    if (ctLower.startsWith("multipart/")) {
      var bm = /boundary\s*=\s*(?:"([^"]+)"|([^\s;]+))/i.exec(ct);
      if (bm) {
        var boundary = bm[1] || bm[2];
        var delim = "--" + boundary;
        var chunks = [];
        var rawParts = rawBody.split(delim);
        for (var i = 1; i < rawParts.length; i++) {
          var part = rawParts[i];
          if (part.startsWith("--")) break;
          part = part.replace(/^\r?\n/, "");
          var parsedPart = parseRawHeadersAndBody(part);
          var subText = extractMimeBody(parsedPart.headers, parsedPart.body);
          if (subText) chunks.push(subText);
        }
        return chunks.join("\n");
      }
    }

    var mainType = ctLower.split(";")[0].trim().split("/")[0];
    if (mainType && mainType !== "text") return "";

    if (cte === "base64") {
      return bytesToUtf8(base64ToBytes(rawBody));
    }
    if (cte === "quoted-printable") {
      return decodeQuotedPrintable(rawBody, false);
    }
    return rawBody;
  }

  // --- Header checks (exact parity with phishlens/headers.py) ----------------

  function parseAuthenticationResults(value) {
    var raw = unfold(value);
    var policyMatch = /\bp=(\w+)/i.exec(raw);
    var parts = stripComments(raw).split(";").map(function (p) { return p.trim(); });
    var authserv = "";
    if (parts.length && parts[0] && parts[0].split(" ")[0].indexOf("=") === -1) {
      authserv = parts.shift().split(" ")[0] || "";
    }
    var results = [];
    for (var i = 0; i < parts.length; i++) {
      var tokens = parts[i].split(/\s+/).filter(Boolean);
      if (!tokens.length || tokens[0].indexOf("=") === -1) continue;
      var eq = tokens[0].indexOf("=");
      var method = tokens[0].slice(0, eq).toLowerCase();
      var result = tokens[0].slice(eq + 1).toLowerCase();
      var props = {};
      for (var t = 1; t < tokens.length; t++) {
        var teq = tokens[t].indexOf("=");
        if (teq !== -1) {
          var k = tokens[t].slice(0, teq).toLowerCase();
          var v = tokens[t].slice(teq + 1).replace(/^["']+|["']+$/g, "").toLowerCase();
          props[k] = v;
        }
      }
      if (method === "dmarc" && policyMatch && !props.policy) {
        props.policy = policyMatch[1].toLowerCase();
      }
      results.push({ method: method, result: result, props: props, authserv: authserv.toLowerCase() });
    }
    return results;
  }

  function parseReceived(value) {
    var text = unfold(value);
    var helo = "";
    var rdns = "";
    var ip = "";
    var by = "";
    var date = null;

    var m = /^\s*from\s+(\S+)(?:\s+\(([^)]*)\))?/i.exec(text);
    if (m) {
      helo = m[1].replace(/^\[+|\]+$/g, "").replace(/\.+$/, "").toLowerCase();
      var info = m[2] || "";
      var eximHelo = /helo=([^\s)\]]+)/i.exec(info);
      if (eximHelo) {
        helo = eximHelo[1].replace(/^\[+|\]+$/g, "").replace(/\.+$/, "").toLowerCase();
      }
      var infoTokens = info.trim().split(/\s+/).filter(Boolean);
      var first = infoTokens.length ? infoTokens[0].replace(/\.+$/, "").toLowerCase() : "";
      if (first && first.indexOf("=") === -1 && !first.startsWith("[")) {
        rdns = first;
      }
      var ipMatch = /\[(?:ipv6:)?([0-9a-fA-F:.]+)\]/i.exec(info) ||
        /\[(?:ipv6:)?([0-9a-fA-F:.]+)\]/i.exec(m[1]);
      if (ipMatch) {
        ip = ipMatch[1];
      } else if (isIp(helo)) {
        ip = helo;
      }
    }
    var b = /\bby\s+([^\s;()]+)/i.exec(text);
    if (b) by = b[1].replace(/\.+$/, "").toLowerCase();
    var semi = text.lastIndexOf(";");
    if (semi !== -1) {
      var dateStr = text.slice(semi + 1).trim().replace(/\s*\([^)]*\)\s*$/, "");
      var parsed = Date.parse(dateStr);
      if (!isNaN(parsed)) date = parsed;
    }
    return { helo: helo, rdns: rdns, ip: ip, by: by, date: date };
  }

  function isHostname(name) {
    return Boolean(name) && name.indexOf(".") !== -1 && !isIp(name) && name !== "unknown";
  }

  function originHop(hops) {
    var candidates = hops.slice().reverse().filter(function (h) {
      return Boolean(h.helo || h.rdns || h.ip);
    });
    for (var i = 0; i < candidates.length; i++) {
      var hop = candidates[i];
      if (hop.ip && isPrivateIp(hop.ip)) continue;
      if (!(isHostname(hop.rdns) || isHostname(hop.helo) || hop.ip)) continue;
      if ((hop.helo === "localhost" || hop.helo === "127.0.0.1") && !hop.ip) continue;
      return hop;
    }
    return candidates.length ? candidates[0] : null;
  }

  function spfCheck(result, domain, aligned, shownFrom, anyAuth) {
    var shown = domain ? defangDomain(domain) : "the envelope sender";
    if (!result) {
      return {
        name: "SPF",
        status: "NOT REPORTED",
        explanation: anyAuth
          ? "No SPF result was found in the pasted headers."
          : "No SPF result was found (no Authentication-Results header was pasted)."
      };
    }
    if (result === PASS) {
      if (aligned) {
        return {
          name: "SPF",
          status: "PASS (aligned)",
          explanation: "The sending server was authorized to send mail for " + shown +
            ", which matches the From domain (" + shownFrom + ")."
        };
      }
      return {
        name: "SPF",
        status: "PASS (not aligned)",
        explanation: "The sending server was authorized to send mail for " + shown +
          ", but that is not the From domain (" + shownFrom +
          "). On its own this does not prove who wrote the email; it is normal when a mailing service sends for a company."
      };
    }
    if (result === "fail") {
      return {
        name: "SPF",
        status: "FAIL",
        explanation: "The sending server is NOT on the list of servers allowed to send mail for " + shown + "."
      };
    }
    if (result === "softfail") {
      return {
        name: "SPF",
        status: "SOFTFAIL",
        explanation: "The owner of " + shown + " says this server probably should not be sending its mail."
      };
    }
    if (result === "neutral" || result === "none") {
      return {
        name: "SPF",
        status: result.toUpperCase(),
        explanation: shown + " does not publish a clear SPF rule, so SPF gives no assurance either way."
      };
    }
    return {
      name: "SPF",
      status: result.toUpperCase(),
      explanation: "SPF for " + shown + " could not be checked (" + result + "), so it gives no assurance."
    };
  }

  function dkimCheck(info, shownFrom, anyAuth) {
    if (!info.length) {
      return {
        name: "DKIM",
        status: "NOT REPORTED",
        explanation: anyAuth
          ? "No DKIM result was found in the pasted headers; the message does not appear to be digitally signed."
          : "No DKIM result was found (no Authentication-Results header was pasted)."
      };
    }
    var passing = info.filter(function (x) { return x.result === PASS; });
    var alignedPass = passing.find(function (x) { return x.aligned; });
    if (alignedPass) {
      return {
        name: "DKIM",
        status: "PASS (aligned)",
        explanation: "The message carries a valid digital signature from " + defangDomain(alignedPass.domain) +
          ", which matches the From domain (" + shownFrom + "), and it was not altered in transit."
      };
    }
    if (passing.length) {
      var pd = passing[0].domain || "an unnamed domain";
      return {
        name: "DKIM",
        status: "PASS (not aligned)",
        explanation: "There is a valid signature, but it is from " + defangDomain(pd) +
          ", not from the From domain (" + shownFrom + "). It proves who relayed it, not who it claims to be from."
      };
    }
    var first = info[0];
    var signer = first.domain ? " from " + defangDomain(first.domain) : "";
    if (FAILS.has(first.result)) {
      return {
        name: "DKIM",
        status: first.result.toUpperCase(),
        explanation: "The digital signature" + signer + " did not verify. The message may have been altered, or the signature was forged."
      };
    }
    if (first.result === "none") {
      return {
        name: "DKIM",
        status: "NONE",
        explanation: "The message is not digitally signed."
      };
    }
    return {
      name: "DKIM",
      status: first.result.toUpperCase(),
      explanation: "The signature" + signer + " could not be checked (" + first.result + ")."
    };
  }

  function dmarcCheck(dmarc, spfOk, dkimOk, shownFrom, anyAuth) {
    var computed = spfOk
      ? "SPF passed for a matching domain"
      : (dkimOk ? "DKIM passed for a matching domain" : "");
    if (!dmarc) {
      if (!anyAuth) {
        return {
          name: "DMARC",
          status: "NOT REPORTED",
          explanation: "No DMARC result was found (no Authentication-Results header was pasted)."
        };
      }
      if (computed) {
        return {
          name: "DMARC",
          status: "NOT REPORTED (alignment OK)",
          explanation: "No DMARC result was recorded, but " + computed + ", so the From address (" +
            shownFrom + ") is backed by at least one check."
        };
      }
      return {
        name: "DMARC",
        status: "NOT REPORTED (no alignment)",
        explanation: "No DMARC result was recorded, and neither SPF nor DKIM passed for the From domain (" +
          shownFrom + "). Nothing ties the From address to the real sender."
      };
    }
    var pol = dmarc.props.policy || "";
    var polText = pol ? " The domain's policy is p=" + pol + "." : "";
    if (dmarc.result === PASS) {
      return {
        name: "DMARC",
        status: "PASS",
        explanation: "The From domain (" + shownFrom + ") is authenticated: SPF or DKIM passed for a matching domain." + polText
      };
    }
    if (FAILS.has(dmarc.result)) {
      return {
        name: "DMARC",
        status: "FAIL",
        explanation: "The From address (" + shownFrom + ") could not be authenticated: neither SPF nor DKIM passed for a matching domain." + polText
      };
    }
    if (dmarc.result === "none") {
      return {
        name: "DMARC",
        status: "NONE",
        explanation: shownFrom + " publishes no DMARC policy, so the From address is not protected against spoofing." +
          (computed ? " However, " + computed + "." : "")
      };
    }
    return {
      name: "DMARC",
      status: dmarc.result.toUpperCase(),
      explanation: "DMARC could not be evaluated (" + dmarc.result + ")."
    };
  }

  function checkContradictions(report, authHeaders, receivedSpf, spfResult, spfDomain, rpDomain,
    fromDomain, dmarc, spfOk, dkimOk) {
    function add(sev, title, detail) {
      report.findings.push({ severity: sev, title: title, detail: detail });
    }
    var top = {};
    if (authHeaders.length) {
      authHeaders[0].forEach(function (r) { top[r.method] = r.result; });
    }
    var fakePass = null;
    for (var i = 1; i < authHeaders.length && !fakePass; i++) {
      for (var j = 0; j < authHeaders[i].length; j++) {
        var r = authHeaders[i][j];
        if ((r.method === "spf" || r.method === "dkim" || r.method === "dmarc") &&
            r.result === PASS && (top[r.method] || PASS) !== PASS) {
          fakePass = r;
          break;
        }
      }
    }
    if (fakePass) {
      add(MEDIUM, "Authentication results contradict each other",
        "A lower Authentication-Results header (from '" + defangDomain(fakePass.authserv || "unnamed") +
        "') claims " + fakePass.method.toUpperCase() + " passed, but the receiving server's own check says " +
        top[fakePass.method] + ". Fake 'pass' headers added by the sender are a known trick; trust the top one.");
    }
    if (dmarc && dmarc.result === PASS) {
      var hfrom = dmarc.props["header.from"] || "";
      if (hfrom && fromDomain && !sameOrganization(hfrom, fromDomain)) {
        add(HIGH, "The DMARC pass is for a different domain than the From address",
          "DMARC passed for " + defangDomain(hfrom) + ", but the email shows " + defangDomain(fromDomain) +
          " as the sender. The pass says nothing about the address you see.");
      } else if (!spfOk && !dkimOk && authHeaders.length &&
          authHeaders[0].some(function (r) { return r.method === "spf" || r.method === "dkim"; })) {
        add(MEDIUM, "DMARC says pass, but SPF and DKIM do not back it up",
          "DMARC can only pass when SPF or DKIM passes for a domain matching the From address. " +
          "Neither did here, so the DMARC pass does not add up.");
      }
    }
    if (spfResult === PASS && spfDomain && rpDomain && !sameOrganization(spfDomain, rpDomain)) {
      add(MEDIUM, "SPF was checked for a different domain than the Return-Path",
        "SPF passed for " + defangDomain(spfDomain) + ", but the Return-Path says " +
        defangDomain(rpDomain) + ". These should normally match.");
    }
    var arSpf = "";
    if (authHeaders.length) {
      var foundSpf = authHeaders[0].find(function (r) { return r.method === "spf"; });
      if (foundSpf) arSpf = foundSpf.result;
    }
    if (receivedSpf.length && arSpf && receivedSpf[0] !== arSpf &&
        (receivedSpf[0] === PASS || arSpf === PASS)) {
      add(MEDIUM, "The SPF results in different headers disagree",
        "Received-SPF says '" + receivedSpf[0] + "' but Authentication-Results says '" + arSpf + "'.");
    }
  }

  function analyzeAuth(headersMap, report, fromDomain, rpDomain) {
    function add(sev, title, detail) {
      report.findings.push({ severity: sev, title: title, detail: detail });
    }
    var rawAuth = headersMap["authentication-results"] || [];
    var authHeaders = rawAuth.map(parseAuthenticationResults).filter(function (h) { return h.length > 0; });
    var dkimSigDomains = [];
    (headersMap["dkim-signature"] || []).forEach(function (v) {
      var u = unfold(v);
      var re = /(?:^|;)\s*d=([^;\s]+)/gi;
      var m;
      while ((m = re.exec(u)) !== null) {
        dkimSigDomains.push(m[1].toLowerCase());
      }
    });
    var receivedSpf = (headersMap["received-spf"] || [])
      .map(function (v) { return unfold(v); })
      .filter(Boolean)
      .map(function (v) { return v.split(/\s+/)[0].toLowerCase(); });

    function firstMethod(method) {
      for (var i = 0; i < authHeaders.length; i++) {
        var found = authHeaders[i].filter(function (r) { return r.method === method; });
        if (found.length) return found;
      }
      return [];
    }

    var spfResults = firstMethod("spf");
    var dkimResults = firstMethod("dkim");
    var dmarcResults = firstMethod("dmarc");
    var shownFrom = fromDomain ? defangDomain(fromDomain) : "the From address";

    var spf = spfResults.length ? spfResults[0] : null;
    var spfResult = spf ? spf.result : (receivedSpf.length ? receivedSpf[0] : "");
    var spfDomain = "";
    if (spf) {
      spfDomain = domainOf(spf.props["smtp.mailfrom"] || "") || domainOf(spf.props["smtp.helo"] || "");
    }
    spfDomain = spfDomain || rpDomain;
    var spfAligned = Boolean(spfDomain) && sameOrganization(spfDomain, fromDomain);
    var spfOk = spfResult === PASS && spfAligned;

    var dkimInfo = dkimResults.map(function (r) {
      var d = r.props["header.d"] || domainOf(r.props["header.i"] || "");
      if (!d && dkimSigDomains.length === 1) d = dkimSigDomains[0];
      return { result: r.result, domain: d, aligned: sameOrganization(d, fromDomain) };
    });
    var dkimOk = dkimInfo.some(function (x) { return x.result === PASS && x.aligned; });

    var dmarc = dmarcResults.length ? dmarcResults[0] : null;
    var dmarcOk = dmarc ? (dmarc.result === PASS) : (spfOk || dkimOk);

    var anyAuth = authHeaders.length > 0 || receivedSpf.length > 0;
    if (!anyAuth) {
      add(MEDIUM, "No authentication results in the pasted headers",
        "There is no Authentication-Results header, so nothing confirms who really sent " +
        "this. If you copied only part of the headers, paste the complete header block.");
    }

    report.auth.SPF = spfCheck(spfResult, spfDomain, spfAligned, shownFrom, anyAuth);
    if (spfResult === "fail" || spfResult === "permerror") {
      add(dmarcOk ? LOW : MEDIUM, "SPF failed",
        "The server that delivered this was not authorized to send mail for " +
        defangDomain(spfDomain || "the sender domain") + "." +
        (dmarcOk
          ? " DKIM still vouches for the sender, which happens with forwarded mail."
          : " That is a common sign of a forged sender."));
    } else if (spfResult === "softfail") {
      add(LOW, "SPF soft-failed",
        "The owner of " + defangDomain(spfDomain || "the sender domain") +
        " says this server probably should not be sending its mail.");
    } else if (spfResult === PASS && !spfAligned && spfDomain && fromDomain && !dmarcOk) {
      add(LOW, "SPF passed, but for a different domain than the From address",
        "SPF only vouches for " + defangDomain(spfDomain) + ", not for " + shownFrom + ".");
    }

    report.auth.DKIM = dkimCheck(dkimInfo, shownFrom, authHeaders.length > 0);
    if (dkimInfo.some(function (x) { return FAILS.has(x.result); }) && !dkimOk) {
      add(dmarcOk ? LOW : MEDIUM, "DKIM signature failed",
        "The message's digital signature did not check out, so it may have been " +
        "altered or the signature was forged.");
    } else if (authHeaders.length && !dkimInfo.length && !dmarcOk) {
      add(LOW, "The message is not digitally signed (no DKIM)",
        "Most legitimate companies sign their mail with DKIM; this message has no signature result.");
    }

    report.auth.DMARC = dmarcCheck(dmarc, spfOk, dkimOk, shownFrom, authHeaders.length > 0);
    if (dmarc && FAILS.has(dmarc.result)) {
      var pol = dmarc.props.policy || "";
      var polAction = pol === "reject" ? "rejected" : (pol === "quarantine" ? "treated as suspicious" : "monitored");
      add(HIGH, "DMARC failed: the From address is not authenticated",
        "Neither SPF nor DKIM proved that this really came from " + shownFrom + "." +
        (pol ? " The domain owner's policy (p=" + pol + ") says such mail should be " + polAction + "." : ""));
    } else if (authHeaders.length && !dmarcOk && fromDomain) {
      add(MEDIUM, "Nothing proves this email really came from " + shownFrom,
        "No DMARC pass was recorded and neither SPF nor DKIM passed for a domain " +
        "matching the From address.");
    }

    checkContradictions(report, authHeaders, receivedSpf, spfResult, spfDomain, rpDomain,
      fromDomain, dmarc, spfOk, dkimOk);

    return {
      dmarc_ok: dmarcOk,
      spf_domain: spfDomain,
      dkim_domains: dkimInfo.map(function (x) { return x.domain; }).filter(Boolean).concat(dkimSigDomains)
    };
  }

  function checkSenderDomain(report, label, domain) {
    function add(sev, title, detail) {
      report.findings.push({ severity: sev, title: title, detail: detail });
    }
    var uni = toUnicode(domain);
    if (hasNonAscii(uni)) {
      add(MEDIUM, "The " + label + " domain uses international (look-alike) characters",
        defangDomain(toAscii(domain)) + " displays as '" + defangDomain(uni) + "'. " +
        "Letters from other alphabets can be made to look like a familiar name.");
    }
    var lookalike = brandLookalike(domain);
    if (lookalike) {
      add(HIGH, "The " + label + " domain imitates " + lookalike.brand.name,
        explainLookalike(lookalike, defangDomain(uni)));
    }
  }

  var DOMAINISH_RE = /\b(?:[a-z0-9-]+\.)+[a-z]{2,63}\b/i;

  function escapeRegex(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function checkSender(report, fromDomain, rpDomain, dmarcOk) {
    function add(sev, title, detail) {
      report.findings.push({ severity: sev, title: title, detail: detail });
    }
    var sender = report.from_addr;
    if (!sender || !sender.address) {
      add(MEDIUM, "There is no usable From address",
        "Every genuine email names its sender. A missing or broken From line is a red flag.");
      return;
    }
    var shownAddr = defangEmail(sender.address);
    var display = sender.display;
    var named = display ? DOMAINISH_RE.exec(display) : null;
    var brand = display ? brandInText(display) : null;

    if (named && !sameOrganization(named[0].split("@").pop(), fromDomain)) {
      add(HIGH, "The sender's name shows a different email address or domain",
        "The name reads '" + defangEmail(display) + "', but the mail actually comes from " +
        shownAddr + ". Putting a trusted address in the name is a common disguise.");
    } else if (brand && (brandOwning(fromDomain) !== brand || isFreeMail(fromDomain))) {
      add(HIGH, "The sender's name claims to be " + brand.name + ", but the address is not " + brand.name + "'s",
        "The name says '" + display + "' but the address is " + shownAddr + ". " + brand.name +
        " sends from its own domain (such as " + defangDomain(brand.sortedDomains[0]) + "), not this one.");
    } else if (display && isFreeMail(fromDomain) && ROLE_WORDS.some(function (w) {
      return new RegExp("\\b" + escapeRegex(w) + "\\b").test(display.toLowerCase());
    })) {
      add(MEDIUM, "An official-sounding name is sending from a free email account",
        "'" + display + "' sounds like a company department, but it comes from " + shownAddr +
        ", a free personal mailbox anyone can create.");
    }

    var checked = new Set();
    var groups = [
      ["From", [fromDomain]],
      ["Reply-To", report.reply_to.map(addressDomain)],
      ["Return-Path", [rpDomain]]
    ];
    groups.forEach(function (pair) {
      var label = pair[0];
      pair[1].forEach(function (domain) {
        if (domain && !checked.has(domain)) {
          checked.add(domain);
          checkSenderDomain(report, label, domain);
        }
      });
    });

    for (var i = 0; i < report.reply_to.length; i++) {
      var reply = report.reply_to[i];
      var rdom = addressDomain(reply);
      if (rdom && !sameOrganization(rdom, fromDomain)) {
        var free = isFreeMail(rdom) ? " (a free personal mailbox)" : "";
        add(MEDIUM, "Replies would go to a different address than the sender",
          "The email is from " + shownAddr + ", but pressing Reply sends your answer to " +
          defangEmail(reply.address) + free + ". Scammers do this to receive replies " +
          "while hiding behind a believable From address.");
        break;
      }
    }

    if (rpDomain && fromDomain && !sameOrganization(rpDomain, fromDomain)) {
      if (dmarcOk) {
        add(INFO, "The Return-Path domain differs from the From domain",
          "Bounces go to " + defangDomain(rpDomain) + ". That is normal for mail sent through " +
          "an email service, and authentication still ties the message to the sender.");
      } else {
        add(MEDIUM, "The From and Return-Path domains do not match",
          "The email claims to be from " + defangDomain(fromDomain) + ", but the hidden " +
          "envelope sender (Return-Path) is " + defangDomain(rpDomain) + ", and authentication " +
          "does not connect the two.");
      }
    } else if (!report.return_path) {
      add(INFO, "No Return-Path header was pasted",
        "The receiving server normally adds it. It may simply not have been copied.");
    }
  }

  function checkReceived(report, fromDomain, rpDomain, auth) {
    function add(sev, title, detail) {
      report.findings.push({ severity: sev, title: title, detail: detail });
    }
    if (!report.hops.length) {
      add(LOW, "There are no Received lines",
        "Every delivered email records the servers it passed through. None were pasted; " +
        "if you copied only some headers, paste the full block.");
      return;
    }
    var origin = report.first_hop;
    if (!origin || !fromDomain) return;

    var claimed = new Set();
    [fromDomain, rpDomain, auth.spf_domain].concat(auth.dkim_domains).forEach(function (d) {
      if (d) claimed.add(registrableDomain(d));
    });
    var infra = PROVIDER_INFRASTRUCTURE[registrableDomain(fromDomain)] || [];
    infra.forEach(function (d) { claimed.add(d); });

    var names = [origin.rdns, origin.helo].filter(isHostname);
    var orgs = new Set(names.map(registrableDomain));
    var where = defangDomain(origin.helo || origin.ip || "an unnamed server");
    if (origin.ip && origin.ip !== origin.helo) {
      where += " (IP " + defangDomain(origin.ip) + ")";
    }
    var unconfirmed = "";
    if (isHostname(origin.helo) && origin.rdns === "unknown") {
      unconfirmed = " The receiving server could not confirm that name: the server's real " +
        "network name is unknown, so the name it gave may be made up.";
    }

    var heloClaims = isHostname(origin.helo) && claimed.has(registrableDomain(origin.helo));
    var rdnsKnown = isHostname(origin.rdns);
    var overlapsClaimed = false;
    orgs.forEach(function (o) { if (claimed.has(o)) overlapsClaimed = true; });

    if (heloClaims && origin.rdns && (!rdnsKnown || !claimed.has(registrableDomain(origin.rdns)))) {
      add(MEDIUM, "The first server introduced itself with the sender's name, but its real name differs",
        "It called itself " + defangDomain(origin.helo) + ", but its network name is " +
        defangDomain(origin.rdns) + ". Anyone can claim a name when connecting; this " +
        "server's real identity does not match the sender.");
    } else if (!orgs.size) {
      add(auth.dmarc_ok ? INFO : LOW, "The first server in the delivery chain has no name",
        "The message entered the mail system from " + where + ", which has no hostname to tie " +
        "it to the sender.");
    } else if (!overlapsClaimed) {
      add(auth.dmarc_ok ? INFO : LOW,
        "The first server in the delivery chain does not belong to the sender's domain",
        "The email claims to be from " + defangDomain(fromDomain) + " but first entered the mail " +
        "system at " + where + "." + unconfirmed +
        (auth.dmarc_ok
          ? " Authentication still passed, so this is likely an email service sending on the sender's behalf."
          : ""));
    }

    var dated = report.hops.slice().reverse().map(function (h) { return h.date; }).filter(function (d) { return d !== null; });
    for (var i = 0; i < dated.length - 1; i++) {
      if (dated[i + 1] < dated[i] - 10 * 60 * 1000) {
        add(LOW, "The delivery timestamps are out of order",
          "One server says it handled the message before the previous server sent it. " +
          "Clock errors happen, but faked Received lines also look like this.");
        break;
      }
    }
  }

  function checkMessageId(report, fromDomain, rpDomain, auth) {
    function add(sev, title, detail) {
      report.findings.push({ severity: sev, title: title, detail: detail });
    }
    if (!report.message_id) {
      add(LOW, "There is no Message-ID",
        "Real mail servers almost always stamp a Message-ID. A missing one suggests the " +
        "message was made by a crude bulk-sending tool (or it was not pasted).");
      return;
    }
    var m = /<?[^<>@\s]+@([^<>\s]+)>?/.exec(report.message_id);
    if (!m) {
      add(LOW, "The Message-ID is malformed",
        "It does not look like the usual <unique-id@domain> format that mail software produces.");
      return;
    }
    var midDomain = normalizeHost(m[1]);
    var related = new Set();
    [fromDomain, rpDomain, auth.spf_domain].concat(auth.dkim_domains).forEach(function (d) {
      if (d) related.add(registrableDomain(d));
    });
    var infra = PROVIDER_INFRASTRUCTURE[registrableDomain(fromDomain)] || [];
    infra.forEach(function (d) { related.add(d); });
    if (fromDomain && !related.has(registrableDomain(midDomain))) {
      add(INFO, "The Message-ID was created by a different domain",
        "The Message-ID comes from " + defangDomain(midDomain) + ". Mail services often do " +
        "this, so it only matters alongside other warning signs.");
    }
  }

  function checkInvisible(report) {
    var blob = "";
    for (var i = 1; i < arguments.length; i++) {
      if (arguments[i]) blob += arguments[i] + "\n";
    }
    if (blob && INVISIBLE_RE.test(blob)) {
      report.findings.push({
        severity: MEDIUM,
        title: "The message hides characters that do not print",
        detail: "Zero-width or direction-override characters can disguise a name, address, " +
          "or link. A casual reader never sees them."
      });
    }
  }

  function checkHiddenHtml(report, body) {
    if (!body || body.indexOf("<") === -1) return;
    if (HIDDEN_CSS_RE.test(body) || HIDDEN_ATTR_RE.test(body)) {
      report.findings.push({
        severity: MEDIUM,
        title: "The message contains text or links hidden with CSS",
        detail: "display:none, visibility:hidden, or zero-size type can hide a second " +
          "message from the inbox view. The lens still reads it."
      });
    }
    HTML_COMMENT_RE.lastIndex = 0;
    var comment;
    while ((comment = HTML_COMMENT_RE.exec(body)) !== null) {
      if (extractLinks(comment[1]).length) {
        report.findings.push({
          severity: LOW,
          title: "An HTML comment in the message contains a link",
          detail: "Comments are invisible in most mail readers. PhishLens still reads them."
        });
        return;
      }
    }
  }

  function checkUnsubscribe(report) {
    for (var i = 0; i < report.list_unsubscribe.length; i++) {
      var target = report.list_unsubscribe[i];
      var tl = target.toLowerCase();
      if (tl.startsWith("http://") || tl.startsWith("https://")) {
        var link = analyzeUrl(target, null);
        for (var j = 0; j < link.verdict.reasons.length; j++) {
          var f = link.verdict.reasons[j];
          if (f.severity === MEDIUM || f.severity === HIGH) {
            report.findings.push({
              severity: f.severity,
              title: "The unsubscribe link is suspicious: " + f.title,
              detail: f.detail
            });
            return;
          }
        }
      }
    }
    if (report.list_unsubscribe.length) {
      report.findings.push({
        severity: INFO,
        title: "The email has a List-Unsubscribe header",
        detail: "That is typical of newsletters and other bulk mail from established senders."
      });
    }
  }

  function analyzeParsedMessage(headersMap, bodyText) {
    var keys = Object.keys(headersMap);
    var hasKnown = keys.some(function (k) { return KNOWN_HEADERS.has(k); });
    if (!hasKnown) {
      throw new Error(
        "No email headers were found. Paste the full header block, which contains " +
        "lines such as 'From:', 'Received:' and 'Authentication-Results:'.");
    }

    var report = {
      from_addr: null,
      reply_to: [],
      return_path: "",
      subject: "",
      message_id: "",
      list_unsubscribe: [],
      hops: [],
      first_hop: null,
      auth: {},
      findings: [],
      links: [],
      verdict: null
    };

    function add(sev, title, detail) {
      report.findings.push({ severity: sev, title: title, detail: detail });
    }

    if (headersMap.from && headersMap.from.length) {
      report.from_addr = parseSingleAddress(headersMap.from[0]);
    }
    if (headersMap["reply-to"] && headersMap["reply-to"].length) {
      report.reply_to = parseAddressList(headersMap["reply-to"]);
    }
    if (headersMap["return-path"] && headersMap["return-path"].length) {
      report.return_path = parseSingleAddress(headersMap["return-path"][0]).address;
    }
    if (headersMap.subject && headersMap.subject.length) {
      report.subject = decodeMimeHeader(unfold(headersMap.subject[0]));
    }
    if (headersMap["message-id"] && headersMap["message-id"].length) {
      report.message_id = unfold(headersMap["message-id"][0]);
    }
    if (headersMap["list-unsubscribe"] && headersMap["list-unsubscribe"].length) {
      var lu = unfold(headersMap["list-unsubscribe"][0]);
      var lum;
      var luRe = /<([^>]+)>/g;
      while ((lum = luRe.exec(lu)) !== null) {
        report.list_unsubscribe.push(lum[1]);
      }
    }
    report.hops = (headersMap.received || []).map(parseReceived);
    report.first_hop = originHop(report.hops);

    var fromDomain = addressDomain(report.from_addr);
    var rpDomain = domainOf(report.return_path);

    var auth = analyzeAuth(headersMap, report, fromDomain, rpDomain);
    checkSender(report, fromDomain, rpDomain, auth.dmarc_ok);
    checkReceived(report, fromDomain, rpDomain, auth);
    checkMessageId(report, fromDomain, rpDomain, auth);
    checkUnsubscribe(report);

    checkInvisible(report, report.from_addr ? report.from_addr.display : "",
      report.from_addr ? report.from_addr.address : "", report.subject, bodyText || "");
    checkHiddenHtml(report, bodyText || "");

    var links = extractLinks(bodyText || "");
    for (var i = 0; i < links.length; i++) {
      var link = analyzeUrl(links[i][0], links[i][1]);
      report.links.push(link);
      var reasons = link.verdict.reasons;
      if (auth.dmarc_ok) {
        var filtered = reasons.filter(function (f) { return f.title !== TRACKING_TITLE; });
        if (filtered.length < reasons.length) {
          add(INFO, "A link in the message goes through a click-tracking service: " + link.defanged,
            "That is normal for newsletters, and the sender passed authentication.");
        }
        reasons = filtered;
      }
      var level = worst(reasons);
      if (level === MEDIUM || level === HIGH) {
        var word = level === HIGH ? "dangerous" : "suspicious";
        add(level, "A link in the message is " + word + ": " + link.defanged,
          reasons[0].title + ". " + reasons[0].detail);
      } else if (level === LOW) {
        add(INFO, "A link in the message has a minor warning sign: " + link.defanged,
          reasons[0].title + ".");
      }
    }

    report.verdict = decide(report.findings, "email");
    return report;
  }

  function analyzeHeaders(rawText) {
    var parsed = parseRawHeadersAndBody(rawText);
    var body = extractMimeBody(parsed.headers, parsed.body);
    return analyzeParsedMessage(parsed.headers, body);
  }

  function collectThunderbirdBodies(part, out) {
    if (!part) return;
    var ct = String(part.contentType || "").toLowerCase();
    if (part.body && (!ct || ct.startsWith("text/"))) {
      out.push(part.body);
    }
    if (Array.isArray(part.parts)) {
      for (var i = 0; i < part.parts.length; i++) {
        collectThunderbirdBodies(part.parts[i], out);
      }
    }
  }

  function analyzeThunderbirdMessage(fullMessage) {
    var headersMap = {};
    var rawHeaders = (fullMessage && fullMessage.headers) || {};
    Object.keys(rawHeaders).forEach(function (key) {
      var val = rawHeaders[key];
      headersMap[key.toLowerCase()] = Array.isArray(val) ? val.slice() : [String(val)];
    });
    var bodies = [];
    collectThunderbirdBodies(fullMessage, bodies);
    return analyzeParsedMessage(headersMap, bodies.join("\n"));
  }

  var api = {
    INFO: INFO,
    LOW: LOW,
    MEDIUM: MEDIUM,
    HIGH: HIGH,
    LOOKS_SAFE: LOOKS_SAFE,
    SUSPICIOUS: SUSPICIOUS,
    LIKELY_PHISHING: LIKELY_PHISHING,
    defangDots: defangDots,
    defangDomain: defangDomain,
    defangEmail: defangEmail,
    defangUrl: defangUrl,
    defangText: defangText,
    toUnicode: toUnicode,
    toAscii: toAscii,
    registrableDomain: registrableDomain,
    brandLookalike: brandLookalike,
    refang: refang,
    parseUrl: parseUrl,
    hostFromText: hostFromText,
    extractLinks: extractLinks,
    analyzeUrl: analyzeUrl,
    analyzeText: analyzeText,
    parseAuthenticationResults: parseAuthenticationResults,
    parseReceived: parseReceived,
    analyzeHeaders: analyzeHeaders,
    analyzeThunderbirdMessage: analyzeThunderbirdMessage
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  if (typeof globalThis !== "undefined") {
    globalThis.PhishLens = api;
  }
  return api;
})();
