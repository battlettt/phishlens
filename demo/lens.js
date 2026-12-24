/* PhishLens bench. Runs the real engine in this page. No network. */
(function () {
  "use strict";

  var MAG = 1.62;
  var MAG_RIM = 1.78;
  var state = {
    mode: "cases",
    caseId: null,
    raw: "",
    report: null,
    stamped: null,
    finding: 0,
    x: 210,
    y: 92,
    dragging: false
  };

  var stage = document.getElementById("stage");
  var plain = document.getElementById("letter-plain");
  var truth = document.getElementById("letter-truth");
  var refract = document.getElementById("letter-refract");
  var truthClip = document.getElementById("truth-clip");
  var refractClip = document.getElementById("refract-clip");
  var lens = document.getElementById("lens");
  var tray = document.getElementById("tray");
  var postmarks = document.getElementById("postmarks");
  var seals = document.getElementById("seals");
  var after = document.getElementById("after");
  var findingsEl = document.getElementById("findings");
  var stampPad = document.getElementById("stamp-pad");
  var inkStamp = document.getElementById("ink-stamp");

  function el(tag, attrs, text) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (k === "class") node.className = attrs[k];
        else node.setAttribute(k, attrs[k]);
      });
    }
    if (text != null) node.textContent = text;
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function unfold(value) {
    return String(value || "").replace(/\s*\n\s+/g, " ").trim();
  }

  function splitMessage(raw) {
    var text = String(raw || "").replace(/^\ufeff/, "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    var idx = text.indexOf("\n\n");
    var head = idx === -1 ? text : text.slice(0, idx);
    var body = idx === -1 ? "" : text.slice(idx + 2);
    var headers = {};
    var current = null;
    head.split("\n").forEach(function (line) {
      if ((line[0] === " " || line[0] === "\t") && current) {
        headers[current][headers[current].length - 1] += "\n" + line;
        return;
      }
      var colon = line.indexOf(":");
      if (colon <= 0) return;
      current = line.slice(0, colon).trim().toLowerCase();
      if (!headers[current]) headers[current] = [];
      headers[current].push(line.slice(colon + 1).trim());
    });
    return { headers: headers, body: body };
  }

  function header(map, name) {
    return map[name] && map[name][0] ? unfold(map[name][0]) : "";
  }

  function visibleBody(body) {
    var html = /<[a-z][\s\S]*>/i.test(body);
    if (!html) return { text: body, hidden: "", links: [], html: false };
    var hidden = [];
    var visible = body
      .replace(/<div\b[^>]*style\s*=\s*["'][^"']*display\s*:\s*none[^"']*["'][^>]*>[\s\S]*?<\/div>/gi, function (block) {
        hidden.push(block.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim());
        return "";
      })
      .replace(/<!--([\s\S]*?)-->/g, function (_m, inner) {
        hidden.push(inner.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim());
        return "";
      });
    var links = [];
    var marked = visible.replace(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi, function (_m, attrs, label) {
      var href = /href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
      var item = {
        href: href ? (href[1] || href[2] || href[3] || "") : "",
        label: label.replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim()
      };
      links.push(item);
      return "\u0000LINK" + (links.length - 1) + "\u0000";
    });
    var text = marked.replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
    return { text: text.replace(/[ \t]+/g, " ").trim(), hidden: hidden.filter(Boolean).join("\n"), links: links, html: true };
  }

  function codePoints(text) {
    return Array.from(String(text || "")).map(function (ch) {
      var cp = ch.codePointAt(0);
      if (cp > 127 || cp === 0x200b || cp < 32) {
        return ch + " U+" + cp.toString(16).toUpperCase().padStart(4, "0");
      }
      return ch;
    }).join("");
  }

  function sealKind(status) {
    var s = String(status || "").toUpperCase();
    if (s.indexOf("NOT ALIGNED") !== -1 || s.indexOf("NO ALIGNMENT") !== -1) return "broken";
    if (s.indexOf("PASS") === 0) return "ok";
    if (s.indexOf("NOT REPORTED") === 0 || s === "NONE" || s === "") return "missing";
    return "broken";
  }

  function decodeHost(host) {
    var uni = "";
    try { uni = PhishLens.toUnicode(host); } catch (_e) { uni = host; }
    return uni || host;
  }

  function truthAddress(addr) {
    var s = String(addr || "");
    var at = s.lastIndexOf("@");
    if (at === -1) {
      var uniHost = decodeHost(s);
      return uniHost !== s ? uniHost + "  " + codePoints(uniHost) : s;
    }
    var local = s.slice(0, at);
    var host = s.slice(at + 1);
    var uni = decodeHost(host);
    if (uni !== host) return local + "@" + uni + "  " + codePoints(uni);
    return s;
  }

  function truthLink(link) {
    var host = "";
    try { host = PhishLens.parseUrl(link.href).host; } catch (_e) { host = link.href; }
    var uni = host ? decodeHost(host) : "";
    var line = PhishLens.defangUrl(link.href);
    if (uni && uni !== host) line += " [" + uni + " " + codePoints(uni) + "]";
    return line;
  }

  function slot(lie, truthText, extraClass) {
    var wrap = el("span", { class: "slot" + (extraClass ? " " + extraClass : "") });
    wrap.appendChild(el("span", { class: "lie" }, lie));
    wrap.appendChild(el("span", { class: "truth-val" }, truthText));
    return wrap;
  }

  function renderLetter(target, report, parsed, underGlass) {
    clear(target);
    if (underGlass) target.classList.add("under-glass");
    else target.classList.remove("under-glass");
    var from = report.from_addr || { display: "", address: "" };
    var shownFrom = from.display || from.address || "(no From)";
    var realFrom = from.address || "(none)";
    target.appendChild(el("h2", null, report.subject || "(no subject)"));
    var meta = el("div", { class: "meta" });
    function row(label, shown, truthValue) {
      var wrap = el("div");
      wrap.appendChild(el("span", { class: "k" }, label));
      var cell = el("span");
      cell.appendChild(slot(shown, truthValue, shown !== truthValue ? "reveal" : ""));
      wrap.appendChild(cell);
      meta.appendChild(wrap);
    }
    var fromTruth = truthAddress(realFrom);
    if (from.display && codePoints(from.display) !== from.display) {
      fromTruth += "  " + codePoints(from.display);
    }
    row("From", shownFrom, fromTruth);
    if (report.reply_to && report.reply_to[0]) {
      row("Reply-To", report.reply_to[0].display || report.reply_to[0].address, truthAddress(report.reply_to[0].address));
    } else {
      row("Reply-To", "(same as From)", truthAddress(report.return_path || "(none)"));
    }
    row("To", header(parsed.headers, "to") || "", header(parsed.headers, "to") || "");
    target.appendChild(meta);

    var vis = visibleBody(parsed.body);
    var body = el("div", { class: "body" });
    if (vis.html) {
      var parts = vis.text.split(/\u0000LINK(\d+)\u0000/);
      parts.forEach(function (part, i) {
        if (i % 2 === 0) {
          if (part) body.appendChild(document.createTextNode(part));
          return;
        }
        var link = vis.links[Number(part)];
        if (!link) return;
        var shown = link.label || link.href;
        body.appendChild(slot(shown, truthLink(link), "shown-link reveal"));
      });
    } else {
      body.textContent = vis.text;
    }
    target.appendChild(body);
    var hiddenText = vis.hidden ? ("Hidden text: " + vis.hidden) : " ";
    target.appendChild(el("div", { class: "hidden-block" }, hiddenText));
  }

  function waxMark(kind) {
    return el("span", { class: "wax-img wax-" + kind, "aria-hidden": "true" });
  }

  function clipToken(value, max) {
    var s = String(value || "");
    if (s.length <= max) return s;
    var cut = s.slice(0, Math.max(1, max - 3));
    var at = Math.max(cut.lastIndexOf("."), cut.lastIndexOf(":"));
    if (at >= 3) cut = s.slice(0, at);
    return cut + "...";
  }

  function renderEnvelope(report) {
    clear(postmarks);
    clear(seals);
    var hopFull = document.getElementById("hop-full");
    if (hopFull) {
      hopFull.textContent = "";
      hopFull.classList.add("hidden");
    }
    var hops = (report.hops || []).slice().reverse();
    if (!hops.length) {
      postmarks.appendChild(el("p", null, "No Received lines."));
    }
    hops.forEach(function (hop, i) {
      var host = String(hop.by || hop.helo || "unknown").replace(/^\[/, "").replace(/\]$/, "");
      var full = "Hop " + (i + 1) + ": " + host + (hop.ip ? " [" + hop.ip + "]" : "");
      var mark = el("button", {
        type: "button",
        class: "mark",
        title: full,
        "aria-label": full
      });
      mark.appendChild(el("div", { class: "mark-hop" }, "Hop " + (i + 1)));
      mark.appendChild(el("div", { class: "mark-host" }, clipToken(host, 16)));
      if (hop.ip) mark.appendChild(el("div", { class: "mark-ip" }, clipToken(hop.ip, 15)));
      mark.addEventListener("click", function () {
        var line = document.getElementById("hop-full");
        if (!line) return;
        line.textContent = full;
        line.classList.remove("hidden");
      });
      postmarks.appendChild(mark);
    });
    ["SPF", "DKIM", "DMARC"].forEach(function (name) {
      var check = report.auth[name] || { status: "NOT REPORTED" };
      var kind = sealKind(check.status);
      if (name === "DMARC" && findingsOf(report).some(function (f) {
        return /different domain than the From/i.test(f.title);
      })) {
        kind = "broken";
      }
      var seal = el("div", { class: "seal " + kind, title: check.explanation || check.status });
      seal.appendChild(waxMark(kind));
      seal.appendChild(el("div", { class: "seal-name" }, name));
      seal.appendChild(el("small", null, kind === "ok" ? "intact" : kind === "missing" ? "missing" : "broken"));
      seal.setAttribute("aria-label", name + " " + (kind === "ok" ? "intact" : kind));
      seals.appendChild(seal);
    });
  }

  function findingsOf(report) {
    return (report.verdict && report.verdict.reasons) || [];
  }

  function placeLayer(clip, article, mag, radius, stageW) {
    clip.style.width = radius * 2 + "px";
    clip.style.height = radius * 2 + "px";
    clip.style.left = state.x - radius + "px";
    clip.style.top = state.y - radius + "px";
    article.style.width = stageW + "px";
    article.style.transform = "none";
    article.style.zoom = String(mag);
    article.style.left = ((radius - mag * state.x) / mag) + "px";
    article.style.top = ((radius - mag * state.y) / mag) + "px";
  }

  // The printed address belongs to the made-up letters, never to a visitor's own mail.
  function showPrintedAddress() {
    var to = document.querySelector(".env-to");
    if (to) to.classList.toggle("hidden", state.mode === "own" || state.mode === "report");
  }

  function placeLens() {
    showPrintedAddress();
    var rect = stage.getBoundingClientRect();
    var radius = (lens.offsetWidth / 2) || 98;
    var handlePad = rect.width < 420 ? 36 : 28;
    var maxX = Math.max(radius, rect.width - handlePad);
    var maxY = Math.max(radius, rect.height - 8);
    state.x = Math.min(maxX, Math.max(8, state.x));
    state.y = Math.min(maxY, Math.max(8, state.y));
    var stageW = stage.clientWidth;
    lens.style.left = state.x + "px";
    lens.style.top = state.y + "px";
    placeLayer(truthClip, truth, MAG, radius, stageW);
    placeLayer(refractClip, refract, MAG_RIM, radius, stageW);
    var readout = document.getElementById("lens-readout");
    if (!readout) return;
    if (state.report && state.report.from_addr) {
      readout.textContent = "Under the glass you can read the real From address, " +
        truthAddress(state.report.from_addr.address) + ", and where each link really goes.";
    } else {
      readout.textContent = "Drag the lens, or tap the letter. Arrow keys move it. [ and ] step findings. Stamp a verdict before the engine speaks.";
    }
  }

  function jumpToFinding(index) {
    var items = findingsOf(state.report);
    if (!items.length) return;
    state.finding = (index + items.length) % items.length;
    var title = items[state.finding].title.toLowerCase();
    var w = stage.clientWidth || 400;
    if (title.indexOf("from") !== -1 || title.indexOf("sender") !== -1 || title.indexOf("name") !== -1) {
      state.x = Math.min(w * 0.55, 260); state.y = 78;
    } else if (title.indexOf("link") !== -1 || title.indexOf("site") !== -1) {
      state.x = Math.min(w * 0.5, 240); state.y = 200;
    } else if (title.indexOf("hidden") !== -1 || title.indexOf("invisible") !== -1 || title.indexOf("comment") !== -1) {
      state.x = Math.min(w * 0.48, 230); state.y = 270;
    } else if (title.indexOf("received") !== -1 || title.indexOf("server") !== -1) {
      state.x = 180; state.y = 320;
    } else {
      state.x = 200; state.y = 120;
    }
    placeLens();
    renderFindings();
  }

  function renderFindings() {
    clear(findingsEl);
    if (!state.stamped && state.mode === "cases") {
      findingsEl.classList.add("hidden");
      return;
    }
    findingsEl.classList.remove("hidden");
    var items = findingsOf(state.report);
    findingsEl.appendChild(el("p", { class: "verdict-line" }, "Engine: " + state.report.verdict.level));
    findingsEl.appendChild(el("p", null, state.report.verdict.summary));
    if (!items.length) {
      findingsEl.appendChild(el("p", null, "No warning signs. The lens still shows the true addresses."));
      return;
    }
    var list = el("ol");
    items.forEach(function (f, i) {
      var li = el("li");
      var btn = el("button", { type: "button" }, (i === state.finding ? "> " : "") + f.title);
      btn.addEventListener("click", function () { jumpToFinding(i); });
      li.appendChild(btn);
      li.appendChild(el("div", null, f.detail));
      list.appendChild(li);
    });
    findingsEl.appendChild(list);
  }

  function currentCase() {
    var pack = window.PHISHLENS_CASES;
    if (!pack) return null;
    return pack.cases.filter(function (c) { return c.id === state.caseId; })[0] || pack.cases[0];
  }

  function analyse(raw, opts) {
    opts = opts || {};
    state.raw = raw;
    try {
      state.report = PhishLens.analyzeHeaders(raw);
    } catch (err) {
      state.report = null;
      clear(plain);
      plain.appendChild(el("p", null, String(err.message || err)));
      clear(truth);
      clear(refract);
      return;
    }
    var parsed = splitMessage(raw);
    renderLetter(plain, state.report, parsed, false);
    renderLetter(truth, state.report, parsed, true);
    renderLetter(refract, state.report, parsed, true);
    renderEnvelope(state.report);
    if (opts.keepStamp) {
      renderFindings();
    } else if (state.mode !== "cases") {
      state.stamped = "n/a";
      renderFindings();
    } else {
      state.stamped = null;
      after.classList.add("hidden");
      findingsEl.classList.add("hidden");
      clearInk();
      Array.prototype.forEach.call(stampPad.querySelectorAll("button[data-stamp]"), function (btn) {
        btn.setAttribute("aria-pressed", "false");
      });
    }
    placeLens();
  }

  function clearInk() {
    if (!inkStamp) return;
    inkStamp.classList.add("hidden");
    inkStamp.textContent = "";
    inkStamp.removeAttribute("data-stamp");
  }

  function showAfter() {
    var cse = currentCase();
    clear(after);
    after.classList.remove("hidden");
    after.appendChild(el("p", { class: "verdict-line" }, "You stamped: " + state.stamped));
    if (inkStamp) {
      inkStamp.classList.remove("hidden");
      inkStamp.setAttribute("data-stamp", state.stamped);
      inkStamp.textContent = state.stamped === "safe" ? "Looks safe" : state.stamped;
    }
    after.appendChild(el("p", null, "Engine: " + state.report.verdict.level + ". " + state.report.verdict.summary));
    var missed = [];
    findingsOf(state.report).forEach(function (f) { missed.push(f.title); });
    if (state.stamped === "safe" && state.report.verdict.level !== "LOOKS SAFE") {
      after.appendChild(el("p", { class: "miss" }, "You missed: " + missed.join("; ")));
    } else if (state.stamped !== "safe" && state.report.verdict.level === "LOOKS SAFE") {
      after.appendChild(el("p", { class: "miss" }, "The engine found no warning signs. Look through the lens anyway."));
    } else if (missed.length) {
      after.appendChild(el("p", null, "What the lens shows: " + missed.slice(0, 3).join("; ")));
    }
    if (cse && cse.engineNote) {
      after.appendChild(el("p", { class: "miss" }, cse.engineNote));
    }
    renderFindings();
  }

  function loadCase(id) {
    state.caseId = id;
    state.stamped = null;
    state.finding = 0;
    Array.prototype.forEach.call(tray.querySelectorAll("button"), function (btn) {
      btn.setAttribute("aria-current", btn.dataset.id === id ? "true" : "false");
    });
    var cse = currentCase();
    var now = document.getElementById("tray-now");
    if (now && cse) now.textContent = cse.title + " (" + cse.difficulty + ")";
    analyse(cse.raw);
    state.x = Math.min(228, Math.max(132, stage.clientWidth * 0.4));
    state.y = 112;
    placeLens();
  }

  function buildTray() {
    clear(tray);
    window.PHISHLENS_CASES.cases.forEach(function (cse, i) {
      var btn = el("button", { type: "button", "data-id": cse.id, "aria-label": cse.title + ", " + cse.difficulty });
      btn.appendChild(el("span", { class: "tray-n" }, String(i + 1)));
      btn.appendChild(el("span", { class: "tray-title" }, cse.title));
      btn.appendChild(el("small", null, cse.difficulty));
      btn.addEventListener("click", function () { loadCase(cse.id); });
      tray.appendChild(btn);
    });
  }

  function setMode(mode) {
    state.mode = mode;
    Array.prototype.forEach.call(document.querySelectorAll(".modes button"), function (btn) {
      btn.setAttribute("aria-pressed", btn.dataset.mode === mode ? "true" : "false");
    });
    tray.classList.toggle("hidden", mode !== "cases");
    var wood = document.querySelector(".tray-wood");
    if (wood) wood.classList.toggle("hidden", mode !== "cases");
    var now = document.getElementById("tray-now");
    if (now) now.classList.toggle("hidden", mode !== "cases");
    stampPad.classList.toggle("hidden", mode !== "cases");
    document.getElementById("own-panel").classList.toggle("hidden", mode !== "own");
    document.getElementById("forge-panel").classList.toggle("hidden", mode !== "forge");
    if (mode !== "cases") {
      after.classList.add("hidden");
      clearInk();
    }
    if (mode === "cases") loadCase(state.caseId || window.PHISHLENS_CASES.cases[0].id);
    if (mode === "forge") {
      var src = document.getElementById("forge-src");
      if (!src.value) src.value = window.PHISHLENS_CASES.forge;
      analyse(src.value, { keepStamp: true });
      state.stamped = "n/a";
      renderFindings();
    }
    if (mode === "own") {
      after.classList.add("hidden");
      findingsEl.classList.add("hidden");
      var pasted = document.getElementById("paste").value;
      if (pasted.trim()) {
        analyse(pasted, { keepStamp: true });
        state.stamped = "n/a";
        renderFindings();
      } else {
        state.report = null;
        clear(plain);
        plain.appendChild(el("h2", null, "No letter on the bench"));
        plain.appendChild(el("p", { class: "body" }, "Drop a .eml file on the sheet above, or paste raw source and read it."));
        clear(truth);
        clear(refract);
        clear(postmarks);
        clear(seals);
        var hopFullEmpty = document.getElementById("hop-full");
        if (hopFullEmpty) {
          hopFullEmpty.textContent = "";
          hopFullEmpty.classList.add("hidden");
        }
        placeLens();
      }
    }
  }

  function pointerPos(ev) {
    var rect = stage.getBoundingClientRect();
    return { x: ev.clientX - rect.left, y: ev.clientY - rect.top };
  }

  stage.addEventListener("pointerdown", function (ev) {
    stage.setPointerCapture(ev.pointerId);
    state.dragging = true;
    var p = pointerPos(ev);
    state.x = p.x; state.y = p.y;
    placeLens();
  });
  stage.addEventListener("pointermove", function (ev) {
    if (!state.dragging) return;
    var p = pointerPos(ev);
    state.x = p.x; state.y = p.y;
    placeLens();
  });
  stage.addEventListener("pointerup", function () { state.dragging = false; });
  stage.addEventListener("pointercancel", function () { state.dragging = false; });

  stage.addEventListener("keydown", function (ev) {
    var step = ev.shiftKey ? 24 : 12;
    if (ev.key === "ArrowLeft") { state.x -= step; placeLens(); ev.preventDefault(); }
    if (ev.key === "ArrowRight") { state.x += step; placeLens(); ev.preventDefault(); }
    if (ev.key === "ArrowUp") { state.y -= step; placeLens(); ev.preventDefault(); }
    if (ev.key === "ArrowDown") { state.y += step; placeLens(); ev.preventDefault(); }
    if (ev.key === "]" || ev.key === "n") { jumpToFinding(state.finding + 1); ev.preventDefault(); }
    if (ev.key === "[" || ev.key === "p") { jumpToFinding(state.finding - 1); ev.preventDefault(); }
  });

  document.querySelectorAll(".modes button").forEach(function (btn) {
    btn.addEventListener("click", function () { setMode(btn.dataset.mode); });
  });
  document.querySelectorAll(".stamp button[data-stamp]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      if (!state.report) return;
      state.stamped = btn.dataset.stamp;
      Array.prototype.forEach.call(stampPad.querySelectorAll("button[data-stamp]"), function (other) {
        other.setAttribute("aria-pressed", other === btn ? "true" : "false");
      });
      showAfter();
    });
  });

  document.getElementById("analyse-paste").addEventListener("click", function () {
    analyse(document.getElementById("paste").value);
    state.stamped = "n/a";
    renderFindings();
  });
  document.getElementById("file").addEventListener("change", function (ev) {
    var file = ev.target.files && ev.target.files[0];
    if (!file) return;
    var reader = new FileReader();
    reader.onload = function () {
      document.getElementById("paste").value = String(reader.result || "");
      analyse(String(reader.result || ""));
      state.stamped = "n/a";
      renderFindings();
    };
    reader.readAsText(file);
  });
  var drop = document.getElementById("drop-zone");
  drop.addEventListener("dragover", function (ev) { ev.preventDefault(); });
  drop.addEventListener("drop", function (ev) {
    ev.preventDefault();
    var file = ev.dataTransfer.files && ev.dataTransfer.files[0];
    if (!file) return;
    var reader = new FileReader();
    reader.onload = function () {
      document.getElementById("paste").value = String(reader.result || "");
      analyse(String(reader.result || ""));
      state.stamped = "n/a";
      renderFindings();
    };
    reader.readAsText(file);
  });
  document.getElementById("forge-src").addEventListener("input", function (ev) {
    analyse(ev.target.value, { keepStamp: true });
    state.stamped = "n/a";
    renderFindings();
  });

  document.addEventListener("slowly-break", function () {
    if (!state.report) return;
    var level = state.report.verdict.level;
    var cse = currentCase();
    if (state.mode === "cases") {
      state.stamped = "safe";
      showAfter();
    }
    Slowly.state("broken", "You trusted the letter.");
    if (cse && cse.engineNote) {
      return;
    }
    if (level === "LIKELY PHISHING" || level === "SUSPICIOUS") {
      Slowly.state("held", "The engine caught the letter.");
    } else {
      Slowly.state("held", "This one was safe to trust.");
    }
  });

  window.addEventListener("resize", placeLens);

  if (window.PHISHLENS_REPORT && window.PHISHLENS_REPORT.raw) {
    document.querySelector(".modes").classList.add("hidden");
    tray.classList.add("hidden");
    var wood = document.querySelector(".tray-wood");
    if (wood) wood.classList.add("hidden");
    stampPad.classList.add("hidden");
    analyse(window.PHISHLENS_REPORT.raw);
    state.stamped = "n/a";
    state.mode = "report";
    renderFindings();
    placeLens();
  } else {
    buildTray();
    setMode("cases");
  }
})();
