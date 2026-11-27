/* Renders an analyzer result. Uses textContent only, never innerHTML, so nothing from an email can run. */
(function (root) {
  "use strict";

  var ADVICE = {
    scam: [
      "Don't click any links, open attachments, or reply.",
      "Don't call phone numbers in the email. If it claims to be a company you use, open their app or type their website yourself.",
      "If it seems to be from someone you know asking for money or codes, call them on a number you already have. Voices and videos can be faked with AI now.",
      "Report it as phishing in your email app (in Outlook: Report > Report phishing; in Gmail or Yahoo: Report spam or phishing), then delete it."
    ],
    caution: [
      "Don't click links or open attachments until you've checked it another way.",
      "Contact the sender using details you already have (not the ones in this email).",
      "Never share passwords, one-time codes or card details by email."
    ],
    safe: [
      "No obvious red flags were found, but no checker catches everything.",
      "If it asks for money, passwords or codes, or feels rushed, still verify another way."
    ]
  };

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  function render(container, result) {
    container.textContent = "";
    var banner = el("div", "verdict verdict-" + result.verdict);
    banner.appendChild(el("div", "verdict-label", result.label));
    banner.appendChild(el("div", "verdict-score", "Risk score " + result.score + " / 100"));
    container.appendChild(banner);

    var adv = el("div", "card");
    adv.appendChild(el("h2", null, "What to do"));
    var ul = el("ul", "advice");
    ADVICE[result.verdict].forEach(function (t) { ul.appendChild(el("li", null, t)); });
    adv.appendChild(ul);
    container.appendChild(adv);

    var list = el("div", "card");
    list.appendChild(el("h2", null, "What I found"));
    var shown = result.findings.filter(function (f) { return f.level !== "info" || f.points > 0; });
    if (!shown.length) list.appendChild(el("p", "muted", "Nothing suspicious stood out."));
    shown.forEach(function (f) {
      var row = el("div", "finding finding-" + f.level);
      row.appendChild(el("div", "finding-title", f.title));
      if (f.detail) row.appendChild(el("div", "finding-detail", f.detail));
      list.appendChild(row);
    });
    var notes = result.findings.filter(function (f) { return f.level === "info" && f.points === 0; });
    notes.forEach(function (f) { list.appendChild(el("p", "muted", f.title + ": " + f.detail)); });
    container.appendChild(list);

    container.appendChild(el("p", "muted small",
      "Checked privately on your device. Links and attachments were not opened. " +
      result.stats.links + " link domain(s), " + result.stats.attachments + " attachment(s) inspected by name only."));
  }

  root.ScamUI = { render: render };
})(this);
