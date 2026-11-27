/* Scam Checker for Gmail. Paste this whole file into a new Google Apps Script project (script.google.com). */
/*
 * Scam Checker analyzer.
 * Pure, offline rules. It never fetches, opens or follows anything:
 * links are only read as text, attachments only by their file name.
 * Works in the browser (window.ScamAnalyzer) and in Node (module.exports) for tests.
 */
(function (root) {
  "use strict";

  // Brands that scammers impersonate most, with the domains they really send from.
  var BRANDS = {
    paypal: ["paypal.com", "paypal.co.uk", "paypal.me", "paypalobjects.com", "paypal-communication.com"],
    amazon: ["amazon.com", "amazon.co.uk", "amazon.ca", "amazon.de", "amazonses.com", "amazon.in", "amazon.com.au", "amazonaws.com", "media-amazon.com", "ssl-images-amazon.com"],
    apple: ["apple.com", "icloud.com", "me.com"],
    microsoft: ["microsoft.com", "microsoftonline.com", "office.com", "outlook.com", "live.com", "hotmail.com", "office365.com", "sharepoint.com", "onmicrosoft.com"],
    google: ["google.com", "gmail.com", "youtube.com", "googlemail.com"],
    netflix: ["netflix.com"],
    facebook: ["facebook.com", "facebookmail.com", "meta.com", "instagram.com"],
    instagram: ["instagram.com", "mail.instagram.com", "facebookmail.com"],
    whatsapp: ["whatsapp.com"],
    dhl: ["dhl.com", "dhl.co.uk", "dhl.de"],
    fedex: ["fedex.com"],
    ups: ["ups.com"],
    usps: ["usps.com"],
    royalmail: ["royalmail.com"],
    hmrc: ["hmrc.gov.uk", "gov.uk"],
    irs: ["irs.gov"],
    coinbase: ["coinbase.com"],
    binance: ["binance.com"],
    chase: ["chase.com"],
    wellsfargo: ["wellsfargo.com"],
    bankofamerica: ["bankofamerica.com", "bofa.com"],
    barclays: ["barclays.co.uk", "barclays.com"],
    hsbc: ["hsbc.com", "hsbc.co.uk"],
    docusign: ["docusign.com", "docusign.net"],
    dropbox: ["dropbox.com"],
    adobe: ["adobe.com"],
    linkedin: ["linkedin.com"],
    ebay: ["ebay.com", "ebay.co.uk"],
    steam: ["steampowered.com", "steamcommunity.com"],
    discord: ["discord.com"],
    yahoo: ["yahoo.com", "yahoo.co.uk"],
    norton: ["norton.com", "nortonlifelock.com"],
    mcafee: ["mcafee.com"],
    geeksquad: ["bestbuy.com"],
    walmart: ["walmart.com"],
    costco: ["costco.com"],
    venmo: ["venmo.com"],
    cashapp: ["cash.app", "square.com"],
    zelle: ["zellepay.com"],
    spotify: ["spotify.com"],
    tiktok: ["tiktok.com"],
    roblox: ["roblox.com"],
    epicgames: ["epicgames.com"],
    openai: ["openai.com"],
    anthropic: ["anthropic.com"]
  };

  var FREE_MAIL = ["gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "ymail.com", "hotmail.com", "hotmail.co.uk",
    "outlook.com", "live.com", "msn.com", "aol.com", "icloud.com", "me.com", "proton.me", "protonmail.com", "gmx.com",
    "gmx.net", "mail.com", "yandex.com", "yandex.ru", "zoho.com", "tutanota.com", "mail.ru", "qq.com", "163.com"];

  var SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "rb.gy", "tiny.cc", "t.ly", "s.id", "lnkd.in", "qrco.de", "bit.do", "v.gd"];

  var RISKY_TLDS = ["zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "work", "rest", "kim",
    "loan", "win", "bid", "icu", "cam", "cyou", "sbs", "quest", "monster", "support", "live", "online", "site", "shop", "buzz"];

  var RISKY_ATTACH = ["html", "htm", "shtml", "xhtml", "svg", "exe", "scr", "com", "bat", "cmd", "pif", "js", "jse", "vbs",
    "vbe", "wsf", "hta", "ps1", "msi", "jar", "lnk", "iso", "img", "vhd", "vhdx", "one", "docm", "xlsm", "pptm", "xlam",
    "dotm", "zip", "rar", "7z", "gz", "cab", "reg", "apk", "dmg", "pkg", "app"];

  // Phrase groups. Each is [regex, short label].
  var LANG = {
    urgency: [
      [/\burgent(ly)?\b/i, "urgent"], [/\bimmediate(ly)?\b/i, "immediately"], [/\bwithin\s+(24|48|72|12)\s*h(ou)?rs?\b/i, "a short deadline"],
      [/\b(act|respond|reply)\s+now\b/i, "act now"], [/\bfinal\s+(notice|warning|reminder)\b/i, "final notice"],
      [/\b(expire[sd]?|expiring)\s+(today|soon|in)\b/i, "expiring soon"], [/\blast\s+chance\b/i, "last chance"],
      [/\bas\s+soon\s+as\s+possible\b|\basap\b/i, "ASAP"], [/\btime[- ]sensitive\b/i, "time-sensitive"], [/\btoday\s+only\b/i, "today only"]
    ],
    threat: [
      [/\b(account|access|card|profile|mailbox)\s+(has\s+been\s+|will\s+be\s+|is\s+)?(suspended|locked|disabled|closed|terminated|restricted|deactivated|blocked)\b/i, "account suspended or locked"],
      [/\bunusual\s+(sign[- ]?in|activity|login)\b/i, "unusual sign-in activity"], [/\bsuspicious\s+(activity|login|transaction)\b/i, "suspicious activity"],
      [/\blegal\s+action\b|\barrest\s+warrant\b|\bpolice\b|\blawsuit\b/i, "legal threats"],
      [/\b(we|i)\s+(have|recorded)\s+.*(video|webcam|camera)\b/i, "webcam / blackmail claim"],
      [/\bunpaid\b|\boverdue\b|\boutstanding\s+balance\b/i, "unpaid / overdue bill"]
    ],
    payment: [
      [/\bgift\s*cards?\b/i, "gift cards"], [/\b(itunes|google\s*play|steam|amazon)\s+cards?\b/i, "store gift cards"],
      [/\bwire\s+transfer\b|\bbank\s+transfer\b|\bswift\b/i, "wire / bank transfer"],
      [/\bbitcoin\b|\bbtc\b|\bcrypto(currency)?\b|\busdt\b|\bethereum\b|\bwallet\s+address\b/i, "cryptocurrency"],
      [/\b(new|updated|changed)\s+(bank|banking|account|payment)\s+(details|information|info)\b/i, "changed bank details"],
      [/\brefund\b/i, "a refund"], [/\binvoice\b/i, "an invoice"], [/\bpayment\s+(failed|declined|pending|required)\b/i, "a payment problem"],
      [/\b(western\s+union|moneygram|zelle|cash\s*app|venmo)\b/i, "hard-to-reverse payment apps"],
      [/\bprocessing\s+fee\b|\bclearance\s+fee\b|\bcustoms\s+fee\b|\bredelivery\s+fee\b/i, "a small 'fee' to release something"]
    ],
    credentials: [
      [/\bverify\s+(your\s+)?(account|identity|email|information|details)\b/i, "verify your account"],
      [/\b(confirm|update|validate|re-?enter)\s+(your\s+)?(password|login|credentials|billing|payment\s+(details|information|method)|card)\b/i, "confirm your password or card"],
      [/\b(log\s?in|sign\s?in)\s+(here|now|below|to\s+(verify|confirm|restore|unlock))\b/i, "log in via the link"],
      [/\b(one[- ]time|verification|security)\s+(code|passcode|pin)\b|\b2fa\s+code\b|\botp\b/i, "a one-time code (never share these)"],
      [/\bsocial\s+security\s+number\b|\bssn\b|\bnational\s+insurance\s+number\b/i, "your SSN / NI number"]
    ],
    prize: [
      [/\b(you('ve|\s+have)\s+)?won\b|\bwinner\b|\blottery\b|\bjackpot\b|\bsweepstakes?\b/i, "you've won something"],
      [/\b(free|claim\s+your)\s+(gift|reward|prize|iphone)\b/i, "free gift / claim your reward"],
      [/\binheritance\b|\bbeneficiary\b|\bunclaimed\s+funds\b|\bmillion\s+(dollars|usd|pounds)\b/i, "inheritance / unclaimed money"],
      [/\binvestment\s+opportunity\b|\bguaranteed\s+(returns?|profit)\b|\bdouble\s+your\b/i, "guaranteed investment returns"]
    ],
    secrecy: [
      [/\b(keep\s+this|this\s+is)\s+(confidential|private|between\s+us)\b|\bdon'?t\s+tell\b|\bdo\s+not\s+(tell|share\s+this\s+with)\b/i, "keep it secret"],
      [/\b(are\s+you\s+available|quick\s+favou?r|i\s+need\s+you\s+to\s+do\s+something)\b/i, "'quick favour' / boss-impersonation opener"],
      [/\bi'?m\s+in\s+a\s+meeting\b|\bcan'?t\s+talk\s+(right\s+)?now\b/i, "'can't talk, in a meeting'"]
    ],
    callback: [
      [/\b(call|contact|phone|ring)\s+(us|our|the|this|support|billing|now|immediately)?\s*(at|on)?\s*(\+?\d[\d\s().-]{8,}\d)/i, "asks you to call a phone number"],
      [/\b(to\s+cancel|if\s+you\s+did\s+not\s+(make|authori[sz]e)|didn'?t\s+authori[sz]e)\b/i, "'if you didn't make this purchase'"],
      [/\bvoice\s*(mail|message|note)\b|\baudio\s+message\b/i, "a voice message (voice clones are common)"]
    ]
  };

  // ---------- helpers ----------
  function lower(s) { return (s || "").toString().toLowerCase().trim(); }

  function domainOf(addr) {
    addr = lower(addr).replace(/[<>]/g, "");
    var at = addr.lastIndexOf("@");
    return at >= 0 ? addr.slice(at + 1) : "";
  }

  // Very small "registrable domain" guess: last two labels, or three for co.uk-style.
  var TWO_PART_SUFFIX = /\.(co|com|org|net|gov|ac|edu)\.(uk|au|nz|za|in|jp|br|mx)$/;
  function baseDomain(host) {
    host = lower(host).replace(/\.$/, "");
    if (!host) return "";
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return host;
    var parts = host.split(".");
    var n = TWO_PART_SUFFIX.test(host) ? 3 : 2;
    return parts.slice(-n).join(".");
  }

  function hostOfUrl(url) {
    var m = /^[a-z][a-z0-9+.-]*:\/\/([^\/?#]+)/i.exec((url || "").trim());
    if (!m) return "";
    var h = m[1];
    if (h.indexOf("@") >= 0) h = h.slice(h.lastIndexOf("@") + 1);
    return lower(h.replace(/:\d+$/, ""));
  }

  function levenshtein(a, b) {
    if (a === b) return 0;
    var m = a.length, n = b.length, d = [], i, j;
    for (i = 0; i <= m; i++) d[i] = [i];
    for (j = 0; j <= n; j++) d[0][j] = j;
    for (i = 1; i <= m; i++) for (j = 1; j <= n; j++) {
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    return d[m][n];
  }

  var AFFIX = "support|secure|security|login|signin|verify|verification|account|accounts|service|services|help|billing|update|team|online|mail|pay|payment|alert|alerts|id|my|customer|care|refund|notice|center|centre|auth|portal|web|app|official|bank|banking|online";
  var CLICK_TRACKERS = ["sendgrid.net", "list-manage.com", "mandrillapp.com", "hubspotlinks.com", "hs-sites.com", "mailgun.org", "exacttarget.com",
    "rs6.net", "constantcontact.com", "klclick.com", "klclick1.com", "mcsv.net", "sparkpostmail.com", "cmail19.com", "cmail20.com", "createsend.com",
    "safelinks.protection.outlook.com", "urldefense.com", "mimecast.com", "awstrack.me", "substack.com", "beehiiv.com", "convertkit-mail.com", "ck.page"];

  // Undo common character tricks: paypa1 -> paypal, rn -> m, 0 -> o.
  function deconfuse(s) {
    return s.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/5/g, "s").replace(/rn/g, "m")
      .replace(/vv/g, "w").replace(/@/g, "a").replace(/\$/g, "s");
  }

  function isOfficial(domain, brand) {
    var list = BRANDS[brand] || [];
    for (var i = 0; i < list.length; i++) {
      if (domain === list[i] || domain.slice(-(list[i].length + 1)) === "." + list[i]) return true;
    }
    return false;
  }

  function anyOfficial(domain) {
    for (var b in BRANDS) if (isOfficial(domain, b)) return b;
    return null;
  }

  // Does this domain look like an impersonation of a known brand?
  function lookalike(domain) {
    if (!domain) return null;
    if (anyOfficial(domain)) return null;
    var base = baseDomain(domain);
    var label = base.split(".")[0];
    var whole = domain.replace(/[.-]/g, "");
    if (/(^|\.)xn--/.test(domain)) return { brand: null, why: "uses special look-alike letters (punycode: " + domain + ")" };
    for (var b in BRANDS) {
      var official = BRANDS[b];
      for (var i = 0; i < official.length; i++) {
        var offLabel = official[i].split(".")[0];
        if (offLabel.length < 4) continue;
        if (label !== offLabel && deconfuse(label) === offLabel) return { brand: b, why: "swaps letters for look-alike characters to imitate " + official[i] };
        if (label.length >= 5 && label !== offLabel && levenshtein(label, offLabel) === 1) return { brand: b, why: "is one letter off from " + official[i] };
      }
      if (b.length >= 4) {
        var tokens = domain.split(/[.-]/);
        var affix = new RegExp("^(" + AFFIX + ")?" + b + "(" + AFFIX + ")?$");
        for (var t = 0; t < tokens.length; t++) {
          var tok = deconfuse(tokens[t]);
          if (affix.test(tok)) return { brand: b, why: "contains \"" + b + "\" but is not an official " + b + " domain" };
        }
      }
    }
    return null;
  }

  function brandMentioned(text) {
    var t = lower(text).replace(/[\s.-]/g, "");
    for (var b in BRANDS) if (b.length >= 3 && t.indexOf(b) >= 0) return b;
    return null;
  }

  // Header lookups (raw RFC 822 header block, unfolded).
  function parseHeaders(raw) {
    var out = {};
    if (!raw) return out;
    var lines = raw.replace(/\r\n/g, "\n").replace(/\n[ \t]+/g, " ").split("\n");
    for (var i = 0; i < lines.length; i++) {
      var idx = lines[i].indexOf(":");
      if (idx <= 0) continue;
      var k = lower(lines[i].slice(0, idx));
      (out[k] = out[k] || []).push(lines[i].slice(idx + 1).trim());
    }
    return out;
  }

  function authResults(h) {
    var all = (h["authentication-results"] || []).concat(h["arc-authentication-results"] || []).join(" ; ");
    function pick(name) {
      var m = new RegExp("\\b" + name + "\\s*=\\s*([a-z]+)", "i").exec(all);
      return m ? lower(m[1]) : null;
    }
    var spfHdr = (h["received-spf"] || [])[0] || "";
    var spf = pick("spf") || (spfHdr ? lower(spfHdr.split(/\s/)[0]) : null);
    return { spf: spf, dkim: pick("dkim"), dmarc: pick("dmarc"), compauth: pick("compauth"), present: !!(all || spfHdr) };
  }

  // Pull links out of the email's HTML without rendering or loading anything.
  function extractLinksFromHtml(html) {
    var links = [];
    if (!html) return links;
    var re = /<a\b[^>]*?href\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>([\s\S]*?)<\/a>/gi, m;
    while ((m = re.exec(html)) && links.length < 300) {
      var href = decodeEntities(m[2] || m[3] || m[4] || "");
      var text = decodeEntities(m[5].replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim();
      links.push({ href: href, text: text });
    }
    return links;
  }

  function extractLinksFromText(text) {
    var links = [], re = /\bhttps?:\/\/[^\s<>"')\]]+/gi, m;
    while ((m = re.exec(text || "")) && links.length < 300) links.push({ href: m[0], text: "" });
    return links;
  }

  function decodeEntities(s) {
    return (s || "").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"')
      .replace(/&#39;|&apos;/g, "'").replace(/&nbsp;/g, " ").replace(/&#(\d+);/g, function (_, n) { return String.fromCharCode(+n); });
  }

  function htmlToText(html) {
    return decodeEntities((html || "").replace(/<style[\s\S]*?<\/style>/gi, " ").replace(/<script[\s\S]*?<\/script>/gi, " ")
      .replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim();
  }

  // Visible link text that itself looks like a web address.
  function domainInText(text) {
    var m = /(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[\/:?#]|\s|$)/i.exec(text || "");
    return m ? lower(m[1]).replace(/^www\./, "") : "";
  }

  // ---------- main ----------
  function analyze(email) {
    email = email || {};
    var findings = [];
    function add(level, points, title, detail) { findings.push({ level: level, points: points, title: title, detail: detail || "" }); }

    var fromAddr = lower(email.fromAddress);
    var fromName = (email.fromName || "").trim();
    var fromDomain = domainOf(fromAddr);
    var fromBase = baseDomain(fromDomain);
    var h = parseHeaders(email.headers || "");
    var bodyText = email.bodyText || htmlToText(email.bodyHtml || "");
    var subject = email.subject || "";
    var allText = subject + "\n" + bodyText;

    // 1. Sender authentication (SPF / DKIM / DMARC)
    if (email.headers) {
      var a = authResults(h);
      if (!a.present) {
        add("warn", 10, "No sender authentication results", "The hidden headers don't say whether the sender was verified. That's unusual for legitimate companies.");
      } else {
        var fails = [], weak = [];
        [["SPF", a.spf], ["DKIM", a.dkim], ["DMARC", a.dmarc]].forEach(function (p) {
          if (!p[1]) return;
          if (/^(fail|permerror|hardfail)$/.test(p[1])) fails.push(p[0]);
          else if (/^(softfail|none|neutral|temperror|bestguesspass)$/.test(p[1])) weak.push(p[0] + " " + p[1]);
        });
        if (a.compauth === "fail") fails.push("Microsoft composite check");
        if (fails.length) add("danger", 35, "Sender failed identity checks (" + fails.join(", ") + ")", "The email claims to be from " + (fromDomain || "this sender") + " but did not pass the checks that prove it. This is a strong sign of spoofing.");
        else if (weak.length) add("warn", 10, "Sender identity only weakly verified", "Results: " + weak.join(", ") + ". Not proof of a scam, but the sender couldn't be fully confirmed.");
        else if (a.spf === "pass" && (a.dkim === "pass" || a.dmarc === "pass") && FREE_MAIL.indexOf(fromDomain) < 0) add("good", -10, "Sender passed identity checks", "SPF/DKIM/DMARC passed for " + (fromDomain || "the sender") + ". This only proves it came from that domain, not that the domain is honest.");
      }
    } else {
      add("info", 0, "Couldn't read hidden headers", "This version of Outlook didn't give access to the sender-verification headers, so that check was skipped.");
    }

    // 2. Reply-To mismatch
    var replyList = email.replyTo;
    if ((!replyList || !replyList.length) && h["reply-to"]) {
      replyList = (h["reply-to"].join(",").match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi) || []);
    }
    var replyDomains = (replyList || []).map(domainOf).filter(Boolean);
    replyDomains.forEach(function (rd) {
      if (baseDomain(rd) !== fromBase) add(rd && FREE_MAIL.indexOf(rd) >= 0 ? "danger" : "warn", FREE_MAIL.indexOf(rd) >= 0 ? 25 : 15,
        "Replies go to a different address", "It's from @" + fromDomain + " but hitting Reply sends to @" + rd + ". Scammers do this so your answer reaches them.");
    });

    // 3. Return-Path mismatch (minor; newsletters do this a lot)
    var rp = domainOf(((h["return-path"] || [])[0] || ""));
    if (rp && fromBase && baseDomain(rp) !== fromBase && !anyOfficial(rp) && /amazonses|sendgrid|mailgun|mailchimp|mcsv|sparkpost|mandrill|exacttarget|salesforce|hubspot|constantcontact|bounce/.test(rp) === false) {
      add("info", 3, "Bounce address is on a different domain", "Return-Path is @" + rp + ". Common for mailing services, so only a weak signal.");
    }

    // 4. Display name tricks
    var nameEmail = /[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})/i.exec(fromName);
    if (nameEmail && baseDomain(nameEmail[1]) !== fromBase) {
      add("danger", 30, "Sender name shows a fake address", "The name says \"" + fromName + "\" but the real address is " + fromAddr + ".");
    }
    var nameBrand = brandMentioned(fromName);
    if (nameBrand && fromDomain && !isOfficial(fromDomain, nameBrand)) {
      var free = FREE_MAIL.indexOf(fromDomain) >= 0;
      add("danger", free ? 35 : 25, "Name says \"" + fromName + "\" but it isn't from " + nameBrand,
        "The real address is " + fromAddr + (free ? ", a free personal email account. Real companies don't send from these." : ", which is not one of " + nameBrand + "'s official domains."));
    }

    // 5. Look-alike sender domain
    var la = lookalike(fromDomain);
    if (la) add("danger", 35, "Look-alike sender domain", "\"" + fromDomain + "\" " + la.why + ".");

    // 6. Free email + company-style language
    if (FREE_MAIL.indexOf(fromDomain) >= 0 && !nameBrand && /\b(invoice|account\s+team|support\s+team|billing|security\s+team|helpdesk|it\s+department|payroll|hr\s+department)\b/i.test(allText)) {
      add("warn", 12, "Business-style email from a personal account", "It reads like it's from a company or IT team but was sent from a free " + fromDomain + " account.");
    }

    // 7. Links
    var links = extractLinksFromHtml(email.bodyHtml).concat(email.bodyHtml ? [] : extractLinksFromText(bodyText));
    var seenHosts = {}, linkIssues = 0;
    links.forEach(function (l) {
      var host = hostOfUrl(l.href);
      var hrefLower = lower(l.href);
      if (/^(javascript|data|vbscript):/.test(hrefLower)) { add("danger", 30, "A link runs hidden code", "One link is a \"" + hrefLower.split(":")[0] + ":\" link, which normal emails never use."); linkIssues++; return; }
      if (!host) return;
      var shown = domainInText(l.text);
      if (shown && baseDomain(shown) !== baseDomain(host) && CLICK_TRACKERS.indexOf(baseDomain(host)) >= 0) {
        add("info", 2, "A link goes through an email-tracking service", "Text shows \"" + shown + "\" but routes via " + baseDomain(host) + ". Common in newsletters.");
      } else if (shown && baseDomain(shown) !== baseDomain(host) && linkIssues < 6) {
        add("danger", 35, "Link text doesn't match where it goes", "It shows \"" + shown + "\" but actually goes to \"" + host + "\"."); linkIssues++;
      }
      if (seenHosts[host]) return;
      seenHosts[host] = true;
      var tld = host.split(".").pop();
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) { add("danger", 25, "Link goes to a raw IP address", "A link points to " + host + " instead of a named website."); }
      else if (/(^|\.)xn--/.test(host)) { add("danger", 25, "Link uses look-alike letters", host + " uses special characters to imitate a real site."); }
      else if (SHORTENERS.indexOf(baseDomain(host)) >= 0) { add("warn", 10, "Link is hidden behind a shortener", host + " hides the real destination."); }
      var lla = lookalike(host);
      if (lla) add("danger", 30, "Link goes to a look-alike site", host + " " + lla.why + ".");
      if (RISKY_TLDS.indexOf(tld) >= 0) add("warn", 6, "Link uses a domain ending often abused by scammers", host + " (\"." + tld + "\").");
      if (/@/.test(l.href.replace(/^mailto:.*/i, "").split(/[?#]/)[0].replace(/^[a-z]+:\/\//i, "").split("/")[0])) add("danger", 20, "Link hides its real destination with an @ trick", host);
      if (host.split(".").length >= 6) add("warn", 6, "Link has an unusually long web address", host);
    });
    var linkCount = Object.keys(seenHosts).length;

    // 8. Attachments (names only, never opened)
    (email.attachments || []).forEach(function (att) {
      var name = lower(att.name || att);
      var parts = name.split(".");
      var ext = parts.length > 1 ? parts.pop() : "";
      if (parts.length > 1 && /^(pdf|doc|docx|xls|xlsx|jpg|png|txt)$/.test(parts[parts.length - 1]) && RISKY_ATTACH.indexOf(ext) >= 0) {
        add("danger", 40, "Attachment disguised with a double extension", "\"" + att.name + "\" pretends to be a " + parts[parts.length - 1] + " but is really a ." + ext + " file. Do not open it.");
      } else if (RISKY_ATTACH.indexOf(ext) >= 0) {
        var zipish = /^(zip|rar|7z|gz|cab)$/.test(ext);
        add(zipish ? "warn" : "danger", zipish ? 12 : 30, "Risky attachment type", "\"" + att.name + "\" is a ." + ext + " file" + (zipish ? ", a compressed folder that can hide malware." : ". These can run code or open a fake login page. Don't open it unless you were expecting it and confirmed with the sender another way."));
      }
    });

    // 9. Language
    var groupTitles = {
      urgency: ["Pressure to act fast", 8], threat: ["Threats or scary warnings", 10], payment: ["Unusual payment requests", 12],
      credentials: ["Asks for passwords, codes or personal details", 14], prize: ["Too-good-to-be-true offer", 12],
      secrecy: ["Secrecy or 'boss needs a favour' tactics", 12], callback: ["Pushes you to phone them", 10]
    };
    var langGroups = 0;
    Object.keys(LANG).forEach(function (g) {
      var hits = [];
      LANG[g].forEach(function (p) { if (p[0].test(allText) && hits.indexOf(p[1]) < 0) hits.push(p[1]); });
      if (hits.length) {
        langGroups++;
        add("warn", Math.min(groupTitles[g][1] + (hits.length - 1) * 3, groupTitles[g][1] * 2), groupTitles[g][0], "Mentions: " + hits.join(", ") + ".");
      }
    });
    var hitGroup = {};
    findings.forEach(function (f) { for (var g in groupTitles) if (f.title === groupTitles[g][0]) hitGroup[g] = true; });
    if (/\bgift\s*cards?\b/i.test(allText) && (hitGroup.secrecy || hitGroup.urgency || FREE_MAIL.indexOf(fromDomain) >= 0)) {
      add("danger", 30, "Asks for gift cards", "No real company, boss, government office or bank asks to be paid in gift cards. This is almost always a scam.");
    } else if (hitGroup.payment && hitGroup.secrecy) {
      add("danger", 25, "Money request plus secrecy", "Asking for money while telling you to keep it quiet is a classic impersonation scam. Confirm by calling the person on a number you already know.");
    }
    if (langGroups >= 3) add("danger", 15, "Classic scam combination", "It mixes several pressure tactics at once (" + langGroups + " kinds). Real companies rarely do that.");

    // ---------- verdict ----------
    var score = 0;
    findings.forEach(function (f) { score += f.points; });
    score = Math.max(0, Math.min(100, score));
    var verdict = score >= 45 ? "scam" : score >= 20 ? "caution" : "safe";
    var order = { danger: 0, warn: 1, info: 2, good: 3 };
    findings.sort(function (x, y) { return order[x.level] - order[y.level] || y.points - x.points; });

    return {
      score: score,
      verdict: verdict,
      label: verdict === "scam" ? "Likely scam" : verdict === "caution" ? "Be careful" : "No obvious red flags",
      findings: findings,
      stats: { links: linkCount, attachments: (email.attachments || []).length, fromDomain: fromDomain }
    };
  }

  var api = { analyze: analyze, _internal: { lookalike: lookalike, baseDomain: baseDomain, extractLinksFromHtml: extractLinksFromHtml, authResults: authResults, parseHeaders: parseHeaders } };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.ScamAnalyzer = api;
})(typeof self !== "undefined" ? self : this);

/* ===================== Gmail labeler =====================
 * Runs inside YOUR Google account only (Google Apps Script). Nothing goes to any other company.
 * Every 30 minutes it checks new inbox emails and adds the label "⚠ Possible scam" to suspicious ones.
 * It never deletes, opens links or opens attachments. You review the label and delete in one go.
 */
var LABEL_NAME = "⚠ Possible scam";
var CAUTION_LABEL = "⚠ Be careful";
var LABEL_CAUTION_TOO = true;   // set to false to only label "Likely scam"

/* Run this ONCE after pasting. It asks Google for permission, labels the last 7 days, then repeats every 30 minutes. */
function setup() {
  ScriptApp.getProjectTriggers().forEach(function (t) { ScriptApp.deleteTrigger(t); });
  ScriptApp.newTrigger("scanInbox").timeBased().everyMinutes(30).create();
  scanInbox(7);
}

function scanInbox(days) {
  if (typeof days !== "number") days = 0; // time triggers pass an event object
  var label = GmailApp.getUserLabelByName(LABEL_NAME) || GmailApp.createLabel(LABEL_NAME);
  var caution = LABEL_CAUTION_TOO ? (GmailApp.getUserLabelByName(CAUTION_LABEL) || GmailApp.createLabel(CAUTION_LABEL)) : null;
  var props = PropertiesService.getUserProperties();
  var since = Number(props.getProperty("lastRun") || 0);
  var query = "in:inbox " + (since && !days ? "after:" + Math.floor(since / 1000) : "newer_than:" + (days || 2) + "d");
  var threads = GmailApp.search(query, 0, 200);
  var flagged = 0;
  threads.forEach(function (thread) {
    var m = thread.getMessages().pop();
    var fromRaw = m.getFrom();
    var fm = /^\s*"?([^"<]*?)"?\s*<([^>]+)>/.exec(fromRaw);
    var headers = ["Authentication-Results", "ARC-Authentication-Results", "Received-SPF", "Return-Path", "Reply-To"].map(function (h) {
      var v = m.getHeader(h); return v ? h + ": " + v : "";
    }).filter(String).join("\r\n");
    var email = {
      fromName: fm ? fm[1].trim() : "",
      fromAddress: fm ? fm[2].trim() : fromRaw,
      replyTo: m.getReplyTo() ? [m.getReplyTo()] : [],
      subject: m.getSubject(),
      headers: headers,
      bodyHtml: m.getBody(),
      attachments: m.getAttachments({ includeInlineImages: false }).map(function (a) { return { name: a.getName() }; })
    };
    var r = ScamAnalyzer.analyze(email);
    if (r.verdict === "scam") { thread.addLabel(label); flagged++; }
    else if (r.verdict === "caution" && caution) { thread.addLabel(caution); flagged++; }
  });
  props.setProperty("lastRun", String(Date.now()));
  Logger.log("Checked " + threads.length + " threads, labelled " + flagged + ".");
}

/* Run this if you want to stop it completely. */
function stop() {
  ScriptApp.getProjectTriggers().forEach(function (t) { ScriptApp.deleteTrigger(t); });
}
