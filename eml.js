/* Minimal, offline parser for a raw email (.eml / Gmail "Show original" / Yahoo "View raw message").
   Turns it into the shape analyzer.js expects. Nothing is rendered or opened. */
(function (root) {
  "use strict";

  function splitHead(raw) {
    raw = raw.replace(/\r\n/g, "\n");
    var i = raw.search(/\n\n/);
    return i < 0 ? { head: raw, body: "" } : { head: raw.slice(0, i), body: raw.slice(i + 2) };
  }

  function headerMap(head) {
    var map = {};
    head.replace(/\n[ \t]+/g, " ").split("\n").forEach(function (l) {
      var k = l.indexOf(":");
      if (k > 0) { var n = l.slice(0, k).trim().toLowerCase(); (map[n] = map[n] || []).push(l.slice(k + 1).trim()); }
    });
    return map;
  }

  function b64ToBytes(s) {
    s = s.replace(/[^A-Za-z0-9+/=]/g, "");
    if (typeof atob === "function") { var bin = atob(s), out = new Uint8Array(bin.length); for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; }
    return Uint8Array.from(Buffer.from(s, "base64"));
  }

  function bytesToText(bytes, charset) {
    try { return new TextDecoder((charset || "utf-8").toLowerCase()).decode(bytes); }
    catch (e) { return new TextDecoder("utf-8").decode(bytes); }
  }

  function qpDecode(s, charset) {
    s = s.replace(/=\r?\n/g, "");
    var bytes = [];
    for (var i = 0; i < s.length; i++) {
      if (s[i] === "=" && /^[0-9A-Fa-f]{2}$/.test(s.substr(i + 1, 2))) { bytes.push(parseInt(s.substr(i + 1, 2), 16)); i += 2; }
      else { var c = s.charCodeAt(i); if (c < 128) bytes.push(c); else { var enc = new TextEncoder().encode(s[i]); for (var j = 0; j < enc.length; j++) bytes.push(enc[j]); } }
    }
    return bytesToText(new Uint8Array(bytes), charset);
  }

  // Decode =?utf-8?B?...?= style encoded words in headers.
  function decodeWords(v) {
    return (v || "").replace(/=\?([^?]+)\?([bqBQ])\?([^?]*)\?=/g, function (_, cs, enc, txt) {
      try {
        if (enc.toUpperCase() === "B") return bytesToText(b64ToBytes(txt), cs);
        return qpDecode(txt.replace(/_/g, " "), cs);
      } catch (e) { return txt; }
    }).replace(/\?=\s+=\?/g, "");
  }

  function param(v, name) {
    var m = new RegExp(name + "\\*?=\\s*(\"([^\"]*)\"|([^;\\s]+))", "i").exec(v || "");
    return m ? (m[2] != null ? m[2] : m[3]) : "";
  }

  function decodePart(body, h) {
    var cte = ((h["content-transfer-encoding"] || [""])[0]).toLowerCase();
    var cs = param((h["content-type"] || [""])[0], "charset") || "utf-8";
    if (cte === "base64") return bytesToText(b64ToBytes(body), cs);
    if (cte === "quoted-printable") return qpDecode(body, cs);
    return body;
  }

  function walk(raw, out, depth) {
    if (depth > 8) return;
    var p = splitHead(raw), h = headerMap(p.head);
    var ct = (h["content-type"] || ["text/plain"])[0];
    var type = ct.split(";")[0].trim().toLowerCase();
    var disp = (h["content-disposition"] || [""])[0];
    var fname = decodeWords(param(disp, "filename") || param(ct, "name"));
    if (/^multipart\//.test(type)) {
      var b = param(ct, "boundary");
      if (!b) return;
      var parts = p.body.split("--" + b);
      for (var i = 1; i < parts.length; i++) {
        if (/^--/.test(parts[i])) break;
        walk(parts[i].replace(/^\n/, ""), out, depth + 1);
      }
    } else if (fname || /^attachment/i.test(disp)) {
      out.attachments.push({ name: fname || "(unnamed attachment)" });
    } else if (type === "text/html" && !out.bodyHtml) {
      out.bodyHtml = decodePart(p.body, h);
    } else if (type === "text/plain" && !out.bodyText) {
      out.bodyText = decodePart(p.body, h);
    } else if (type === "message/rfc822") {
      out.attachments.push({ name: "(attached email)" });
    }
  }

  function parseAddress(v) {
    v = decodeWords(v || "");
    var m = /^\s*"?([^"<]*?)"?\s*<([^>]+)>/.exec(v);
    if (m) return { name: m[1].trim(), address: m[2].trim() };
    var a = /[^\s<>"]+@[^\s<>"]+/.exec(v);
    return { name: "", address: a ? a[0] : v.trim() };
  }

  function parseEml(raw) {
    raw = (raw || "").replace(/^\uFEFF/, "");
    // Strip a leading Gmail/Yahoo UI preamble if someone copied the whole "Show original" page.
    var start = raw.search(/^(Delivered-To|Return-Path|Received|ARC-Seal|X-[\w-]+|Authentication-Results|MIME-Version|From):/mi);
    if (start > 0) raw = raw.slice(start);
    var p = splitHead(raw), h = headerMap(p.head);
    var from = parseAddress((h["from"] || [""])[0]);
    var out = {
      fromName: from.name, fromAddress: from.address,
      subject: decodeWords((h["subject"] || [""])[0]),
      replyTo: ((h["reply-to"] || []).join(",").match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi) || []),
      headers: p.head,
      bodyHtml: "", bodyText: "", attachments: []
    };
    walk(raw, out, 0);
    return out;
  }

  var api = { parseEml: parseEml };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.EmlParser = api;
})(typeof self !== "undefined" ? self : this);
