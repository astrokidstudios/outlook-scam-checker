/* Inbox sweep for a personal Microsoft (Outlook.com/Hotmail/Live) mailbox.
   Permission asked: Mail.ReadWrite (read inbox + move items). Tokens live in this tab only (sessionStorage).
   Email content never leaves the browser except back to Microsoft Graph. */
(function () {
  "use strict";
  var GRAPH = "https://graph.microsoft.com/v1.0";
  var SCOPES = ["Mail.ReadWrite"];
  var cfg = window.SWEEP_CONFIG;
  var app, account, flagged = [];

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function status(t) { $("status").textContent = t; }

  function token() {
    return app.acquireTokenSilent({ scopes: SCOPES, account: account }).catch(function () {
      return app.acquireTokenPopup({ scopes: SCOPES, account: account });
    }).then(function (r) { return r.accessToken; });
  }

  function graph(path, opts) {
    return token().then(function (t) {
      opts = opts || {};
      opts.headers = Object.assign({ Authorization: "Bearer " + t, "Content-Type": "application/json" }, opts.headers || {});
      return fetch(path.indexOf("http") === 0 ? path : GRAPH + path, opts);
    }).then(function (r) {
      if (!r.ok) return r.text().then(function (b) { throw new Error(r.status + " " + b.slice(0, 200)); });
      return r.status === 204 ? null : r.json();
    });
  }

  function headersToRaw(list) {
    return (list || []).map(function (h) { return h.name + ": " + h.value; }).join("\r\n");
  }

  function signedIn(acc) {
    account = acc;
    $("signin").hidden = true; $("scan").hidden = false; $("signout").hidden = false;
    status("Signed in as " + acc.username + ".");
  }

  function scan() {
    $("scan").disabled = true; $("list").textContent = ""; $("actions").hidden = true; flagged = [];
    var want = cfg.scanCount || 100, seen = 0;
    var url = "/me/mailFolders/inbox/messages?$top=25&$orderby=receivedDateTime desc" +
      "&$select=id,subject,from,replyTo,body,internetMessageHeaders,receivedDateTime,webLink" +
      "&$expand=attachments($select=name,isInline)";
    function page(u) {
      status("Scanning… " + seen + " checked");
      return graph(u, { headers: { Prefer: 'outlook.body-content-type="html"' } }).then(function (data) {
        (data.value || []).forEach(function (m) {
          seen++;
          var email = {
            fromName: m.from && m.from.emailAddress ? m.from.emailAddress.name : "",
            fromAddress: m.from && m.from.emailAddress ? m.from.emailAddress.address : "",
            replyTo: (m.replyTo || []).map(function (r) { return r.emailAddress.address; }),
            subject: m.subject || "",
            headers: headersToRaw(m.internetMessageHeaders),
            bodyHtml: m.body && m.body.contentType === "html" ? m.body.content : "",
            bodyText: m.body && m.body.contentType !== "html" ? m.body.content : "",
            attachments: (m.attachments || []).filter(function (a) { return !a.isInline; }).map(function (a) { return { name: a.name }; })
          };
          var r = ScamAnalyzer.analyze(email);
          if (r.verdict !== "safe") flagged.push({ msg: m, email: email, result: r });
        });
        if (seen < want && data["@odata.nextLink"]) return page(data["@odata.nextLink"]);
      });
    }
    page(url).then(function () {
      flagged.sort(function (a, b) { return b.result.score - a.result.score; });
      status("Checked " + seen + " emails. " + flagged.length + " look suspicious.");
      renderList();
    }).catch(function (e) { status("Scan failed: " + e.message); }).then(function () { $("scan").disabled = false; });
  }

  function renderList() {
    var box = $("list"); box.textContent = "";
    if (!flagged.length) { box.appendChild(el("div", "card", "Nothing suspicious found. Nice.")); return; }
    flagged.forEach(function (f, i) {
      var c = el("div", "card");
      var top = el("label");
      var cb = el("input"); cb.type = "checkbox"; cb.dataset.i = i; cb.checked = f.result.verdict === "scam";
      top.appendChild(cb);
      top.appendChild(el("b", null, " " + (f.msg.subject || "(no subject)")));
      c.appendChild(top);
      var v = el("div", "finding finding-" + (f.result.verdict === "scam" ? "danger" : "warn"));
      v.appendChild(el("div", "finding-title", f.result.label + " (" + f.result.score + "/100) — from " + (f.email.fromName ? f.email.fromName + " " : "") + "<" + f.email.fromAddress + ">"));
      var reasons = f.result.findings.filter(function (x) { return x.level === "danger" || x.level === "warn"; }).slice(0, 4).map(function (x) { return x.title; });
      v.appendChild(el("div", "finding-detail", reasons.join(" · ")));
      c.appendChild(v);
      box.appendChild(c);
    });
    $("actions").hidden = false;
  }

  function moveTicked(dest) {
    var boxes = Array.prototype.slice.call(document.querySelectorAll("#list input[type=checkbox]:checked"));
    if (!boxes.length) { status("Tick at least one email first."); return; }
    var ids = boxes.map(function (b) { return flagged[+b.dataset.i].msg.id; });
    var done = 0;
    status("Moving " + ids.length + "…");
    ids.reduce(function (p, id) {
      return p.then(function () {
        return graph("/me/messages/" + encodeURIComponent(id) + "/move", { method: "POST", body: JSON.stringify({ destinationId: dest }) })
          .then(function () { done++; });
      });
    }, Promise.resolve()).then(function () {
      var gone = {}; ids.forEach(function (id) { gone[id] = true; });
      flagged = flagged.filter(function (f) { return !gone[f.msg.id]; });
      renderList();
      status("Moved " + done + " email(s) to " + (dest === "junkemail" ? "Junk" : "Deleted Items") + ". You can move them back in Outlook if needed.");
    }).catch(function (e) { status("Moved " + done + ", then hit an error: " + e.message); });
  }

  document.addEventListener("DOMContentLoaded", function () {
    $("n").textContent = cfg.scanCount || 100;
    if (!cfg.clientId || /PASTE/.test(cfg.clientId)) {
      status("Setup isn't finished yet: the Microsoft app ID hasn't been added. See the install guide.");
      $("signin").disabled = true;
      return;
    }
    app = new window.msal.PublicClientApplication({
      auth: { clientId: cfg.clientId, authority: "https://login.microsoftonline.com/consumers", redirectUri: cfg.redirectUri },
      cache: { cacheLocation: "sessionStorage" }
    });
    app.initialize().then(function () { return app.handleRedirectPromise(); }).then(function (r) {
      var acc = (r && r.account) || app.getAllAccounts()[0];
      if (acc) signedIn(acc);
    });
    $("signin").addEventListener("click", function () {
      app.loginPopup({ scopes: SCOPES, prompt: "select_account" }).then(function (r) { signedIn(r.account); })
        .catch(function (e) { status("Sign-in didn't complete: " + e.message); });
    });
    $("signout").addEventListener("click", function () { app.logoutPopup({ account: account }).then(function () { location.reload(); }); });
    $("scan").addEventListener("click", scan);
    $("toJunk").addEventListener("click", function () { moveTicked("junkemail"); });
    $("toTrash").addEventListener("click", function () { moveTicked("deleteditems"); });
    $("all").addEventListener("change", function (e) {
      document.querySelectorAll("#list input[type=checkbox]").forEach(function (b) { b.checked = e.target.checked; });
    });
  });
})();
