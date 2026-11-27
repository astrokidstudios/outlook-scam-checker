/* Outlook side panel. Reads the open email (permission: ReadItem only), analyses it locally.
   connect-src 'none' in the page's security policy means it physically cannot send data anywhere. */
(function () {
  "use strict";

  function $(id) { return document.getElementById(id); }

  function getBody(item) {
    return new Promise(function (resolve) {
      item.body.getAsync(Office.CoercionType.Html, function (r) {
        if (r.status === Office.AsyncResultStatus.Succeeded) return resolve({ html: r.value, text: "" });
        item.body.getAsync(Office.CoercionType.Text, function (r2) {
          resolve({ html: "", text: r2.status === Office.AsyncResultStatus.Succeeded ? r2.value : "" });
        });
      });
    });
  }

  function getHeaders(item) {
    return new Promise(function (resolve) {
      var ok = Office.context.requirements && Office.context.requirements.isSetSupported("Mailbox", "1.8");
      if (!ok || !item.getAllInternetHeadersAsync) return resolve("");
      item.getAllInternetHeadersAsync(function (r) {
        resolve(r.status === Office.AsyncResultStatus.Succeeded ? r.value : "");
      });
    });
  }

  // A Gmail/Yahoo email forwarded "as attachment" to the Microsoft mailbox: check the original inside.
  function attachedEmails(item) {
    return (item.attachments || []).filter(function (a) {
      return a.attachmentType === "item" || /\.eml$/i.test(a.name || "");
    });
  }

  function readAttachedEmail(item, att) {
    return new Promise(function (resolve, reject) {
      if (!item.getAttachmentContentAsync) return reject(new Error("This Outlook version can't read attached emails."));
      item.getAttachmentContentAsync(att.id, function (r) {
        if (r.status !== Office.AsyncResultStatus.Succeeded) return reject(new Error(r.error && r.error.message));
        var c = r.value, raw = c.content;
        if (c.format === Office.MailboxEnums.AttachmentContentFormat.Base64) {
          var bin = atob(raw), bytes = new Uint8Array(bin.length);
          for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
          raw = new TextDecoder("utf-8").decode(bytes);
        }
        resolve(EmlParser.parseEml(raw));
      });
    });
  }

  function showResult(email, intro) {
    var result = ScamAnalyzer.analyze(email);
    $("status").textContent = intro || "";
    ScamUI.render($("result"), result);
    $("recheck").hidden = false;
  }

  function run() {
    var item = Office.context.mailbox.item;
    $("status").textContent = "Checking this email…";
    $("result").textContent = "";
    if (!item || !item.from) { $("status").textContent = "Open an email first, then click Check for scams."; return; }
    var forwarded = attachedEmails(item);
    if (forwarded.length) {
      readAttachedEmail(item, forwarded[0]).then(function (email) {
        showResult(email, "Checked the attached original email from " + (email.fromAddress || "unknown sender") + (forwarded.length > 1 ? " (first of " + forwarded.length + " attached)." : "."));
      }).catch(function (e) {
        $("status").textContent = "Couldn't read the attached email (" + (e && e.message ? e.message : e) + "). Try Outlook on the web or the desktop app.";
      });
      return;
    }
    Promise.all([getBody(item), getHeaders(item)]).then(function (res) {
      var email = {
        fromName: item.from.displayName,
        fromAddress: item.from.emailAddress,
        subject: item.subject,
        bodyHtml: res[0].html,
        bodyText: res[0].text,
        headers: res[1],
        attachments: (item.attachments || []).filter(function (a) { return !a.isInline; }).map(function (a) { return { name: a.name }; })
      };
      showResult(email, "");
    }).catch(function (e) {
      $("status").textContent = "Sorry, something went wrong reading this email: " + (e && e.message ? e.message : e);
    });
  }

  function whenDomReady(f) {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", f); else f();
  }

  Office.onReady(function () { whenDomReady(start); });

  function start() {
    $("recheck").addEventListener("click", run);
    run();
    // Re-check automatically when you switch emails with the panel pinned.
    if (Office.context.mailbox.addHandlerAsync && Office.EventType.ItemChanged) {
      Office.context.mailbox.addHandlerAsync(Office.EventType.ItemChanged, run);
    }
  }
})();
