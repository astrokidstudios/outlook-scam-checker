(function () {
  "use strict";
  function $(id) { return document.getElementById(id); }
  function check() {
    var raw = $("raw").value;
    if (!raw.trim()) { $("status").textContent = "Paste an email first."; return; }
    var email = EmlParser.parseEml(raw);
    if (!email.fromAddress) $("status").textContent = "I couldn't find a From: line. Make sure you copied the original text with the headers, not just the message.";
    else $("status").textContent = "From: " + (email.fromName ? email.fromName + " " : "") + "<" + email.fromAddress + ">   Subject: " + email.subject;
    ScamUI.render($("result"), ScamAnalyzer.analyze(email));
  }
  document.addEventListener("DOMContentLoaded", function () {
    $("go").addEventListener("click", check);
    $("clear").addEventListener("click", function () { $("raw").value = ""; $("result").textContent = ""; $("status").textContent = ""; });
    var ta = $("raw");
    ta.addEventListener("dragover", function (e) { e.preventDefault(); });
    ta.addEventListener("drop", function (e) {
      e.preventDefault();
      var f = e.dataTransfer.files && e.dataTransfer.files[0];
      if (!f) return;
      if (f.size > 25 * 1024 * 1024) { $("status").textContent = "That file is too big."; return; }
      f.text().then(function (t) { ta.value = t; check(); });
    });
  });
})();
