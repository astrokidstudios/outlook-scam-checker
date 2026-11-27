const A = require("../analyzer.js");
const cases = [
 { name: "PayPal spoof w/ mismatched link", expect: "scam", email: {
   fromName: "PayPal Security", fromAddress: "service@paypa1-support.co", replyTo: ["help.desk22@gmail.com"],
   subject: "Urgent: your account has been suspended",
   headers: "Authentication-Results: spf=fail smtp.mailfrom=paypa1-support.co; dkim=none; dmarc=fail header.from=paypa1-support.co;compauth=fail\r\n",
   bodyHtml: '<p>We noticed unusual sign-in activity. Verify your account within 24 hours or it will be closed.</p><a href="http://193.22.1.4/login">https://www.paypal.com/signin</a>',
   attachments: [] } },
 { name: "Gift card boss scam from gmail", expect: "scam", email: {
   fromName: "David Miller CEO", fromAddress: "davidmiller.ceo@gmail.com", subject: "Are you available?",
   headers: "Authentication-Results: spf=pass smtp.mailfrom=gmail.com; dkim=pass header.d=gmail.com; dmarc=pass header.from=gmail.com\r\n",
   bodyText: "Are you available? I need a quick favour. I'm in a meeting and can't talk right now. Please buy 5 Apple gift cards and keep this confidential.", attachments: [] } },
 { name: "Fake invoice w/ html attachment", expect: "scam", email: {
   fromName: "Accounts", fromAddress: "billing@quick-invoices.top", subject: "Invoice overdue - final notice",
   headers: "Authentication-Results: spf=softfail; dkim=none; dmarc=none\r\n",
   bodyText: "Your invoice is overdue. See attached.", attachments: [{name: "Invoice_4471.pdf.html"}] } },
 { name: "Callback scam", expect: "scam", email: {
   fromName: "Geek Squad", fromAddress: "orders.renewal@outlook.com", subject: "Your subscription renewed $399.99",
   headers: "Authentication-Results: spf=pass; dkim=pass; dmarc=pass\r\n",
   bodyText: "Your Norton subscription renewed today for $399.99. If you did not authorize this, call us at +1 (808) 555-0199 to cancel and get a refund.", attachments: [] } },
 { name: "Real Amazon shipping", expect: "safe", email: {
   fromName: "Amazon.com", fromAddress: "shipment-tracking@amazon.com", subject: "Your package has shipped",
   headers: "Authentication-Results: spf=pass smtp.mailfrom=amazonses.com; dkim=pass header.d=amazon.com; dmarc=pass header.from=amazon.com\r\nReturn-Path: 0100@amazonses.com\r\n",
   bodyHtml: '<p>Your order has shipped.</p><a href="https://www.amazon.com/gp/your-orders">Track package</a>', attachments: [] } },
 { name: "Friend email", expect: "safe", email: {
   fromName: "Sam", fromAddress: "sam.jones@yahoo.com", subject: "dinner sat?",
   headers: "Authentication-Results: spf=pass; dkim=pass; dmarc=pass\r\n",
   bodyText: "hey, still on for dinner saturday? here's the place https://www.opentable.com/r/some-place", attachments: [] } },
 { name: "Newsletter", expect: "safe", email: {
   fromName: "The Verge", fromAddress: "newsletter@theverge.com", subject: "This week in tech",
   headers: "Authentication-Results: spf=pass; dkim=pass; dmarc=pass\r\nReturn-Path: bounce@mail.sendgrid.net\r\n",
   bodyHtml: '<a href="https://www.theverge.com/story">Read more</a> <a href="https://www.theverge.com/unsub">Unsubscribe</a>', attachments: [] } },
];
let fail = 0;
for (const c of cases) {
  const r = A.analyze(c.email);
  const ok = r.verdict === c.expect;
  if (!ok) fail++;
  console.log((ok ? "PASS" : "FAIL"), c.name, "->", r.verdict, r.score);
  if (!ok || process.argv[2] === "-v") r.findings.forEach(f => console.log("   ", f.level, f.points, f.title, "|", f.detail));
}
if (fail) process.exitCode = 1;
// extra lookalike unit checks
const L = A._internal.lookalike;
const lk = [["pineapplerecipes.com", false], ["paypal-secure-login.com", true], ["microsoftonline-verify.net", true], ["amaz0n.com", true],
  ["rnicrosoft.com", true], ["netfllx.com", true], ["mail.google.com", false], ["appleid-support.info", true], ["apple-id.support", true], ["chasebank-alerts.com", true], ["purchase.com", false]];
for (const [d, exp] of lk) { const got = !!L(d); console.log(got === exp ? "PASS" : "FAIL", "lookalike", d, got); if (got !== exp) process.exitCode = 1; }
