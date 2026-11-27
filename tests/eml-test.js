const {parseEml} = require("../eml.js"); const A = require("../analyzer.js");
const b64 = Buffer.from('<p>Your Netflix payment failed. Update your payment details within 24 hours.</p><a href="https://netfl1x-billing.xyz/u">https://www.netflix.com/account</a>').toString("base64");
const raw = `Delivered-To: josh@gmail.com
Received: from mx.example
ARC-Authentication-Results: i=1; mx.google.com;
       dkim=fail header.i=@netfl1x-billing.xyz;
       spf=softfail smtp.mailfrom=netfl1x-billing.xyz;
       dmarc=fail (p=NONE) header.from=netfl1x-billing.xyz
From: =?UTF-8?B?TmV0ZmxpeA==?= <info@netfl1x-billing.xyz>
Reply-To: support.nflx@outlook.com
Subject: =?utf-8?Q?Payment_failed_=E2=80=93_action_required?=
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="XYZ"

--XYZ
Content-Type: text/html; charset=utf-8
Content-Transfer-Encoding: base64

${b64}
--XYZ
Content-Type: application/octet-stream; name="statement.pdf.exe"
Content-Disposition: attachment; filename="statement.pdf.exe"
Content-Transfer-Encoding: base64

AAAA
--XYZ--
`;
const e = parseEml(raw);
console.log(e.fromName, e.fromAddress, "|", e.subject, "|", e.replyTo, e.attachments, e.bodyHtml.slice(0,40));
const r = A.analyze(e); console.log(r.verdict, r.score); r.findings.forEach(f=>console.log("  ",f.level,f.title));
if (r.verdict !== "scam" || e.fromName !== "Netflix" || e.attachments.length !== 1) process.exitCode = 1;
