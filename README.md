# Scam Checker

Josh's personal tool for checking emails for scams, phishing and spoofing. It has four parts:

| Part | Works on | What it does |
|---|---|---|
| **Outlook button** ("Check for scams") | Microsoft account in Outlook on Windows, Mac, web and phone | Checks the email you have open |
| **Forwarded emails** | Gmail and Yahoo emails, from inside Outlook | Forward the email **as an attachment** to your Microsoft address, open it, click the button |
| **Paste and Check page** (`check.html`) | Any email from any account | Paste the "Show original" text and it checks it in your browser |
| **Inbox Sweep** (`sweep.html`) | Microsoft inbox | Lists suspicious emails from your inbox. Tick them, then move them to Junk or Deleted Items |
| **Gmail labeler** (`gmail/ScamLabeler.gs`) | Gmail | Adds a "⚠ Possible scam" label every 30 minutes |

## Safety design

- **It never opens links or attachments.** Links are only read as text. Attachments are only checked by their file name.
- **Nothing goes to a third party.** Every check runs on your own device, or inside your own Google account for the Gmail labeler. The button and the paste page block all outgoing connections in their security settings (`connect-src 'none'`). The sweep page can only talk to Microsoft's sign-in and mail servers.
- **It asks for as little permission as it can.** The Outlook button uses `ReadItem`, which only reads the email that's open. The sweep needs `Mail.ReadWrite` so it can move emails. It never deletes anything permanently.
- No AI and no paid services.

## What it checks

- Whether the sender passed SPF/DKIM/DMARC (the email's proof of where it came from)
- Whether replies go to a different address than the sender
- A display name that pretends to be a brand or shows a fake address
- Look-alike domains, such as paypa1.com, rnicrosoft.com, amazon-security-login.com, or punycode tricks
- Link text that says one site while the link goes to another, raw IP links, shorteners, risky domain endings
- Risky attachment types and double extensions, such as `invoice.pdf.exe`
- Pressure tactics: urgency, threats, gift cards, crypto, changed bank details, requests for passwords or codes, prizes, secrecy and "boss needs a favour" messages, and "call this number" callback scams

It's a helper, not a guarantee. When in doubt, contact the company or person using details you already have.

---

## Install guide (simple steps)

### 1. Outlook button (do this once, on a computer)
1. Go to **outlook.com** in a web browser and sign in to your Microsoft account.
2. Open this link: **https://aka.ms/olksideload**. It opens the Add-ins window.
3. Click **My add-ins**, scroll to **Custom add-ins**, then click **Add a custom add-in** > **Add from URL**.
4. Paste: `https://astrokidstudios.github.io/outlook-scam-checker/manifest.xml` and click **OK**, then **Install**.
5. Done. Open any email and look for **Check for scams** in the toolbar or under the **Apps** button. It shows up in the Outlook app on Windows, Mac and your phone too. On the phone, open an email, tap **⋯**, then tap Scam Checker.

### 2. Checking Gmail or Yahoo emails inside Outlook
Microsoft doesn't allow add-ins to run on Gmail or Yahoo accounts. Instead:
1. Select the suspicious email > **⋯** > **Forward as attachment**. Send it to your own Microsoft address.
2. Open that forwarded email in your Microsoft inbox and click **Check for scams**. It checks the original email inside.

Or use the Paste and Check page: `https://astrokidstudios.github.io/outlook-scam-checker/check.html`

### 3. Gmail labeler
1. Go to **script.google.com** and sign in with your Gmail account. Click **New project**.
2. Delete what's in the editor and paste the entire contents of `gmail/ScamLabeler.gs`. Click **Save** 💾.
3. In the function menu at the top, choose **setup**, then click **Run**.
4. Google asks for permission. Because this is your own private script, Google shows "Google hasn't verified this app". Click **Advanced** > **Go to (project name)** > **Allow**.
   ⚠️ Only do this for a script **you pasted in yourself**. If an email or a stranger ever asks you to approve an "unverified app", it's a scam.
5. Done. Check the **⚠ Possible scam** label in Gmail, select all, and delete. To stop it, choose **stop** in the menu and click **Run**.

### 4. Inbox Sweep (Microsoft) — one-time app registration
Microsoft requires a free app registration before a page can read your inbox.
1. Go to **https://entra.microsoft.com** and sign in with your Microsoft account. If it asks you to create a free Azure account first, do that. It may ask for a card to confirm your identity, but this doesn't cost anything.
2. Go to **App registrations** > **New registration**.
   - Name: `Scam Sweep`
   - Supported account types: **Personal Microsoft accounts only**
   - Redirect URI: choose **Single-page application (SPA)** and enter `https://astrokidstudios.github.io/outlook-scam-checker/sweep.html`
   - Click **Register**.
3. Go to **API permissions** > **Add a permission** > **Microsoft Graph** > **Delegated** > tick **Mail.ReadWrite** > **Add**.
4. Copy the **Application (client) ID** from the Overview page and send it to Claude. It isn't a secret. Claude puts it in `config.js`.
5. Then open `https://astrokidstudios.github.io/outlook-scam-checker/sweep.html`, sign in, and click **Scan**.

## Files
- `manifest.xml`: tells Outlook about the button
- `taskpane.html/js`: the Outlook side panel
- `analyzer.js`: all the checking rules (shared by every part)
- `eml.js`: reads raw / forwarded emails
- `check.html/js`: the Paste and Check page
- `sweep.html/js`, `config.js`: the Microsoft inbox sweep
- `gmail/ScamLabeler.gs`: the Gmail labeler
- `vendor/msal-browser-3.27.0.min.js`: Microsoft's official sign-in library (v3.27.0, copied here instead of loaded from a CDN)
- `tests/`: run `node tests/run.js` and `node tests/eml-test.js`
