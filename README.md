# Thunderbird phishing filter

A Thunderbird add-on that checks each new email for phishing and moves anything suspicious into your Junk folder.

There are three parts:

- **The extension** (`extension/`) runs inside Thunderbird. When a new email arrives, it sends the email to the server and asks whether it's phishing. If the server says yes, the extension marks the email as junk and moves it to Junk.
- **The server** (`server.js`) does the actual checking. It splits the email into its parts, scans attachments with ClamAV and VirusTotal, and looks up the sender's IPs and the link domains with IPInfo and Spamhaus. It then gives all of that to Jev System One, which decides whether the email is `phishing` or `legitimate`.
- **The test script** (`test.js`) runs a set of labeled emails through our filter, SpamAssassin and a second AI filter, so you can see how they compare.

## Running the server

```sh
npm install
cp .env.example .env
npm start
```

Before you start it, open `.env` and fill in your API keys. Every request to Jev is printed with how long it took and what it cost, and is also saved to `jev-log.jsonl`, so you can keep an eye on usage.

## Installing the extension

In Thunderbird, go to **Tools -> Developer Tools -> Debug Add-ons**, click **Load Temporary Add-on**, and choose `extension/manifest.json`. Then open the add-on's options and enter your server's URL and API token.

## Running the tests

First put phishing and spam emails in `test-emails/spam/` and normal emails in `test-emails/ham/`. The `spam` and `ham` folders from the Enron-Spam dataset are a good place to start, and you can add participant emails too.

```sh
npm test              
npm test -- --send    
```

