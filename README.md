# Thunderbird phishing filter

- `extension/`: Thunderbird extension. Sends each new email to the server and moves phishing to Junk.
- `server.js`: API server. Splits the email into parts, scans it with ClamAV, VirusTotal, IPInfo and Spamhaus, and asks Jev System One for `phishing` or `legitimate`.
- `test.js`: compares our filter with SpamAssassin and another AI filter.

## Run the server

```sh
npm install
cp .env.example .env   # fill in the keys
npm start
```

Every Jev request's time and cost is printed and saved to `jev-log.jsonl`.

## Install the extension

In Thunderbird, go to Tools → Developer Tools → Debug Add-ons → Load Temporary Add-on and pick `extension/manifest.json`. Then set the API URL and token in the add-on's options.

## Run the tests

Put emails in `test-emails/spam/` and `test-emails/ham/`. For example, copy in the Enron-Spam `spam` and `ham` folders, plus participant emails.

```sh
npm test              # print the results table
npm test -- --send    # also send every email to TEST_INBOX first
```

SpamAssassin must be running (`spamd`) for its row to work.
