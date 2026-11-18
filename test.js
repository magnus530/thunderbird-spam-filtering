// Testing pipeline.
// Put emails in test-emails/spam/ and test-emails/ham/, then run:
//   node test.js          -> compare the filters and print a results table
//   node test.js --send   -> also send every email to the test inbox first

import fs from 'node:fs';
import { execSync } from 'node:child_process';
import nodemailer from 'nodemailer';

try { process.loadEnvFile(); } catch {}

const API_URL = process.env.API_URL || 'http://localhost:8787';
const AI_FILTER_MODEL = process.env.AI_FILTER_MODEL || 'anthropic/claude-haiku-5.5';

// ---------- Load the labeled emails ----------

const emails = [];
for (const folder of ['spam', 'ham']) {
  for (const file of fs.readdirSync('test-emails/' + folder)) {
    let raw = fs.readFileSync('test-emails/' + folder + '/' + file, 'latin1');
    // Enron files start with "Subject: ..." and have no other headers, so add some
    if (!raw.includes('From:')) {
      raw = raw.replace(/^Subject:.*\r?\n/, (subjectLine) => 'From: enron@example.com\n' + subjectLine + '\n');
    }
    emails.push({ file: file, label: folder === 'spam' ? 'phishing' : 'legitimate', raw: raw });
  }
}
console.log('Loaded ' + emails.length + ' emails');

// ---------- Send them to the test inbox ----------

if (process.argv.includes('--send')) {
  const mailer = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 587),
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
  });
  for (const email of emails) {
    await mailer.sendMail({
      envelope: { from: process.env.SMTP_USER, to: process.env.TEST_INBOX },
      raw: email.raw,
    });
    console.log('Sent ' + email.file);
  }
}

// ---------- The three filters ----------

async function ourFilter(raw) {
  const res = await fetch(API_URL + '/classify', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + process.env.API_TOKEN },
    body: raw,
  });
  const data = await res.json();
  return { label: data.label, cost: data.cost };
}

async function spamAssassin(raw) {
  // spamc -c exits with 1 for spam and 0 for ham
  try {
    execSync('spamc -c -x', { input: raw });
    return { label: 'legitimate', cost: 0 };
  } catch (err) {
    if (err.status === 1) return { label: 'phishing', cost: 0 };
    throw err;
  }
}

async function aiFilter(raw) {
  const res = await fetch('https://openrouter.ai/api/v1/chat/completions', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + process.env.OPENROUTER_API_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model: AI_FILTER_MODEL,
      messages: [
        { role: 'system', content: 'Is this email phishing or spam? Answer with one word: "phishing" or "legitimate".' },
        { role: 'user', content: raw.slice(0, 30000) },
      ],
    }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error('OpenRouter: ' + (data.error ? data.error.message : 'HTTP ' + res.status));
  const answer = data.choices[0].message.content.toLowerCase();
  return { label: answer.includes('phishing') ? 'phishing' : 'legitimate', cost: data.usage.cost };
}

const filters = { 'Jev (our API)': ourFilter, SpamAssassin: spamAssassin, 'AI filter': aiFilter };

// ---------- Run every email through every filter ----------

const table = [
  '| Filter | Accuracy | False positives | False negatives | Errors | Avg time (ms) | Cost per 1,000 emails ($) |',
  '|---|---|---|---|---|---|---|',
];
const details = ['filter,file,expected,got,time_ms,cost,error'];

for (const name in filters) {
  let correct = 0, falsePositives = 0, falseNegatives = 0, errors = 0, totalTime = 0, totalCost = 0;

  for (const email of emails) {
    const start = Date.now();
    try {
      const result = await filters[name](email.raw);
      const time = Date.now() - start;
      totalTime += time;
      totalCost += result.cost || 0;
      if (result.label === email.label) correct++;
      else if (result.label === 'phishing') falsePositives++;
      else falseNegatives++;
      details.push(`${name},${email.file},${email.label},${result.label},${time},${result.cost ?? ''},`);
    } catch (err) {
      errors++;
      console.error(name + ' failed on ' + email.file + ': ' + err.message);
      details.push(`${name},${email.file},${email.label},,,,"${err.message.replace(/"/g, "'")}"`);
    }
  }

  const done = emails.length - errors;
  const accuracy = ((correct / emails.length) * 100).toFixed(1) + '%';
  const avgTime = done ? Math.round(totalTime / done) : '-';
  const costPer1000 = done ? ((totalCost / done) * 1000).toFixed(2) : '-';
  const row = `| ${name} | ${accuracy} | ${falsePositives} | ${falseNegatives} | ${errors} | ${avgTime} | ${costPer1000} |`;
  table.push(row);
  console.log(name + ' done');
}

// ---------- Save the results ----------

const stamp = new Date().toISOString().slice(0, 16).replace(':', '-');
fs.mkdirSync('results', { recursive: true });
fs.writeFileSync(`results/${stamp}-summary.md`, `Tested ${emails.length} emails on ${new Date().toString()}\n\n${table.join('\n')}\n`);
fs.writeFileSync(`results/${stamp}-details.csv`, details.join('\n') + '\n');

console.log('\n' + table.join('\n'));
console.log(`\nSaved results/${stamp}-summary.md and results/${stamp}-details.csv`);
