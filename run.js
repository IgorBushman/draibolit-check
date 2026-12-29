// GitHub Action entry: runs the Dr. AIbolit checkup on a URL, writes a job summary and sets outputs.
const fs = require('node:fs');
const checker = require('./src/checker');

const BOT = 'https://t.me/draibolit_bot?start=en-gh_market';

// Text from the checked site must not become a workflow command or markup.
const escapeCommandData = (x) => String(x).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const sanitizeMdLine = (x) => String(x).replace(/[\r\n\u2028\u2029]+/g, ' ').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const mdCode = (x) => `\`${String(x).replace(/[\r\n\u2028\u2029]+/g, ' ').replace(/`/g, "'")}\``;

// A typo in the settings must fail loudly: "min-score: 8O" used to switch the check off.
function parseInputs(env) {
  const score = String(env.INPUT_MIN_SCORE ?? '').trim() || '0';
  const leaks = String(env.INPUT_FAIL_ON_LEAKS ?? '').trim().toLowerCase() || 'true';
  if (!/^\d+(\.\d+)?$/.test(score) || Number(score) > 100) throw new Error(`Input "min-score" must be a number from 0 to 100, got "${score}"`);
  if (!['true', 'false'].includes(leaks)) throw new Error(`Input "fail-on-leaks" must be true or false, got "${leaks}"`);
  return { minScore: Number(score), failOnLeaks: leaks === 'true' };
}

function summaryMd(url, dx) {
  const icon = dx.score >= 80 ? '🟢' : dx.score >= 50 ? '🟡' : '🔴';
  const lines = [`## ${icon} Dr. AIbolit checkup: ${dx.score}/100`, '', `Checked: ${mdCode(url)}`, ''];
  if (dx.crit.length) lines.push('### ❌ Critical', ...dx.crit.map((x) => `- ${sanitizeMdLine(x)}`), '');
  if (dx.warn.length) lines.push('### ⚠️ Worth fixing', ...dx.warn.map((x) => `- ${sanitizeMdLine(x)}`), '');
  if (dx.leaks && dx.leaks.length) lines.push('### 🔑 Keys found in served JavaScript (masked)', ...dx.leaks.map((x) => `- ${sanitizeMdLine(x.kind)}: ${mdCode(x.masked)} (${sanitizeMdLine(x.level)})`), '');
  if (!dx.crit.length && !dx.warn.length) lines.push('No issues found. 🎉', '');
  lines.push(`Fix guides: https://draibolit.vercel.app/guides · Free scan in Telegram: ${BOT}`);
  return lines.join('\n');
}

async function main(env = process.env, out = console) {
  const url = String(env.INPUT_URL || '').trim();
  const fail = (message) => { out.error(`::error::${escapeCommandData(message)}`); return 1; };
  if (!url) return fail('Input "url" is required');
  let inputs;
  try { inputs = parseInputs(env); } catch (e) { return fail(e.message); }
  const { minScore, failOnLeaks } = inputs;
  let result;
  try {
    result = await checker.runCheck(url);
  } catch (e) {
    return fail(`Could not check ${url}: ${e.message}`);
  }
  if (result.error) return fail(`Could not open ${url}: ${result.error}`);
  const dx = checker.diagnose(result, 'en');
  const md = summaryMd(result.desktop.finalUrl, dx);
  out.log(md);
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, md + '\n');
  if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, `score=${dx.score}\ncritical=${dx.crit.length}\n`);
  const secrets = (dx.leaks || []).filter((x) => x.level === 'crit');
  if (failOnLeaks && secrets.length) return fail(`Secret keys found in served JavaScript: ${secrets.map((x) => x.kind).join(', ')}. Rotate them and move the calls to the server.`);
  if (dx.score < minScore) return fail(`Health score ${dx.score} is below min-score ${minScore}`);
  return 0;
}

if (require.main === module) main().then((code) => process.exit(code));
module.exports = { main, summaryMd, escapeCommandData, sanitizeMdLine, parseInputs };
