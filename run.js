// GitHub Action entry: runs the Dr. AIbolit checkup on a URL, writes a job summary and sets outputs.
const fs = require('node:fs');
const checker = require('./src/checker');

const BOT = 'https://t.me/draibolit_bot?start=en-gh_market';

function summaryMd(url, dx) {
  const icon = dx.score >= 80 ? '🟢' : dx.score >= 50 ? '🟡' : '🔴';
  const lines = [`## ${icon} Dr. AIbolit checkup: ${dx.score}/100`, '', `Checked: ${url}`, ''];
  if (dx.crit.length) lines.push('### ❌ Critical', ...dx.crit.map((x) => `- ${x}`), '');
  if (dx.warn.length) lines.push('### ⚠️ Worth fixing', ...dx.warn.map((x) => `- ${x}`), '');
  if (dx.leaks && dx.leaks.length) lines.push('### 🔑 Keys found in served JavaScript (masked)', ...dx.leaks.map((x) => `- ${x.kind}: \`${x.masked}\` (${x.level})`), '');
  if (!dx.crit.length && !dx.warn.length) lines.push('No issues found. 🎉', '');
  lines.push(`Fix guides: https://draibolit.vercel.app/guides · Free scan in Telegram: ${BOT}`);
  return lines.join('\n');
}

async function main(env = process.env, out = console) {
  const url = String(env.INPUT_URL || '').trim();
  const minScore = Number(env.INPUT_MIN_SCORE || 0);
  const failOnLeaks = String(env.INPUT_FAIL_ON_LEAKS || 'true') !== 'false';
  if (!url) { out.error('::error::Input "url" is required'); return 1; }
  let result;
  try {
    result = await checker.runCheck(url);
  } catch (e) {
    out.error(`::error::Could not check ${url}: ${e.message}`);
    return 1;
  }
  if (result.error) { out.error(`::error::Could not open ${url}: ${result.error}`); return 1; }
  const dx = checker.diagnose(result, 'en');
  const md = summaryMd(result.desktop.finalUrl, dx);
  out.log(md);
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, md + '\n');
  if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, `score=${dx.score}\ncritical=${dx.crit.length}\n`);
  const secrets = (dx.leaks || []).filter((x) => x.level === 'crit');
  if (failOnLeaks && secrets.length) { out.error(`::error::Secret keys found in served JavaScript: ${secrets.map((x) => x.kind).join(', ')}. Rotate them and move the calls to the server.`); return 1; }
  if (dx.score < minScore) { out.error(`::error::Health score ${dx.score} is below min-score ${minScore}`); return 1; }
  return 0;
}

if (require.main === module) main().then((code) => process.exit(code));
module.exports = { main, summaryMd };
