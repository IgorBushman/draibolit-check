// GitHub Action entry: outputs, summary, failing on leaks and low score (checker stubbed).
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const checker = require('../src/checker');
const { main } = require('../run');

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'drai-action-'));
  const env = (extra) => ({ INPUT_URL: 'https://ex.com', GITHUB_STEP_SUMMARY: path.join(dir, 's.md'), GITHUB_OUTPUT: path.join(dir, 'o.txt'), ...extra });
  const quiet = { log() {}, error() {} };
  let dx = { score: 72, crit: ['No meta viewport'], warn: ['No description'], leaks: [] };
  checker.runCheck = async () => ({ desktop: { finalUrl: 'https://ex.com/' } });
  checker.diagnose = () => dx;

  assert.strictEqual(await main(env({}), quiet), 0);
  assert.ok(fs.readFileSync(path.join(dir, 'o.txt'), 'utf8').includes('score=72\ncritical=1'));
  assert.ok(fs.readFileSync(path.join(dir, 's.md'), 'utf8').includes('Dr. AIbolit checkup: 72/100'));
  assert.strictEqual(await main(env({ INPUT_MIN_SCORE: '80' }), quiet), 1, 'below min-score fails');

  dx = { score: 90, crit: [], warn: [], leaks: [{ kind: 'stripe_live', level: 'crit', masked: 'sk_live_…abcd' }] };
  assert.strictEqual(await main(env({}), quiet), 1, 'leak fails by default');
  assert.strictEqual(await main(env({ INPUT_FAIL_ON_LEAKS: 'false' }), quiet), 0);

  checker.runCheck = async () => ({ error: 'TIMEOUT' });
  assert.strictEqual(await main(env({}), quiet), 1);
  assert.strictEqual(await main({}, quiet), 1, 'url required');
  console.log('ACTION TESTS PASSED');
})().catch((e) => { console.error(e); process.exit(1); });
