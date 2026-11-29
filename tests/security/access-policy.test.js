const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');
const request = require('supertest');
const { seedDatabase } = require('../../seed');

const TEST_DB = path.join(os.tmpdir(), `meridian-access-${process.pid}.db`);
process.env.APP_DB = TEST_DB;
seedDatabase(TEST_DB);

const app = require('../../server');

const USERS = {
  staff_jdoe:   { username: 'jdoe',   password: 'password1' },
  staff_rsmith: { username: 'rsmith', password: 'letmein' },
  finance:      { username: 'achen',  password: 'Summer2026' },
  admin:        { username: 'admin',  password: 'admin' },
};

// [actor, method, path, expectedStatus, mustIncludeText, mustExcludeText, cweRef]
const ACCESS_MATRIX = [
  ['anon',         'get', '/claim/1',                302, null,                  'Dublin Coach',         'CWE-639 / WSTG-ATHZ-04'],
  ['staff_jdoe',   'get', '/claim/1',                200, 'Dublin Coach',        null,                   'CWE-639 / WSTG-ATHZ-04'],
  ['staff_jdoe',   'get', '/claim/5',                403, null,                  'Spare laptop charger', 'CWE-639 / WSTG-ATHZ-04'],
  ['staff_rsmith', 'get', '/claim/1',                403, null,                  'Dublin Coach',         'CWE-639 / WSTG-ATHZ-04'],
  ['finance',      'get', '/claim/1',                200, 'Dublin Coach',        null,                   'CWE-639 / WSTG-ATHZ-04'],
  ['admin',        'get', '/claim/1',                200, 'Dublin Coach',        null,                   'CWE-639 / WSTG-ATHZ-04'],
  ['anon',         'get', '/receipt?f=claim-1.txt',  302, null,                  'receipt for claim 1',  'CWE-639 / WSTG-ATHZ-04'],
  ['staff_jdoe',   'get', '/receipt?f=claim-1.txt',  200, 'receipt for claim 1', null,                   'CWE-639 / WSTG-ATHZ-04'],
  ['staff_jdoe',   'get', '/receipt?f=claim-5.txt',  403, null,                  'receipt for claim 5',  'CWE-639 / WSTG-ATHZ-04'],
  ['anon',         'get', '/admin/users',            302, null,                  'Ada Chen',             'CWE-862 / WSTG-ATHZ-02'],
  ['staff_jdoe',   'get', '/admin/users',            403, null,                  'Ada Chen',             'CWE-862 / WSTG-ATHZ-02'],
  ['finance',      'get', '/admin/users',            403, null,                  'Rob Smith',            'CWE-862 / WSTG-ATHZ-02'],
  ['admin',        'get', '/admin/users',            200, 'Ada Chen',            null,                   'CWE-862 / WSTG-ATHZ-02'],
  ['staff_jdoe',   'get', '/export?month=2026-09',   403, null,                  'Hotel Riu',            'CWE-862 / WSTG-ATHZ-02'],
  ['finance',      'get', '/export?month=2026-09',   200, 'Hotel Riu',           null,                   'CWE-862 / WSTG-ATHZ-02'],
  ['anon',         'get', '/debug/config',           404, null,                  'jwtSecret',            'CWE-489 / WSTG-CONF-05'],
];

async function agentFor(actor) {
  const agent = request.agent(app);
  if (actor !== 'anon') {
    await agent.post('/login').type('form').send(USERS[actor]);
  }
  return agent;
}

describe('Meridian Expenses Access-Control Policy Matrix', () => {
  for (const [actor, method, route, expectedStatus, mustInclude, mustExclude, ref] of ACCESS_MATRIX) {
    it(`[${ref}] ${actor} ${method.toUpperCase()} ${route} -> ${expectedStatus}`, async () => {
      const agent = await agentFor(actor);
      const res = await agent[method](route);
      assert.strictEqual(res.status, expectedStatus, `Expected HTTP ${expectedStatus} but got ${res.status}`);
      const bodyText = res.text || '';
      if (mustInclude) assert.ok(bodyText.includes(mustInclude), `Missing expected text: "${mustInclude}"`);
      if (mustExclude) assert.ok(!bodyText.includes(mustExclude), `Data leak: exposed "${mustExclude}"`);
    });
  }

  after(() => {
    try {
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- Owner: Enver, Temp OS test DB cleanup, Review: 2026-11-30
      fs.unlinkSync(TEST_DB);
    } catch { /* ignore Windows handle lock on exit */ }
  });
});