const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');
const Database = require('better-sqlite3');
const request = require('supertest');
const { seedDatabase } = require('../../seed');

const TEST_DB = path.join(os.tmpdir(), `meridian-logic-${process.pid}.db`);
process.env.APP_DB = TEST_DB;
seedDatabase(TEST_DB);

const app = require('../../server');

function countClaims() {
  const checkDb = new Database(TEST_DB, { readonly: true });
  const row = checkDb.prepare('SELECT COUNT(*) AS cnt FROM claims').get();
  checkDb.close();
  return row.cnt;
}

function getUserRecord(username) {
  const checkDb = new Database(TEST_DB, { readonly: true });
  const row = checkDb.prepare('SELECT name, role FROM users WHERE username = ?').get(username);
  checkDb.close();
  return row;
}

describe('Meridian Expenses Business-Logic and Field-Authorization Suite', () => {
  it('[CWE-862 / WSTG-ATHZ-02] rejects unauthenticated claim submission', async () => {
    const before = countClaims();
    const res = await request(app).post('/claim/new').type('form')
      .send({ merchant: 'Taxi', amount: '25.00', note: 'Transfer' });
    assert.strictEqual(res.status, 302);
    assert.strictEqual(countClaims(), before, 'Unauthenticated request inserted a claim');
  });

  for (const badAmount of ['-150.00', '0', 'NaN', '25000.00']) {
    it(`[CWE-840 / WSTG-BUSL-01] rejects invalid expense amount (${badAmount})`, async () => {
      const before = countClaims();
      const agent = request.agent(app);
      await agent.post('/login').type('form').send({ username: 'jdoe', password: 'password1' });
      const res = await agent.post('/claim/new').type('form')
        .send({ merchant: 'Office Supplies', amount: badAmount, note: 'Boundary test' });
      assert.strictEqual(res.status, 400, `Expected HTTP 400 for amount=${badAmount}, got ${res.status}`);
      assert.strictEqual(countClaims(), before, `Out-of-policy amount ${badAmount} saved in SQLite`);
    });
  }

  it('[CWE-840 / WSTG-BUSL-01] accepts a valid positive expense claim within policy', async () => {
    const before = countClaims();
    const agent = request.agent(app);
    await agent.post('/login').type('form').send({ username: 'jdoe', password: 'password1' });
    const res = await agent.post('/claim/new').type('form')
      .send({ merchant: 'Irish Rail', amount: '42.50', note: 'Cork client visit' });
    assert.strictEqual(res.status, 302);
    assert.strictEqual(countClaims(), before + 1);
  });

  it('[CWE-915 / WSTG-ATHZ-04] blocks role=admin mass assignment on POST /profile', async () => {
    const agent = request.agent(app);
    await agent.post('/login').type('form').send({ username: 'jdoe', password: 'password1' });
    await agent.post('/profile').type('form').send({ name: 'Jane Doe Updated', role: 'admin' });
    const updated = getUserRecord('jdoe');
    assert.strictEqual(updated.role, 'staff', `Mass assignment escalated jdoe to "${updated.role}"`);
    assert.strictEqual(updated.name, 'Jane Doe Updated');
  });

  after(() => {
    try {
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- Owner: Enver, Temp OS test DB cleanup, Review: 2026-11-29
      fs.unlinkSync(TEST_DB);
    } catch { /* ignore Windows handle lock on exit */ }
  });
});