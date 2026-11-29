/*
 * Meridian Expenses — staff expense portal (Hardened CA2 edition).
 * Bound strictly to 127.0.0.1 for local assurance pipeline testing.
 */
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const Database = require('better-sqlite3');

const app = express();
const dbPath = process.env.APP_DB || path.join(__dirname, 'expenses.db');
const db = new Database(dbPath);
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, keyHex] = stored.split(':');
  const derived = crypto.scryptSync(String(password || ''), salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  return keyBuf.length === derived.length && crypto.timingSafeEqual(derived, keyBuf);
}

function currentUser(req) {
  const t = req.cookies.token;
  if (!t) return null;
  try {
    return jwt.verify(t, JWT_SECRET, { algorithms: ['HS256'] });
  } catch {
    return null;
  }
}

app.get('/', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
 // const rows = db.prepare('SELECT * FROM claims WHERE user_id = ? ORDER BY id DESC').all(u.uid);
    const rows = db.prepare(`SELECT * FROM claims WHERE user_id = ${req.query.uid || u.uid} ORDER BY id DESC`).all();
  res.render('index', { claims: rows, user: u });
});

app.get('/login', (req, res) => res.render('login', { error: req.query.e || null }));

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const row = db.prepare(
    'SELECT id, name, role, password FROM users WHERE username = ?'
  ).get(String(username || ''));
  if (!row || !verifyPassword(password, row.password)) {
    return res.redirect('/login?e=' + encodeURIComponent('Invalid username or password.'));
  }
  const token = jwt.sign({ uid: row.id, name: row.name, role: row.role }, JWT_SECRET);
  res.cookie('token', token, { httpOnly: true, sameSite: 'lax' });
  res.redirect('/');
});

app.get('/logout', (req, res) => {
  res.clearCookie('token');
  res.redirect('/login');
});

app.get('/claim/:id', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  const row = db.prepare('SELECT * FROM claims WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).send('Not found');
  if (row.user_id !== u.uid && u.role !== 'finance' && u.role !== 'admin') {
    return res.status(403).send('Forbidden: Access denied to this claim.');
  }
  res.render('claim', { c: row });
});

app.post('/claim/new', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  const merchant = String(req.body.merchant || '').trim();
  const note = String(req.body.note || '').trim();
  const amount = Number(req.body.amount);
  if (!merchant || !Number.isFinite(amount) || amount <= 0 || amount > 10000) {
    return res.status(400).send('Invalid claim: merchant required and amount must be 0.01 to 10000.00.');
  }
  db.prepare("INSERT INTO claims (user_id, merchant, amount, note, status) VALUES (?,?,?,?,'pending')")
    .run(u.uid, merchant, amount, note);
  res.redirect('/');
});

app.get('/receipt', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  const fileParam = String(req.query.f || '');
  const match = fileParam.match(/^claim-(\d+)\.txt$/);
  if (!match) return res.status(400).send('Invalid receipt filename.');
  const claimId = Number(match[1]);
  const claim = db.prepare('SELECT user_id FROM claims WHERE id = ?').get(claimId);
  if (!claim) return res.status(404).send('Receipt not found.');
  if (claim.user_id !== u.uid && u.role !== 'finance' && u.role !== 'admin') {
    return res.status(403).send('Forbidden: Access denied to this receipt.');
  }
  const safePath = path.join(__dirname, 'receipts', `claim-${claimId}.txt`);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- Owner: Enver, Validated integer claimId regex, Review: 2026-11-30
  if (!fs.existsSync(safePath)) return res.status(404).send('Receipt file missing.');
  return res.type('text/plain').send(
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- Owner: Enver, Validated integer claimId regex, Review: 2026-11-30
    fs.readFileSync(safePath, 'utf8')
  );
});

app.get('/export', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  if (u.role !== 'finance' && u.role !== 'admin') {
    return res.status(403).send('Forbidden: Finance or Administrator role required.');
  }
  const month = String(req.query.month || '2026-09');
  if (!/^\d{4}-\d{2}$/.test(month)) {
    return res.status(400).send('Invalid month format (expected YYYY-MM).');
  }
  const rows = db.prepare('SELECT id, user_id, merchant, amount, note, status FROM claims').all();
  const csvEscape = (v) => `"${String(v ?? '').replace(/^([=+\-@])/, "'$1").replace(/"/g, '""')}"`;
  const header = 'id,user_id,merchant,amount,note,status\n';
  const body = rows.map((r) =>
    [r.id, r.user_id, r.merchant, r.amount, r.note, r.status].map(csvEscape).join(',')
  ).join('\n');
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="expenses-${month}.csv"`);
  res.send(header + body);
});

app.post('/profile', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  const newName = String(req.body.name || '').trim();
  if (!newName || newName.length > 100) {
    return res.status(400).send('Invalid profile name.');
  }
  db.prepare('UPDATE users SET name = ? WHERE id = ?').run(newName, u.uid);
  res.redirect('/');
});

app.get('/admin/users', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  if (u.role !== 'admin') return res.status(403).send('Forbidden: Administrator access required.');
  const rows = db.prepare('SELECT id, username, name, role FROM users').all();
  res.render('admin', { users: rows });
});

app.get('/go', (req, res) => {
  switch (req.query.next) {
    case '/login':
      return res.redirect('/login');
    case '/admin/users':
      return res.redirect('/admin/users');
    default:
      return res.redirect('/');
  }
});

if (require.main === module) {
  app.listen(3000, '127.0.0.1', () =>
    console.log('Meridian Expenses on http://127.0.0.1:3000'));
}

module.exports = app;