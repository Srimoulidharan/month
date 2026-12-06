const express = require('express'), Database = require('better-sqlite3'), crypto = require('crypto'), path = require('path'), fs = require('fs');

const PORT = process.env.PORT || 3000;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data', 'monthwise.db');
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE, name TEXT NOT NULL DEFAULT '',
  pw_hash TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS reset_tokens(
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL);
-- One row per user per month; money is stored in paise (integers) to avoid rounding drift.
CREATE TABLE IF NOT EXISTS months(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, ym TEXT NOT NULL CHECK(ym GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]'),
  salary INTEGER NOT NULL CHECK(salary > 0), rent INTEGER NOT NULL CHECK(rent >= 0 AND rent <= salary),
  saved INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY(user_id, ym));
CREATE TABLE IF NOT EXISTS month_categories(
  user_id INTEGER NOT NULL, ym TEXT NOT NULL, category TEXT NOT NULL, percent REAL NOT NULL, allocated INTEGER,
  PRIMARY KEY(user_id, ym, category), FOREIGN KEY(user_id, ym) REFERENCES months(user_id, ym) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS expenses(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount > 0), category TEXT NOT NULL, date TEXT NOT NULL,
  pay TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE INDEX IF NOT EXISTS idx_exp_user_date ON expenses(user_id, date);
`);
db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now());

const CATS = ['PG Rent', 'Food', 'Travel', 'Medical', 'Mobile & Bills', 'Shopping & Personal', 'Miscellaneous', 'Savings'];
const OTH = CATS.slice(1), SPEND = CATS.slice(0, 7), PAY = ['UPI', 'Cash', 'Debit Card', 'Credit Card', 'Net Banking'];
const YM = /^\d{4}-(0[1-9]|1[0-2])$/, MAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const pwOk = p => typeof p === 'string' && p.length >= 8 && p.length <= 128 && /[a-z]/.test(p) && /[A-Z]/.test(p) && /\d/.test(p);
const PWMSG = 'Password needs 8+ characters with an uppercase letter, a lowercase letter and a number.';

/* ---------- security helpers ---------- */
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
function hashPw(pw) { const salt = crypto.randomBytes(16); return salt.toString('hex') + ':' + crypto.scryptSync(pw, salt, 64).toString('hex') }
function checkPw(pw, stored) {
  const [s, h] = stored.split(':'); const a = crypto.scryptSync(pw, Buffer.from(s, 'hex'), 64), b = Buffer.from(h, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const DUMMY = hashPw('not-a-real-password'); // keeps login timing similar for unknown emails
const tries = new Map();
function throttled(key) { const now = Date.now(), t = (tries.get(key) || []).filter(x => now - x < 15 * 60e3); tries.set(key, t); return t.length >= 10 }
const noteTry = key => tries.set(key, [...(tries.get(key) || []), Date.now()]);

function startSession(req, res, uid) {
  const token = crypto.randomBytes(32).toString('hex'), exp = Date.now() + 30 * 864e5;
  db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(sha(token), uid, exp);
  res.setHeader('Set-Cookie', `mw_sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${30 * 86400}${req.secure ? '; Secure' : ''}`);
}
const cookieOf = req => (req.headers.cookie || '').split(';').map(c => c.trim().split('=')).find(([k]) => k === 'mw_sid')?.[1];
function auth(req, res, next) {
  const t = cookieOf(req), row = t && db.prepare('SELECT user_id FROM sessions WHERE token_hash=? AND expires_at>?').get(sha(t), Date.now());
  if (!row) return res.status(401).json({ error: 'Please log in.' });
  req.uid = row.user_id; next();
}
const bad = (res, m, code = 400) => res.status(code).json({ error: m });
const h = fn => (req, res) => { try { fn(req, res) } catch (e) { console.error(e); bad(res, 'Something went wrong. Please try again.', 500) } };

/* ---------- finance logic (paise) ---------- */
function calc(sal, rent, pct) {
  const sum = OTH.reduce((a, c) => a + pct[c], 0), total = rent / sal * 100 + sum, ok = Math.abs(100 - total) < 0.005;
  if (!ok) return { ok, total };
  const pool = sal - rent, alloc = { 'PG Rent': rent };
  if (sum > 0) { // largest-remainder rounding so categories add up to the exact salary
    const raw = OTH.map(c => pool * pct[c] / sum), fl = raw.map(Math.floor); let rem = pool - fl.reduce((a, b) => a + b, 0);
    raw.map((v, i) => [v - fl[i], i]).sort((a, b) => b[0] - a[0]).slice(0, rem).forEach(([, i]) => fl[i]++);
    OTH.forEach((c, i) => alloc[c] = fl[i]);
  } else OTH.forEach(c => alloc[c] = 0);
  return { ok, total, alloc };
}

function getData(uid) {
  const u = db.prepare('SELECT email,name FROM users WHERE id=?').get(uid), months = {};
  for (const m of db.prepare('SELECT ym,salary,rent,saved FROM months WHERE user_id=?').all(uid))
    months[m.ym] = { salary: m.salary, rent: m.rent, saved: !!m.saved, pct: {}, alloc: m.saved ? {} : null };
  for (const c of db.prepare('SELECT ym,category,percent,allocated FROM month_categories WHERE user_id=?').all(uid)) {
    const m = months[c.ym]; if (!m) continue;
    if (c.category !== 'PG Rent') m.pct[c.category] = c.percent;
    if (m.alloc && c.allocated != null) m.alloc[c.category] = c.allocated;
  }
  const expenses = db.prepare('SELECT id,name,amount AS amt,category AS cat,date,pay,notes FROM expenses WHERE user_id=? ORDER BY date,id').all(uid);
  return { email: u.email, name: u.name, months, expenses };
}

/* ---------- app ---------- */
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '100kb' }));
app.use((req, res, next) => { res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin' }); next() });
app.use('/api', (req, res, next) => { res.set('Cache-Control', 'no-store'); next() });

app.post('/api/register', h((req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), pw = req.body.password;
  if (!MAIL.test(email)) return bad(res, 'Enter a valid email address.');
  if (!pwOk(pw)) return bad(res, PWMSG);
  try {
    const id = db.prepare('INSERT INTO users(email,pw_hash) VALUES(?,?)').run(email, hashPw(pw)).lastInsertRowid;
    startSession(req, res, id); res.json(getData(id));
  } catch (e) {
    if (String(e.code).startsWith('SQLITE_CONSTRAINT')) return bad(res, 'An account with this email already exists. Log in instead.', 409);
    throw e;
  }
}));

app.post('/api/login', h((req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), key = req.ip + '|' + email;
  if (throttled(key)) return bad(res, 'Too many attempts. Try again in a few minutes.', 429);
  const u = db.prepare('SELECT id,pw_hash FROM users WHERE email=?').get(email), ok = checkPw(String(req.body.password || ''), u ? u.pw_hash : DUMMY);
  if (!u || !ok) { noteTry(key); return bad(res, 'Email or password is incorrect.', 401) }
  startSession(req, res, u.id); res.json(getData(u.id));
}));

app.post('/api/logout', h((req, res) => {
  const t = cookieOf(req); if (t) db.prepare('DELETE FROM sessions WHERE token_hash=?').run(sha(t));
  res.setHeader('Set-Cookie', 'mw_sid=; HttpOnly; Path=/; Max-Age=0'); res.json({ ok: true });
}));

// Forgot password: creates a one-hour token. With no mail service configured, the link is written to the server log.
app.post('/api/forgot', h((req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), u = db.prepare('SELECT id FROM users WHERE email=?').get(email);
  if (u) {
    const token = crypto.randomBytes(32).toString('hex');
    db.prepare('INSERT INTO reset_tokens VALUES(?,?,?)').run(sha(token), u.id, Date.now() + 36e5);
    console.log(`[password reset] ${email}: ${(process.env.PUBLIC_URL || `${req.protocol}://${req.get('host')}`)}/?reset=${token}`);
  }
  res.json({ ok: true }); // same response whether or not the email exists
}));

app.post('/api/reset', h((req, res) => {
  if (!pwOk(req.body.password)) return bad(res, PWMSG);
  const t = db.prepare('SELECT user_id FROM reset_tokens WHERE token_hash=? AND expires_at>?').get(sha(String(req.body.token || '')), Date.now());
  if (!t) return bad(res, 'This reset link is invalid or has expired.');
  db.transaction(() => {
    db.prepare('UPDATE users SET pw_hash=? WHERE id=?').run(hashPw(req.body.password), t.user_id);
    db.prepare('DELETE FROM reset_tokens WHERE user_id=?').run(t.user_id);
    db.prepare('DELETE FROM sessions WHERE user_id=?').run(t.user_id);
  })();
  res.json({ ok: true });
}));

app.get('/api/me', auth, h((req, res) => res.json(getData(req.uid))));

app.put('/api/profile', auth, h((req, res) => {
  const name = String(req.body.name || '').trim();
  if (!name || name.length > 80) return bad(res, 'Enter a name up to 80 characters.');
  db.prepare('UPDATE users SET name=? WHERE id=?').run(name, req.uid); res.json({ ok: true });
}));

app.post('/api/password', auth, h((req, res) => {
  const u = db.prepare('SELECT pw_hash FROM users WHERE id=?').get(req.uid);
  if (!checkPw(String(req.body.current || ''), u.pw_hash)) return bad(res, 'Current password is incorrect.');
  if (!pwOk(req.body.password)) return bad(res, PWMSG);
  db.prepare('UPDATE users SET pw_hash=? WHERE id=?').run(hashPw(req.body.password), req.uid); res.json({ ok: true });
}));

// Create or update one month: salary, fixed rent and (when saved=true) the validated 100% split.
app.put('/api/months/:ym', auth, h((req, res) => {
  const ym = req.params.ym, b = req.body || {}, salary = b.salary, rent = b.rent;
  if (!YM.test(ym)) return bad(res, 'Invalid month.');
  if (!Number.isSafeInteger(salary) || salary <= 0) return bad(res, 'Enter a monthly salary above ₹0.');
  if (!Number.isSafeInteger(rent) || rent < 0 || rent > salary) return bad(res, 'PG rent must be between ₹0 and the monthly salary.');
  const pct = {};
  for (const c of OTH) { const v = Number((b.pct || {})[c] || 0); if (!Number.isFinite(v) || v < 0 || v > 100) return bad(res, 'Percentages must be between 0 and 100.'); pct[c] = v }
  let alloc = null;
  if (b.saved) { const r = calc(salary, rent, pct); if (!r.ok) return bad(res, `Allocation totals ${+r.total.toFixed(2)}%. It must be exactly 100%.`); alloc = r.alloc }
  db.transaction(() => {
    db.prepare(`INSERT INTO months(user_id,ym,salary,rent,saved) VALUES(?,?,?,?,?)
      ON CONFLICT(user_id,ym) DO UPDATE SET salary=excluded.salary,rent=excluded.rent,saved=excluded.saved,updated_at=datetime('now')`).run(req.uid, ym, salary, rent, b.saved ? 1 : 0);
    db.prepare('DELETE FROM month_categories WHERE user_id=? AND ym=?').run(req.uid, ym);
    const ins = db.prepare('INSERT INTO month_categories VALUES(?,?,?,?,?)');
    if (alloc) ins.run(req.uid, ym, 'PG Rent', rent / salary * 100, rent);
    for (const c of OTH) if (alloc || pct[c]) ins.run(req.uid, ym, c, pct[c], alloc ? alloc[c] : null);
  })();
  res.json({ ok: true });
}));

function expenseFrom(b) {
  const name = String(b.name || '').trim(), notes = String(b.notes || '').trim(), d = String(b.date || '');
  if (!name || name.length > 120) return { error: 'Enter a description up to 120 characters.' };
  if (!Number.isSafeInteger(b.amt) || b.amt <= 0 || b.amt > 1e11) return { error: 'Amount must be greater than ₹0.' };
  if (!SPEND.includes(b.cat)) return { error: 'Choose a valid category.' };
  if (!/^\d{4}-\d{2}-\d{2}$/.test(d) || isNaN(Date.parse(d + 'T00:00:00Z')) || new Date(d + 'T00:00:00Z').toISOString().slice(0, 10) !== d) return { error: 'Pick a valid date.' };
  if (!PAY.includes(b.pay)) return { error: 'Choose a valid payment method.' };
  if (notes.length > 500) return { error: 'Notes can be up to 500 characters.' };
  return { v: [name, b.amt, b.cat, d, b.pay, notes] };
}
app.post('/api/expenses', auth, h((req, res) => {
  const r = expenseFrom(req.body || {}); if (r.error) return bad(res, r.error);
  const id = db.prepare('INSERT INTO expenses(user_id,name,amount,category,date,pay,notes) VALUES(?,?,?,?,?,?,?)').run(req.uid, ...r.v).lastInsertRowid;
  res.json({ id });
}));
app.put('/api/expenses/:id', auth, h((req, res) => {
  const r = expenseFrom(req.body || {}); if (r.error) return bad(res, r.error);
  const n = db.prepare('UPDATE expenses SET name=?,amount=?,category=?,date=?,pay=?,notes=? WHERE id=? AND user_id=?').run(...r.v, req.params.id, req.uid).changes;
  n ? res.json({ ok: true }) : bad(res, 'Expense not found.', 404);
}));
app.delete('/api/expenses/:id', auth, h((req, res) => {
  const n = db.prepare('DELETE FROM expenses WHERE id=? AND user_id=?').run(req.params.id, req.uid).changes;
  n ? res.json({ ok: true }) : bad(res, 'Expense not found.', 404);
}));

app.delete('/api/data', auth, h((req, res) => {
  db.transaction(() => { db.prepare('DELETE FROM months WHERE user_id=?').run(req.uid); db.prepare('DELETE FROM expenses WHERE user_id=?').run(req.uid) })();
  res.json({ ok: true });
}));

app.use('/api', (req, res) => bad(res, 'Not found.', 404));
app.use(express.static(path.join(__dirname, 'public')));
app.listen(PORT, () => console.log(`Monthwise running on port ${PORT}, database at ${DB_PATH}`));
