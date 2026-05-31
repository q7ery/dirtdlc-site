const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcrypt');
const session = require('express-session');
const FileStore = require('session-file-store')(session);
const path = require('path');

const app = express();
const db = new Database('users.db');

db.exec(`CREATE TABLE IF NOT EXISTS users (
  uid INTEGER PRIMARY KEY AUTOINCREMENT,
  login TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  created_at TEXT DEFAULT (datetime('now','localtime')),
  last_login TEXT DEFAULT (datetime('now','localtime'))
)`);

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));
app.use(session({
  store: new FileStore({ path: './sessions', ttl: 2592000, retries: 1 }),
  secret: 'dirtdlc_secret',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 2592000000 } // 30 дней
}));

app.post('/register', async (req, res) => {
  const { login, password } = req.body;
  if (!login || !password) return res.json({ error: 'Заполни все поля' });
  if (login.length < 3) return res.json({ error: 'Логин минимум 3 символа' });
  if (password.length < 4) return res.json({ error: 'Пароль минимум 4 символа' });
  if (db.prepare('SELECT uid FROM users WHERE login = ?').get(login)) return res.json({ error: 'Логин занят' });

  const hash = await bcrypt.hash(password, 10);
  const result = db.prepare('INSERT INTO users (login, password) VALUES (?, ?)').run(login, hash);
  const user = db.prepare('SELECT * FROM users WHERE uid = ?').get(result.lastInsertRowid);
  req.session.user = user;
  res.json({ success: true });
});

app.post('/login', async (req, res) => {
  const { login, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE login = ?').get(login);
  if (!user) return res.json({ error: 'Неверный логин или пароль' });
  if (!await bcrypt.compare(password, user.password)) return res.json({ error: 'Неверный логин или пароль' });

  db.prepare("UPDATE users SET last_login = datetime('now','localtime') WHERE uid = ?").run(user.uid);
  req.session.user = db.prepare('SELECT * FROM users WHERE uid = ?').get(user.uid);
  res.json({ success: true });
});

app.post('/logout', (req, res) => { req.session.destroy(); res.json({ success: true }); });

app.get('/me', (req, res) => {
  if (!req.session.user) return res.json({ auth: false });
  const u = req.session.user;
  res.json({ auth: true, uid: u.uid, login: u.login, created_at: u.created_at, last_login: u.last_login });
});

app.post('/change-password', async (req, res) => {
  if (!req.session.user) return res.json({ error: 'Не авторизован' });
  const { current, newpass } = req.body;
  if (!current || !newpass) return res.json({ error: 'Заполни все поля' });
  if (newpass.length < 4) return res.json({ error: 'Новый пароль минимум 4 символа' });
  const user = db.prepare('SELECT * FROM users WHERE uid = ?').get(req.session.user.uid);
  if (!await bcrypt.compare(current, user.password)) return res.json({ error: 'Неверный текущий пароль' });
  const hash = await bcrypt.hash(newpass, 10);
  db.prepare('UPDATE users SET password = ? WHERE uid = ?').run(hash, user.uid);
  res.json({ success: true });
});

// API для мода
app.post('/api/auth', async (req, res) => {
  const { login, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE login = ?').get(login);
  if (!user) return res.json({ success: false, error: 'Неверный логин или пароль' });
  if (!await bcrypt.compare(password, user.password)) return res.json({ success: false, error: 'Неверный логин или пароль' });
  db.prepare("UPDATE users SET last_login = datetime('now','localtime') WHERE uid = ?").run(user.uid);
  res.json({ success: true, uid: user.uid, login: user.login });
});

app.listen(process.env.PORT || 3000, () => console.log('Server started on port ' + (process.env.PORT || 3000)));
