const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
app.use(express.json());
app.use(cors());
app.use(express.static('.'));

const db = new Database('atlantia.db');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    login TEXT UNIQUE NOT NULL,
    pass TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    author TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );
`);

const SECRET = 'change-me-to-random-string';

app.post('/api/register', (req, res) => {
  const { login, pass } = req.body;
  if (!login || !pass) return res.status(400).json({ error: 'Заполните все поля' });
  if (login.length < 3) return res.status(400).json({ error: 'Логин минимум 3 символа' });
  if (pass.length < 4) return res.status(400).json({ error: 'Пароль минимум 4 символа' });
  try {
    const hash = bcrypt.hashSync(pass, 10);
    db.prepare('INSERT INTO users (login, pass) VALUES (?, ?)').run(login, hash);
    const token = jwt.sign({ login }, SECRET);
    res.json({ token, login });
  } catch (e) {
    res.status(400).json({ error: 'Логин занят' });
  }
});

app.post('/api/login', (req, res) => {
  const { login, pass } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE login = ?').get(login);
  if (!user || !bcrypt.compareSync(pass, user.pass)) {
    return res.status(400).json({ error: 'Неверный логин или пароль' });
  }
  const token = jwt.sign({ login }, SECRET);
  res.json({ token, login });
});

app.get('/api/posts', (req, res) => {
  const posts = db.prepare('SELECT * FROM posts ORDER BY id DESC').all();
  res.json(posts);
});

app.post('/api/posts', (req, res) => {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ error: 'Требуется вход' });
  try {
    const { login } = jwt.verify(auth.replace('Bearer ', ''), SECRET);
    const { title, body } = req.body;
    if (!title || !body) return res.status(400).json({ error: 'Заполните все поля' });
    db.prepare('INSERT INTO posts (title, body, author) VALUES (?, ?, ?)').run(title, body, login);
    res.json({ ok: true });
  } catch {
    res.status(401).json({ error: 'Неверный токен' });
  }
});

app.get('/api/stats', (req, res) => {
  const users = db.prepare('SELECT COUNT(*) as c FROM users').get().c;
  const posts = db.prepare('SELECT COUNT(*) as c FROM posts').get().c;
  const lastUser = db.prepare('SELECT login FROM users ORDER BY id DESC LIMIT 1').get();
  res.json({ users, posts, lastUser: lastUser ? lastUser.login : '—' });
});

app.listen(3000, () => console.log('http://localhost:3000'));
