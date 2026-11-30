require('dotenv').config();
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const TELEGRAM_ID = process.env.TELEGRAM_ID || '@YourTelegramID';

const UPLOAD_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR);

const db = new Database(path.join(__dirname, 'database.db'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT UNIQUE NOT NULL,password TEXT NOT NULL,is_admin INTEGER DEFAULT 0,created_at DATETIME DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS courses (id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT NOT NULL,description TEXT,price INTEGER NOT NULL,type TEXT NOT NULL,telegram_link TEXT,created_at DATETIME DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS videos (id INTEGER PRIMARY KEY AUTOINCREMENT,course_id INTEGER NOT NULL,title TEXT NOT NULL,filename TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS enrollments (id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,course_id INTEGER NOT NULL,status TEXT DEFAULT 'pending',created_at DATETIME DEFAULT CURRENT_TIMESTAMP,UNIQUE(user_id,course_id));
CREATE TABLE IF NOT EXISTS subscriptions (id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL UNIQUE,type TEXT NOT NULL,created_at DATETIME DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS free_lessons (id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT NOT NULL,type TEXT NOT NULL,content TEXT,created_at DATETIME DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS books (id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT NOT NULL,filename TEXT NOT NULL,created_at DATETIME DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS youtube_links (id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT NOT NULL,url TEXT NOT NULL,created_at DATETIME DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS comments (id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,email TEXT,body TEXT NOT NULL,approved INTEGER DEFAULT 0,created_at DATETIME DEFAULT CURRENT_TIMESTAMP);
`);

const adminEmail = process.env.ADMIN_EMAIL;
const adminPass = process.env.ADMIN_PASS;
if (adminEmail && adminPass) {
  const exists = db.prepare('SELECT id FROM users WHERE email=?').get(adminEmail);
  if (!exists) {
    db.prepare('INSERT INTO users (email,password,is_admin) VALUES (?,?,1)')
      .run(adminEmail, bcrypt.hashSync(adminPass, 10));
    console.log('✅ ادمین ساخته شد:', adminEmail);
  }
}

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(session({
  secret: process.env.SESSION_SECRET || 'dev',
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, maxAge: 7 * 24 * 3600 * 1000, sameSite: 'none', secure: true }
}));

function authRequired(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'لاگین کنید' });
  next();
}
function adminRequired(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'لاگین کنید' });
  const u = db.prepare('SELECT is_admin FROM users WHERE id=?').get(req.session.userId);
  if (!u || !u.is_admin) return res.status(403).json({ error: 'ادمین لازمه' });
  next();
}

const storage = multer.diskStorage({
  destination: (r, f, cb) => cb(null, UPLOAD_DIR),
  filename: (r, f, cb) => cb(null, crypto.randomBytes(16).toString('hex') + path.extname(f.originalname))
});
const upload = multer({ storage, limits: { fileSize: 2 * 1024 * 1024 * 1024 } });

app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!u || !bcrypt.compareSync(password, u.password))
    return res.status(401).json({ error: 'ایمیل یا رمز اشتباهه' });
  req.session.userId = u.id;
  res.json({ ok: true, isAdmin: !!u.is_admin });
});
app.post('/api/register', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'همه فیلدها لازمه' });
  try {
    const r = db.prepare('INSERT INTO users (email,password) VALUES (?,?)')
      .run(email, bcrypt.hashSync(password, 10));
    req.session.userId = r.lastInsertRowid;
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: 'این ایمیل قبلاً ثبت شده' }); }
});
app.post('/api/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get('/api/me', (req, res) => {
  if (!req.session.userId) return res.json({ loggedIn: false });
  const u = db.prepare('SELECT id,email,is_admin FROM users WHERE id=?').get(req.session.userId);
  const sub = db.prepare('SELECT type FROM subscriptions WHERE user_id=?').get(req.session.userId);
  res.json({ loggedIn: true, user: u, isAdmin: !!u.is_admin, subType: sub ? sub.type : null });
});

app.get('/api/courses', (req, res) => {
  const courses = db.prepare('SELECT id,title,description,price,type FROM courses').all();
  let enrolled = [];
  let subType = null;
  if (req.session.userId) {
    enrolled = db.prepare("SELECT course_id FROM enrollments WHERE user_id=? AND status='paid'").all(req.session.userId).map(x => x.course_id);
    const sub = db.prepare('SELECT type FROM subscriptions WHERE user_id=?').get(req.session.userId);
    if (sub) subType = sub.type;
  }
  res.json({ courses, enrolled, telegramId: TELEGRAM_ID, subType });
});
app.post('/api/courses', adminRequired, (req, res) => {
  const { title, description, price, type, telegram_link } = req.body;
  const r = db.prepare('INSERT INTO courses (title,description,price,type,telegram_link) VALUES (?,?,?,?,?)')
    .run(title, description, price, type, telegram_link || null);
  res.json({ ok: true, id: r.lastInsertRowid });
});
app.delete('/api/courses/:id', adminRequired, (req, res) => {
  db.prepare('DELETE FROM courses WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});
app.post('/api/enroll/:courseId', authRequired, (req, res) => {
  const cid = +req.params.courseId;
  const c = db.prepare('SELECT * FROM courses WHERE id=?').get(cid);
  if (!c) return res.status(404).json({ error: 'دوره یافت نشد' });
  const u = db.prepare('SELECT email FROM users WHERE id=?').get(req.session.userId);
  try {
    db.prepare('INSERT INTO enrollments (user_id,course_id,status) VALUES (?,?,?)')
      .run(req.session.userId, cid, 'pending');
  } catch (e) {}
  res.json({
    ok: true,
    message: 'درخواست ثبت شد. برای پرداخت به آیدی تلگرام ' + TELEGRAM_ID + ' پیام بده و ایمیل ' + u.email + ' رو ارسال کن.',
    telegramId: TELEGRAM_ID
  });
});
app.get('/api/admin/enrollments', adminRequired, (req, res) => {
  const rows = db.prepare(`
    SELECT e.id, e.status, u.email, c.title as course, u.id as user_id, c.id as course_id, s.type as sub_type
    FROM enrollments e 
    JOIN users u ON u.id=e.user_id 
    JOIN courses c ON c.id=e.course_id 
    LEFT JOIN subscriptions s ON s.user_id = u.id
    ORDER BY e.id DESC
  `).all();
  res.json(rows);
});
app.post('/api/admin/enroll/:userId/:courseId/:action', adminRequired, (req, res) => {
  const { userId, courseId, action } = req.params;
  const status = action === 'approve' ? 'paid' : action === 'reject' ? 'rejected' : 'pending';
  const ex = db.prepare('SELECT id FROM enrollments WHERE user_id=? AND course_id=?').get(userId, courseId);
  if (ex) db.prepare('UPDATE enrollments SET status=? WHERE id=?').run(status, ex.id);
  else db.prepare('INSERT INTO enrollments (user_id,course_id,status) VALUES (?,?,?)').run(userId, courseId, status);
  res.json({ ok: true });
});

app.post('/api/admin/set-sub/:userId/:type', adminRequired, (req, res) => {
  const { userId, type } = req.params;
  if (type === 'none') {
    db.prepare('DELETE FROM subscriptions WHERE user_id=?').run(userId);
  } else {
    const ex = db.prepare('SELECT id FROM subscriptions WHERE user_id=?').get(userId);
    if (ex) db.prepare('UPDATE subscriptions SET type=? WHERE user_id=?').run(type, userId);
    else db.prepare('INSERT INTO subscriptions (user_id,type) VALUES (?,?)').run(userId, type);
  }
  res.json({ ok: true });
});

app.get('/api/courses/:id/videos', authRequired, (req, res) => {
  const cid = +req.params.id;
  const isAdmin = db.prepare('SELECT is_admin FROM users WHERE id=?').get(req.session.userId).is_admin;
  if (!isAdmin) {
    const enr = db.prepare("SELECT id FROM enrollments WHERE user_id=? AND course_id=? AND status='paid'").get(req.session.userId, cid);
    const sub = db.prepare("SELECT type FROM subscriptions WHERE user_id=?").get(req.session.userId);
    if (!enr && !sub) return res.status(403).json({ error: 'ابتدا باید شهریه پرداخت و تایید شود' });
  }
  const videos = db.prepare('SELECT id,title FROM videos WHERE course_id=?').all(cid);
  res.json({ videos });
});
app.post('/api/courses/:id/videos', adminRequired, upload.single('video'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'فایل نداشتی' });
  const r = db.prepare('INSERT INTO videos (course_id,title,filename) VALUES (?,?,?)')
    .run(req.params.id, req.body.title || req.file.originalname, req.file.filename);
  res.json({ ok: true, id: r.lastInsertRowid });
});
app.delete('/api/videos/:id', adminRequired, (req, res) => {
  const v = db.prepare('SELECT * FROM videos WHERE id=?').get(req.params.id);
  if (v) {
    const fp = path.join(UPLOAD_DIR, v.filename);
    if (fs.existsSync(fp)) fs.unlinkSync(fp);
    db.prepare('DELETE FROM videos WHERE id=?').run(req.params.id);
  }
  res.json({ ok: true });
});
app.get('/api/videos/:id/stream', authRequired, (req, res) => {
  const v = db.prepare('SELECT * FROM videos WHERE id=?').get(req.params.id);
  if (!v) return res.status(404).end();
  const isAdmin = db.prepare('SELECT is_admin FROM users WHERE id=?').get(req.session.userId).is_admin;
  if (!isAdmin) {
    const enr = db.prepare("SELECT id FROM enrollments WHERE user_id=? AND course_id=? AND status='paid'").get(req.session.userId, v.course_id);
    const sub = db.prepare("SELECT type FROM subscriptions WHERE user_id=?").get(req.session.userId);
    if (!enr && !sub) return res.status(403).end();
  }
  const fp = path.join(UPLOAD_DIR, v.filename);
  if (!fs.existsSync(fp)) return res.status(404).end();
  const stat = fs.statSync(fp);
  const range = req.headers.range;
  res.setHeader('Content-Disposition', 'inline');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
  if (range) {
    const parts = range.replace(/bytes=/, '').split('-');
    const start = parseInt(parts[0], 10);
    const end = parts[1] ? parseInt(parts[1], 10) : stat.size - 1;
    res.writeHead(206, {
      'Content-Range': 'bytes ' + start + '-' + end + '/' + stat.size,
      'Accept-Ranges': 'bytes',
      'Content-Length': end - start + 1,
      'Content-Type': 'video/mp4'
    });
    fs.createReadStream(fp, { start, end }).pipe(res);
  } else {
    res.writeHead(200, { 'Content-Length': stat.size, 'Content-Type': 'video/mp4' });
    fs.createReadStream(fp).pipe(res);
  }
});

app.get('/api/lessons', (req, res) => res.json(db.prepare('SELECT * FROM free_lessons ORDER BY id DESC').all()));
app.post('/api/lessons', adminRequired, (req, res) => {
  const { title, type, content } = req.body;
  db.prepare('INSERT INTO free_lessons (title,type,content) VALUES (?,?,?)').run(title, type, content);
  res.json({ ok: true });
});
app.delete('/api/lessons/:id', adminRequired, (req, res) => {
  db.prepare('DELETE FROM free_lessons WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});

app.get('/api/books', (req, res) => res.json(db.prepare('SELECT id,title FROM books ORDER BY id DESC').all()));
app.post('/api/books', adminRequired, upload.single('pdf'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'فایل PDF نداشتی' });
  db.prepare('INSERT INTO books (title,filename) VALUES (?,?)')
    .run(req.body.title || req.file.originalname, req.file.filename);
  res.json({ ok: true });
});
app.get('/api/books/:id/download', (req, res) => {
  const b = db.prepare('SELECT * FROM books WHERE id=?').get(req.params.id);
  if (!b) return res.status(404).end();
  res.download(path.join(UPLOAD_DIR, b.filename), b.title + '.pdf');
});
app.delete('/api/books/:id', adminRequired, (req, res) => {
  const b = db.prepare('SELECT * FROM books WHERE id=?').get(req.params.id);
  if (b) {
    const fp = path.join(UPLOAD_DIR, b.filename);
    if (fs.existsSync(fp)) fs.unlinkSync(fp);
    db.prepare('DELETE FROM books WHERE id=?').run(req.params.id);
  }
  res.json({ ok: true });
});

app.get('/api/youtube', (req, res) => res.json(db.prepare('SELECT * FROM youtube_links ORDER BY id DESC').all()));
app.post('/api/youtube', adminRequired, (req, res) => {
  const { title, url } = req.body;
  db.prepare('INSERT INTO youtube_links (title,url) VALUES (?,?)').run(title, url);
  res.json({ ok: true });
});
app.delete('/api/youtube/:id', adminRequired, (req, res) => {
  db.prepare('DELETE FROM youtube_links WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});

app.get('/api/comments', (req, res) =>
  res.json(db.prepare('SELECT id,name,body,created_at FROM comments WHERE approved=1 ORDER BY id DESC').all()));
app.post('/api/comments', (req, res) => {
  const { name, email, body } = req.body;
  if (!name || !body) return res.status(400).json({ error: 'نام و متن لازمه' });
  db.prepare('INSERT INTO comments (name,email,body) VALUES (?,?,?)').run(name, email || null, body);
  res.json({ ok: true, message: 'نظر ثبت شد و پس از تایید نمایش داده میشه' });
});
app.get('/api/admin/comments', adminRequired, (req, res) =>
  res.json(db.prepare('SELECT * FROM comments ORDER BY id DESC').all()));
app.post('/api/admin/comments/:id/approve', adminRequired, (req, res) => {
  db.prepare('UPDATE comments SET approved=1 WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});
app.delete('/api/admin/comments/:id', adminRequired, (req, res) => {
  db.prepare('DELETE FROM comments WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});

const CSS = `
@import url('https://fonts.googleapis.com/css2?family=Vazirmatn:wght@300;400;700;900&display=swap');
* { box-sizing: border-box; margin: 0; padding: 0; }
:root { --primary: #8b5cf6; --primary-light: #a78bfa; --primary-dark: #7c3aed; --bg-dark: #0f172a; --bg-darker: #020617; --text-main: #f8fafc; --text-muted: #94a3b8; --glass-bg: rgba(30, 41, 59, 0.7); --glass-border: rgba(255, 255, 255, 0.1); --radius: 16px; --font: 'Vazirmatn', Tahoma, sans-serif; }
body { font-family: var(--font); background: var(--bg-darker); color: var(--text-main); line-height: 1.8; overflow-x: hidden; position: relative; }
#particle-canvas { position: fixed; top: 0; left: 0; width: 100%; height: 100%; z-index: -1; opacity: 0.6; }
.container { max-width: 1200px; margin: 0 auto; padding: 0 20px; position: relative; z-index: 1; }
header { background: rgba(15, 23, 42, 0.8); backdrop-filter: blur(12px); border-bottom: 1px solid var(--glass-border); position: sticky; top: 0; z-index: 100; }
.nav { display: flex; align-items: center; justify-content: space-between; padding: 18px 0; gap: 20px; flex-wrap: wrap; }
.logo { font-weight: 900; font-size: 26px; background: linear-gradient(45deg, #8b5cf6, #ec4899, #3b82f6); -webkit-background-clip: text; -webkit-text-fill-color: transparent; text-decoration: none; letter-spacing: -0.5px; }
nav { display: flex; gap: 24px; flex-wrap: wrap; }
nav a { color: var(--text-main); text-decoration: none; font-size: 15px; font-weight: 500; transition: color 0.3s; position: relative; }
nav a::after { content: ''; position: absolute; width: 0; height: 2px; bottom: -4px; left: 0; background: var(--primary); transition: width 0.3s; }
nav a:hover::after { width: 100%; }
nav a:hover { color: var(--primary-light); }
.auth { display: flex; gap: 12px; align-items: center; }
.btn { padding: 10px 24px; border: none; border-radius: 50px; cursor: pointer; font-family: inherit; font-size: 14px; font-weight: 600; transition: all 0.3s; text-decoration: none; display: inline-block; text-align: center; }
.btn.primary { background: linear-gradient(45deg, var(--primary), #ec4899); color: #fff; box-shadow: 0 4px 15px rgba(139, 92, 246, 0.4); }
.btn.primary:hover { transform: translateY(-2px); box-shadow: 0 8px 25px rgba(139, 92, 246, 0.6); }
.btn.outline { background: transparent; border: 1px solid var(--glass-border); color: var(--text-main); }
.btn.outline:hover { border-color: var(--primary); color: var(--primary-light); }
.btn.big { padding: 16px 40px; font-size: 18px; margin-top: 30px; }
.hero { padding: 120px 0; text-align: center; position: relative; }
.hero h1 { font-size: 56px; font-weight: 900; margin-bottom: 24px; background: linear-gradient(135deg, #fff, #a78bfa); -webkit-background-clip: text; -webkit-text-fill-color: transparent; line-height: 1.2; }
.hero p { color: var(--text-muted); font-size: 20px; max-width: 700px; margin: 0 auto; }
.section { padding: 80px 0; }
.section h2 { font-size: 36px; margin-bottom: 48px; text-align: center; font-weight: 800; }
.section h2 span { color: var(--primary); }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 30px; }
.card { background: var(--glass-bg); backdrop-filter: blur(10px); border: 1px solid var(--glass-border); border-radius: var(--radius); padding: 30px; transition: transform 0.3s, box-shadow 0.3s; transform-style: preserve-3d; box-shadow: 0 8px 32px rgba(0, 0, 0, 0.2); }
.card:hover { box-shadow: 0 20px 50px rgba(139, 92, 246, 0.2); border-color: rgba(139, 92, 246, 0.5); }
.card h3 { font-size: 22px; margin-bottom: 12px; color: #fff; }
.card p { color: var(--text-muted); font-size: 15px; margin-bottom: 20px; line-height: 1.6; }
.card .price { color: #fff; font-weight: bold; font-size: 20px; background: linear-gradient(45deg, #ec4899, #8b5cf6); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
.card .actions { margin-top: 24px; display: flex; gap: 12px; flex-wrap: wrap; }
.badge { display: inline-block; padding: 4px 12px; border-radius: 20px; font-size: 12px; font-weight: bold; margin-bottom: 12px; }
.badge.vip { background: gold; color: black; }
.badge.premium { background: var(--primary); color: white; }
.comments { display: flex; flex-direction: column; gap: 20px; margin-bottom: 40px; }
.comments .item { background: var(--glass-bg); border: 1px solid var(--glass-border); border-radius: var(--radius); padding: 24px; backdrop-filter: blur(10px); }
.comments .item .name { font-weight: bold; color: var(--primary-light); margin-bottom: 8px; }
.comments .item .date { color: var(--text-muted); font-size: 12px; margin-top: 12px; }
.form { display: flex; flex-direction: column; gap: 16px; max-width: 500px; margin: 0 auto; background: var(--glass-bg); padding: 40px; border-radius: var(--radius); border: 1px solid var(--glass-border); }
.form input, .form textarea, .form select { padding: 14px 18px; background: rgba(0,0,0,0.2); border: 1px solid var(--glass-border); border-radius: 8px; font-family: inherit; color: #fff; font-size: 14px; transition: border-color 0.3s; }
.form input:focus, .form textarea:focus { outline: none; border-color: var(--primary); }
.form input::placeholder, .form textarea::placeholder { color: var(--text-muted); }
.msg { color: #ef4444; font-size: 13px; margin-top: 8px; }
.msg.ok { color: #22c55e; }
.modal { position: fixed; inset: 0; background: rgba(0,0,0,0.8); backdrop-filter: blur(8px); display: flex; align-items: center; justify-content: center; z-index: 1000; }
.modal.hidden, .hidden { display: none !important; }
.modal-card { background: #1e293b; border: 1px solid var(--glass-border); padding: 40px; border-radius: var(--radius); width: 100%; max-width: 480px; position: relative; }
.modal-card h3 { margin-bottom: 24px; font-size: 24px; }
.tabs { display: flex; gap: 8px; margin-bottom: 24px; background: rgba(0,0,0,0.2); padding: 6px; border-radius: 12px; }
.tabs button { flex: 1; padding: 10px; border: none; background: transparent; color: var(--text-muted); border-radius: 8px; cursor: pointer; font-family: inherit; font-weight: 600; transition: all 0.3s; }
.tabs button.active { background: var(--primary); color: #fff; }
.player-wrap { background: #000; border-radius: var(--radius); overflow: hidden; aspect-ratio: 16/9; margin: 30px 0; border: 1px solid var(--glass-border); }
.player-wrap video { width: 100%; height: 100%; display: block; }
.video-list { list-style: none; display: flex; flex-direction: column; gap: 12px; }
.video-list li { padding: 18px; background: var(--glass-bg); border: 1px solid var(--glass-border); border-radius: 12px; cursor: pointer; transition: all 0.3s; }
.video-list li:hover { border-color: var(--primary); background: rgba(139, 92, 246, 0.1); }
footer { background: var(--bg-dark); color: var(--text-muted); text-align: center; padding: 40px 0; margin-top: 80px; border-top: 1px solid var(--glass-border); }
.reveal { opacity: 0; transform: translateY(30px); transition: all 0.8s ease; }
.reveal.active { opacity: 1; transform: translateY(0); }
@media (max-width: 768px) { .hero h1 { font-size: 36px; } .hero { padding: 80px 0; } nav { display: none; } }
`;

const BASE_HEAD = '<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>' + CSS + '</style>';

app.get('/', (req, res) => {
  const html = `
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
  <title>Fashenglish | آکادمی زبان انگلیسی</title>
  ${BASE_HEAD}
</head>
<body>
  <canvas id="particle-canvas"></canvas>

  <header>
    <div class="container nav">
      <a href="/" class="logo">Fashenglish</a>
      <nav>
        <a href="#courses">دوره‌ها</a>
        <a href="#lessons">آموزش رایگان</a>
        <a href="#books">کتاب‌ها</a>
        <a href="#youtube">یوتیوب</a>
        <a href="#comments">نظرات</a>
      </nav>
      <div class="auth">
        <button id="loginBtn" class="btn outline">ورود</button>
        <div id="userBox" class="hidden">
          <span id="userBadge"></span>
          <span id="userEmail" style="font-size:13px; margin-left:10px;"></span>
          <button id="logoutBtn" class="btn outline">خروج</button>
          <a id="adminLink" class="btn primary hidden" href="/admin">پنل مدیریت</a>
        </div>
      </div>
    </div>
  </header>

  <section class="hero">
    <div class="container reveal">
      <h1>آینده‌ات را با Fashenglish بساز</h1>
      <p>دوره‌های مکالمه، آموزش‌های متنی و ویدئویی، کتاب‌های PDF و ویدئوهای رایگان برای یادگیری اصولی زبان انگلیسی.</p>
      <a href="#courses" class="btn primary big">شروع یادگیری</a>
    </div>
  </section>

  <section id="courses" class="section">
    <div class="container reveal">
      <h2>دوره‌های <span>ویژه</span></h2>
      <div id="courseList" class="grid"></div>
    </div>
  </section>

  <section id="lessons" class="section alt">
    <div class="container reveal">
      <h2>آموزش‌های <span>رایگان</span></h2>
      <div id="lessonList" class="grid"></div>
    </div>
  </section>

  <section id="books" class="section">
    <div class="container reveal">
      <h2>کتاب‌های <span>PDF</span></h2>
      <div id="bookList" class="grid"></div>
    </div>
  </section>

  <section id="youtube" class="section alt">
    <div class="container reveal">
      <h2>کانال <span>یوتیوب</span></h2>
      <div id="ytList" class="grid"></div>
    </div>
  </section>

  <section id="comments" class="section">
    <div class="container reveal">
      <h2>نظرات <span>کاربران</span></h2>
      <div id="commentList" class="comments"></div>
      <form id="commentForm" class="form">
        <h3>نظر خود را بنویسید</h3>
        <input name="name" placeholder="نام" required>
        <input name="email" type="email" placeholder="ایمیل (اختیاری)">
        <textarea name="body" rows="4" placeholder="متن نظر" required></textarea>
        <button class="btn primary" type="submit">ارسال نظر</button>
        <p id="commentMsg" class="msg"></p>
      </form>
    </div>
  </section>

  <div id="loginModal" class="modal hidden">
    <div class="modal-card">
      <h3>ورود / ثبت‌نام</h3>
      <div class="tabs">
        <button data-tab="login" class="active">ورود</button>
        <button data-tab="register">ثبت‌نام</button>
      </div>
      <form id="loginForm">
        <div class="form" style="padding:0; border:none; background:none;">
          <input name="email" type="email" placeholder="ایمیل" required>
          <input name="password" type="password" placeholder="رمز" required>
          <button class="btn primary" type="submit">ورود</button>
        </div>
      </form>
      <form id="registerForm" class="hidden">
        <div class="form" style="padding:0; border:none; background:none;">
          <input name="email" type="email" placeholder="ایمیل" required>
          <input name="password" type="password" placeholder="رمز (حداقل ۶ کاراکتر)" required minlength="6">
          <button class="btn primary" type="submit">ثبت‌نام</button>
        </div>
      </form>
      <p id="authMsg" class="msg"></p>
      <button class="btn outline" id="closeModal" style="margin-top:20px;width:100%">بستن</button>
    </div>
  </div>

  <div id="infoModal" class="modal hidden">
    <div class="modal-card">
      <h3>ثبت‌نام در دوره</h3>
      <p id="infoText" style="line-height:2; color:var(--text-muted);"></p>
      <a id="infoTelegram" class="btn primary" target="_blank" style="margin-top:24px;display:block;">رفتن به تلگرام</a>
      <button class="btn outline" style="margin-top:12px;width:100%" onclick="document.getElementById('infoModal').classList.add('hidden')">بستن</button>
    </div>
  </div>

  <footer>
    <div class="container">
      <p>© ۲۰۲۵ Fashenglish. تمامی حقوق محفوظ است.</p>
    </div>
  </footer>

  <script>
    const canvas = document.getElementById('particle-canvas');
    const ctx = canvas.getContext('2d');
    let particles = [];
    const particleCount = 80;
    function resize() { canvas.width = window.innerWidth; canvas.height = window.innerHeight; }
    window.addEventListener('resize', resize);
    resize();
    class Particle {
      constructor() {
        this.x = Math.random() * canvas.width; this.y = Math.random() * canvas.height;
        this.vx = (Math.random() - 0.5) * 0.5; this.vy = (Math.random() - 0.5) * 0.5;
        this.radius = Math.random() * 2 + 1;
      }
      update() {
        this.x += this.vx; this.y += this.vy;
        if (this.x < 0 || this.x > canvas.width) this.vx *= -1;
        if (this.y < 0 || this.y > canvas.height) this.vy *= -1;
      }
      draw() { ctx.beginPath(); ctx.arc(this.x, this.y, this.radius, 0, Math.PI * 2); ctx.fillStyle = 'rgba(139, 92, 246, 0.5)'; ctx.fill(); }
    }
    for (let i = 0; i < particleCount; i++) particles.push(new Particle());
    function animate() {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      particles.forEach(p => { p.update(); p.draw(); });
      for (let i = 0; i < particles.length; i++) {
        for (let j = i + 1; j < particles.length; j++) {
          const dx = particles[i].x - particles[j].x;
          const dy = particles[i].y - particles[j].y;
          const dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < 150) {
            ctx.beginPath(); ctx.strokeStyle = 'rgba(139, 92, 246, ' + (1 - dist / 150) * 0.2 + ')';
            ctx.lineWidth = 1; ctx.moveTo(particles[i].x, particles[i].y); ctx.lineTo(particles[j].x, particles[j].y); ctx.stroke();
          }
        }
      }
      requestAnimationFrame(animate);
    }
    animate();

    document.addEventListener('mousemove', (e) => {
      const cards = document.querySelectorAll('.card');
      cards.forEach(card => {
        const rect = card.getBoundingClientRect();
        const x = e.clientX - rect.left; const y = e.clientY - rect.top;
        if (x > 0 && x < rect.width && y > 0 && y < rect.height) {
          const centerX = rect.width / 2; const centerY = rect.height / 2;
          const rotateX = (y - centerY) / 20; const rotateY = (centerX - x) / 20;
          card.style.transform = \`perspective(1000px) rotateX(\${rotateX}deg) rotateY(\${rotateY}deg) scale(1.02)\`;
        } else {
          card.style.transform = 'perspective(1000px) rotateX(0) rotateY(0) scale(1)';
        }
      });
    });

    const revealElements = document.querySelectorAll('.reveal');
    const revealObserver = new IntersectionObserver((entries) => {
      entries.forEach(entry => { if (entry.isIntersecting) entry.target.classList.add('active'); });
    }, { threshold: 0.1 });
    revealElements.forEach(el => revealObserver.observe(el));

    const $ = s => document.querySelector(s);
    const modal = $('#loginModal'), authMsg = $('#authMsg');
    let TELEGRAM_ID = '@YourTelegramID';
    
    async function refreshMe() {
      const r = await fetch('/api/me').then(x => x.json());
      if (r.loggedIn) { 
        $('#loginBtn').classList.add('hidden'); 
        $('#userBox').classList.remove('hidden'); 
        $('#userEmail').textContent = r.user.email; 
        
        if (r.subType === 'vip') $('#userBadge').innerHTML = '<span class="badge vip">VIP</span>';
        else if (r.subType === 'premium') $('#userBadge').innerHTML = '<span class="badge premium">Premium</span>';
        else $('#userBadge').innerHTML = '';

        if (r.isAdmin) $('#adminLink').classList.remove('hidden'); 
      }
      else { $('#loginBtn').classList.remove('hidden'); $('#userBox').classList.add('hidden'); }
      return r;
    }
    $('#loginBtn').onclick = () => modal.classList.remove('hidden');
    $('#closeModal').onclick = () => modal.classList.add('hidden');
    document.querySelectorAll('.tabs button').forEach(b => b.onclick = () => {
      document.querySelectorAll('.tabs button').forEach(x => x.classList.remove('active'));
      b.classList.add('active'); const t = b.dataset.tab;
      $('#loginForm').classList.toggle('hidden', t !== 'login'); $('#registerForm').classList.toggle('hidden', t !== 'register');
    });
    $('#loginForm').onsubmit = async e => {
      e.preventDefault(); const f = new FormData(e.target);
      const r = await fetch('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: f.get('email'), password: f.get('password') }) }).then(x => x.json());
      if (r.ok) { modal.classList.add('hidden'); refreshMe(); loadCourses(); } else authMsg.textContent = r.error;
    };
    $('#registerForm').onsubmit = async e => {
      e.preventDefault(); const f = new FormData(e.target);
      const r = await fetch('/api/register', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: f.get('email'), password: f.get('password') }) }).then(x => x.json());
      if (r.ok) { modal.classList.add('hidden'); refreshMe(); loadCourses(); } else authMsg.textContent = r.error;
    };
    $('#logoutBtn').onclick = async () => { await fetch('/api/logout', { method: 'POST' }); refreshMe(); loadCourses(); };
    
    async function loadCourses() {
      const r = await fetch('/api/courses').then(x => x.json()); TELEGRAM_ID = r.telegramId || TELEGRAM_ID;
      const box = $('#courseList'); box.innerHTML = '';
      if (!r.courses.length) { box.innerHTML = '<p style="color:var(--text-muted); grid-column: 1/-1; text-align:center;">هنوز دوره‌ای اضافه نشده</p>'; return; }
      r.courses.forEach(c => {
        const enrolled = r.enrolled.includes(c.id) || r.subType === 'vip' || r.subType === 'premium'; 
        const div = document.createElement('div'); div.className = 'card';
        div.innerHTML = \`<h3>\${c.title}</h3><p>\${c.description || ''}</p><div class="price">\${c.price.toLocaleString('fa-IR')} تومان</div><div class="actions"></div>\`;
        const actions = div.querySelector('.actions');
        if (enrolled) { 
          const a = document.createElement('a'); a.href = '/course?id=' + c.id; a.className = 'btn primary'; a.textContent = 'مشاهده دوره'; actions.appendChild(a); 
        }
        else { 
          const b = document.createElement('button'); b.className = 'btn primary'; b.textContent = 'ثبت‌نام / پرداخت'; b.onclick = () => enroll(c.id); actions.appendChild(b); 
        }
        box.appendChild(div);
      });
    }
    async function enroll(cid) {
      const me = await fetch('/api/me').then(x => x.json());
      if (!me.loggedIn) { modal.classList.remove('hidden'); return; }
      const r = await fetch('/api/enroll/' + cid, { method: 'POST' }).then(x => x.json());
      if (r.ok) { $('#infoText').textContent = r.message; $('#infoTelegram').href = 'https://t.me/' + r.telegramId.replace('@', ''); $('#infoModal').classList.remove('hidden'); loadCourses(); } else alert(r.error);
    }
    async function loadLessons() {
      const r = await fetch('/api/lessons').then(x => x.json()); const box = $('#lessonList'); box.innerHTML = '';
      if (!r.length) { box.innerHTML = '<p style="color:var(--text-muted); grid-column: 1/-1; text-align:center;">هنوز آموزشی اضافه نشده</p>'; return; }
      r.forEach(l => {
        const d = document.createElement('div'); d.className = 'card';
        d.innerHTML = \`<h3>\${l.title}</h3><p>\${l.type === 'text' ? '📝 آموزش متنی' : '🎥 آموزش ویدئویی'}</p>\`;
        if (l.type === 'text') {
          const b = document.createElement('button'); b.className = 'btn outline'; b.textContent = 'مطالعه';
          b.onclick = () => { const m = document.createElement('div'); m.className = 'modal'; m.innerHTML = \`<div class="modal-card"><h3>\${l.title}</h3><div style="line-height:2; color:var(--text-muted);">\${l.content}</div><button class="btn outline" style="margin-top:24px;width:100%">بستن</button></div>\`; m.querySelector('button').onclick = () => m.remove(); document.body.appendChild(m); };
          d.appendChild(b);
        } else { const a = document.createElement('a'); a.className = 'btn primary'; a.href = l.content; a.target = '_blank'; a.textContent = 'تماشا'; d.appendChild(a); }
        box.appendChild(d);
      });
    }
    async function loadBooks() {
      const r = await fetch('/api/books').then(x => x.json()); const box = $('#bookList'); box.innerHTML = '';
      if (!r.length) { box.innerHTML = '<p style="color:var(--text-muted); grid-column: 1/-1; text-align:center;">هنوز کتابی اضافه نشده</p>'; return; }
      r.forEach(b => {
        const d = document.createElement('div'); d.className = 'card';
        d.innerHTML = \`<h3>📕 \${b.title}</h3><div class="actions"><a class="btn primary" href="/api/books/\${b.id}/download">دانلود PDF</a></div>\`; box.appendChild(d);
      });
    }
    async function loadYt() {
      const r = await fetch('/api/youtube').then(x => x.json()); const box = $('#ytList'); box.innerHTML = '';
      if (!r.length) { box.innerHTML = '<p style="color:var(--text-muted); grid-column: 1/-1; text-align:center;">هنوز ویدئویی اضافه نشده</p>'; return; }
      r.forEach(y => {
        const d = document.createElement('div'); d.className = 'card';
        d.innerHTML = \`<h3>▶️ \${y.title}</h3><div class="actions"><a class="btn primary" target="_blank" href="\${y.url}">تماشا در یوتیوب</a></div>\`; box.appendChild(d);
      });
    }
    async function loadComments() {
      const r = await fetch('/api/comments').then(x => x.json()); const box = $('#commentList'); box.innerHTML = '';
      if (!r.length) { box.innerHTML = '<p style="color:var(--text-muted); text-align:center;">هنوز نظری تایید نشده</p>'; return; }
      r.forEach(c => {
        const d = document.createElement('div'); d.className = 'item'; const date = new Date(c.created_at).toLocaleDateString('fa-IR');
        d.innerHTML = \`<div class="name">\${c.name}</div><div>\${c.body}</div><div class="date">\${date}</div>\`; box.appendChild(d);
      });
    }
    $('#commentForm').onsubmit = async e => {
      e.preventDefault(); const f = new FormData(e.target);
      const r = await fetch('/api/comments', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: f.get('name'), email: f.get('email'), body: f.get('body') }) }).then(x => x.json());
      const msg = $('#commentMsg');
      if (r.ok) { msg.textContent = r.message; msg.classList.add('ok'); e.target.reset(); }
      else { msg.textContent = r.error; msg.classList.remove('ok'); }
    };
    refreshMe(); loadCourses(); loadLessons(); loadBooks(); loadYt(); loadComments();
  </script>
</body>
</html>
  `;
  res.send(html);
});

app.get('/course', (req, res) => {
  res.send('<!DOCTYPE html><html lang="fa" dir="rtl"><head><title>پخش دوره | Fashenglish</title>' + BASE_HEAD + '</head><body>' +
'<header><div class="container nav"><a href="/" class="logo">Fashenglish</a></div></header>' +
'<section class="section"><div class="container"><h2 id="courseTitle">در حال بارگذاری...</h2>' +
'<div class="player-wrap"><video id="player" controls controlsList="nodownload" oncontextmenu="return false" playsinline></video></div>' +
'<ul id="videoList" class="video-list"></ul><p id="err" class="msg"></p></div></section>' +
'<script>const params=new URLSearchParams(location.search);const cid=params.get("id");const player=document.getElementById("player");' +
'async function load(){const r=await fetch("/api/courses/"+cid+"/videos");if(!r.ok){const j=await r.json().catch(()=>({}));document.getElementById("err").textContent=j.error||"خطا";return;}' +
'const data=await r.json();const videos=data.videos;const list=document.getElementById("videoList");if(!videos.length){list.innerHTML="<li>هنوز ویدئویی آپلود نشده</li>";return;}' +
'videos.forEach((v,i)=>{const li=document.createElement("li");li.textContent=v.title;li.onclick=()=>{player.src="/api/videos/"+v.id+"/stream";player.play();};list.appendChild(li);if(i===0)player.src="/api/videos/"+v.id+"/stream";});}' +
'load();</script></body></html>');
});

app.get('/admin', (req, res) => {
  res.send('<!DOCTYPE html><html lang="fa" dir="rtl"><head><title>پنل مدیریت | Fashenglish</title>' + BASE_HEAD + '</head><body>' +
'<header><div class="container nav"><a href="/" class="logo">Fashenglish</a><span style="color:var(--text-muted);font-size:13px">پنل مدیریت</span></div></header>' +
'<section class="section"><div class="container"><h2>پنل مدیریت</h2>' +
'<div id="notAdmin" class="hidden" style="text-align:center;padding:40px"><p style="color:#ef4444">شما ادمین نیستید.</p><a href="/" class="btn primary" style="margin-top:20px">بازگشت</a></div>' +
'<div id="panel" class="hidden">' +
'<div class="tabs" style="margin-bottom:30px; background:var(--glass-bg); padding:10px; border-radius:12px;"><button data-tab="courses" class="active">دوره‌ها</button><button data-tab="videos">ویدئوها</button><button data-tab="enroll">ثبت‌نام‌ها و اشتراک</button><button data-tab="lessons">درس‌ها</button><button data-tab="books">کتاب‌ها</button><button data-tab="yt">یوتیوب</button><button data-tab="comments">نظرات</button></div>' +
'<div data-panel="courses"><div class="card"><h3>افزودن دوره جدید</h3><form id="courseForm" class="form" style="margin:0; padding:0; border:none; background:none;">' +
'<input name="title" placeholder="عنوان دوره" required><input name="description" placeholder="توضیح کوتاه"><input name="price" type="number" placeholder="قیمت تومان" required>' +
'<select name="type"><option value="video">دوره ویدئویی</option><option value="telegram">دوره تلگرامی</option></select>' +
'<input name="telegram_link" placeholder="لینک کانال تلگرام (برای دوره تلگرامی)"><button class="btn primary" type="submit">افزودن</button></form></div><div id="courseAdminList" style="margin-top:30px"></div></div>' +
'<div data-panel="videos" class="hidden"><div class="card"><h3>آپلود ویدئو</h3><form id="videoForm" class="form" style="margin:0; padding:0; border:none; background:none;">' +
'<select name="course_id" id="videoCourseSel" required></select><input name="title" placeholder="عنوان ویدئو" required><input name="video" type="file" accept="video/*" required style="padding:10px;">' +
'<button class="btn primary" type="submit">آپلود</button></form><p id="videoMsg" class="msg"></p></div><div id="videoListAdmin" style="margin-top:30px"></div></div>' +
'<div data-panel="enroll" class="hidden"><h3 style="margin-bottom:20px">مدیریت ثبت‌نام‌ها و اشتراک‌ها</h3><div id="enrollList"></div></div>' +
'<div data-panel="lessons" class="hidden"><div class="card"><h3>افزودن درس رایگان</h3><form id="lessonForm" class="form" style="margin:0; padding:0; border:none; background:none;">' +
'<input name="title" placeholder="عنوان" required><select name="type"><option value="text">متن</option><option value="video">ویدئو لینک</option></select>' +
'<textarea name="content" rows="4" placeholder="متن یا لینک ویدئو" required></textarea><button class="btn primary" type="submit">افزودن</button></form></div><div id="lessonAdminList" style="margin-top:30px"></div></div>' +
'<div data-panel="books" class="hidden"><div class="card"><h3>آپلود کتاب PDF</h3><form id="bookForm" class="form" style="margin:0; padding:0; border:none; background:none;">' +
'<input name="title" placeholder="عنوان کتاب" required><input name="pdf" type="file" accept=".pdf" required style="padding:10px;"><button class="btn primary" type="submit">آپلود</button></form></div><div id="bookAdminList" style="margin-top:30px"></div></div>' +
'<div data-panel="yt" class="hidden"><div class="card"><h3>افزودن لینک یوتیوب</h3><form id="ytForm" class="form" style="margin:0; padding:0; border:none; background:none;">' +
'<input name="title" placeholder="عنوان" required><input name="url" placeholder="https://youtube.com/..." required><button class="btn primary" type="submit">افزودن</button></form></div><div id="ytAdminList" style="margin-top:30px"></div></div>' +
'<div data-panel="comments" class="hidden"><h3 style="margin-bottom:20px">نظرات</h3><div id="commentAdminList"></div></div>' +
'</div></div></section>' +
'<script>' + ADMIN_JS + '</script></body></html>');
});

const ADMIN_JS = "const $=s=>document.querySelector(s);" +
"document.querySelectorAll('.tabs button').forEach(b=>b.onclick=()=>{document.querySelectorAll('.tabs button').forEach(x=>x.classList.remove('active'));b.classList.add('active');document.querySelectorAll('[data-panel]').forEach(p=>p.classList.toggle('hidden',p.dataset.panel!==b.dataset.tab));});" +
"async function init(){const me=await fetch('/api/me').then(x=>x.json());if(!me.loggedIn||!me.isAdmin){$('#notAdmin').classList.remove('hidden');return;}$('#panel').classList.remove('hidden');loadAll();}" +
"function loadAll(){loadCourses();loadVideoCourses();loadEnroll();loadLessons();loadBooks();loadYt();loadComments();}" +
"async function loadCourses(){const r=await fetch('/api/courses').then(x=>x.json());const box=$('#courseAdminList');box.innerHTML='<table style=\"width:100%; border-collapse:collapse;\"><tr style=\"border-bottom:1px solid var(--glass-border);\"><th style=\"padding:12px; text-align:right;\">عنوان</th><th style=\"padding:12px; text-align:right;\">قیمت</th><th style=\"padding:12px; text-align:right;\">نوع</th><th style=\"padding:12px; text-align:right;\">عملیات</th></tr>'+r.courses.map(c=>'<tr style=\"border-bottom:1px solid rgba(255,255,255,0.05);\"><td style=\"padding:12px;\">'+c.title+'</td><td style=\"padding:12px;\">'+c.price+'</td><td style=\"padding:12px;\">'+(c.type==='video'?'ویدئویی':'تلگرامی')+'</td><td style=\"padding:12px;\"><button class=\"btn danger\" style=\"padding:6px 12px; font-size:12px;\" onclick=\"delCourse('+c.id+')\">حذف</button></td></tr>').join('')+'</table>';}" +
"async function loadVideoCourses(){const r=await fetch('/api/courses').then(x=>x.json());const sel=$('#videoCourseSel');sel.innerHTML=r.courses.map(c=>'<option value=\"'+c.id+'\">'+c.title+'</option>').join('');const box=$('#videoListAdmin');box.innerHTML='';for(const c of r.courses){const vs=await fetch('/api/courses/'+c.id+'/videos').then(x=>x.json()).catch(()=>({videos:[]}));if(vs.videos&&vs.videos.length){const t=document.createElement('div');t.className='card';t.style.marginTop='16px';t.innerHTML='<h4 style=\"margin-bottom:12px;color:var(--primary-light);\">'+c.title+'</h4><ul style=\"list-style:none;\">'+vs.videos.map(v=>'<li style=\"display:flex; justify-content:space-between; align-items:center; padding:8px 0; border-bottom:1px solid rgba(255,255,255,0.05);\">'+v.title+' <button class=\"btn danger\" style=\"padding:4px 10px; font-size:12px;\" onclick=\"delVideo('+v.id+')\">حذف</button></li>').join('')+'</ul>';box.appendChild(t);}}}" +
"async function loadEnroll(){const r=await fetch('/api/admin/enrollments').then(x=>x.json());const box=$('#enrollList');if(!r.length){box.innerHTML='<p style=\"color:var(--text-muted);\">هنوز درخواستی نیست</p>';return;}box.innerHTML='<table style=\"width:100%; border-collapse:collapse;\"><tr style=\"border-bottom:1px solid var(--glass-border);\"><th style=\"padding:12px; text-align:right;\">ایمیل</th><th style=\"padding:12px; text-align:right;\">دوره</th><th style=\"padding:12px; text-align:right;\">وضعیت</th><th style=\"padding:12px; text-align:right;\">اشتراک</th><th style=\"padding:12px; text-align:right;\">عملیات</th></tr>'+r.map(e=>'<tr style=\"border-bottom:1px solid rgba(255,255,255,0.05);\"><td style=\"padding:12px;\">'+e.email+'</td><td style=\"padding:12px;\">'+e.course+'</td><td style=\"padding:12px;\"><span style=\"padding:4px 10px; border-radius:20px; font-size:12px; background:'+(e.status==='paid'?'rgba(34,197,94,0.2)':e.status==='rejected'?'rgba(239,68,68,0.2)':'rgba(234,179,8,0.2)')+'; color:'+(e.status==='paid'?'#22c55e':e.status==='rejected'?'#ef4444':'#eab308')+';\">'+e.status+'</span></td><td style=\"padding:12px;\"><span class=\"badge '+(e.sub_type||'')+'\">'+(e.sub_type? e.sub_type.toUpperCase() : 'عادی')+'</span></td><td style=\"padding:12px;\">" +
"<button class=\"btn primary\" style=\"padding:4px 8px; font-size:12px;\" onclick=\"enrollAction('+e.user_id+','+e.course_id+',\\'approve\\')\">تایید دوره</button> " +
"<button class=\"btn danger\" style=\"padding:4px 8px; font-size:12px;\" onclick=\"enrollAction('+e.user_id+','+e.course_id+',\\'reject\\')\">رد دوره</button> <br><br>" +
"<button class=\"btn primary\" style=\"padding:4px 8px; font-size:12px; background:var(--primary);\" onclick=\"setSub('+e.user_id+',\\'premium\\')\">Premium</button> " +
"<button class=\"btn primary\" style=\"padding:4px 8px; font-size:12px; background:gold; color:black;\" onclick=\"setSub('+e.user_id+',\\'vip\\')\">VIP</button> " +
"<button class=\"btn outline\" style=\"padding:4px 8px; font-size:12px;\" onclick=\"setSub('+e.user_id+',\\'none\\')\">حذف اشتراک</button>" +
"</td></tr>').join('')+'</table>';}" +
"async function loadLessons(){const r=await fetch('/api/lessons').then(x=>x.json());const box=$('#lessonAdminList');box.innerHTML='<table style=\"width:100%; border-collapse:collapse;\"><tr style=\"border-bottom:1px solid var(--glass-border);\"><th style=\"padding:12px; text-align:right;\">عنوان</th><th style=\"padding:12px; text-align:right;\">نوع</th><th style=\"padding:12px; text-align:right;\">عملیات</th></tr>'+r.map(l=>'<tr style=\"border-bottom:1px solid rgba(255,255,255,0.05);\"><td style=\"padding:12px;\">'+l.title+'</td><td style=\"padding:12px;\">'+(l.type==='text'?'متن':'ویدئو')+'</td><td style=\"padding:12px;\"><button class=\"btn danger\" style=\"padding:6px 12px; font-size:12px;\" onclick=\"delLesson('+l.id+')\">حذف</button></td></tr>').join('')+'</table>';}" +
"async function loadBooks(){const r=await fetch('/api/books').then(x=>x.json());const box=$('#bookAdminList');box.innerHTML='<table style=\"width:100%; border-collapse:collapse;\"><tr style=\"border-bottom:1px solid var(--glass-border);\"><th style=\"padding:12px; text-align:right;\">عنوان</th><th style=\"padding:12px; text-align:right;\">عملیات</th></tr>'+r.map(b=>'<tr style=\"border-bottom:1px solid rgba(255,255,255,0.05);\"><td style=\"padding:12px;\">'+b.title+'</td><td style=\"padding:12px;\"><a class=\"btn outline\" style=\"padding:6px 12px; font-size:12px;\" href=\"/api/books/'+b.id+'/download\">دانلود</a> <button class=\"btn danger\" style=\"padding:6px 12px; font-size:12px;\" onclick=\"delBook('+b.id+')\">حذف</button></td></tr>').join('')+'</table>';}" +
"async function loadYt(){const r=await fetch('/api/youtube').then(x=>x.json());const box=$('#ytAdminList');box.innerHTML='<table style=\"width:100%; border-collapse:collapse;\"><tr style=\"border-bottom:1px solid var(--glass-border);\"><th style=\"padding:12px; text-align:right;\">عنوان</th><th style=\"padding:12px; text-align:right;\">لینک</th><th style=\"padding:12px; text-align:right;\">عملیات</th></tr>'+r.map(y=>'<tr style=\"border-bottom:1px solid rgba(255,255,255,0.05);\"><td style=\"padding:12px;\">'+y.title+'</td><td style=\"padding:12px;\"><a href=\"'+y.url+'\" target=\"_blank\" style=\"color:var(--primary-light);\">بازکردن</a></td><td style=\"padding:12px;\"><button class=\"btn danger\" style=\"padding:6px 12px; font-size:12px;\" onclick=\"delYt('+y.id+')\">حذف</button></td></tr>').join('')+'</table>';}" +
"async function loadComments(){const r=await fetch('/api/admin/comments').then(x=>x.json());const box=$('#commentAdminList');box.innerHTML='<table style=\"width:100%; border-collapse:collapse;\"><tr style=\"border-bottom:1px solid var(--glass-border);\"><th style=\"padding:12px; text-align:right;\">نام</th><th style=\"padding:12px; text-align:right;\">متن</th><th style=\"padding:12px; text-align:right;\">وضعیت</th><th style=\"padding:12px; text-align:right;\">عملیات</th></tr>'+r.map(c=>'<tr style=\"border-bottom:1px solid rgba(255,255,255,0.05);\"><td style=\"padding:12px;\">'+c.name+'</td><td style=\"padding:12px;\">'+c.body+'</td><td style=\"padding:12px;\">'+(c.approved?'تایید':'در انتظار')+'</td><td style=\"padding:12px;\">'+(c.approved?'':'<button class=\"btn primary\" style=\"padding:6px 12px; font-size:12px;\" onclick=\"approveComment('+c.id+')\">تایید</button> ')+'<button class=\"btn danger\" style=\"padding:6px 12px; font-size:12px;\" onclick=\"delComment('+c.id+')\">حذف</button></td></tr>').join('')+'</table>';}" +
"$('#courseForm').onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target);await fetch('/api/courses',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:f.get('title'),description:f.get('description'),price:+f.get('price'),type:f.get('type'),telegram_link:f.get('telegram_link')})});e.target.reset();loadCourses();loadVideoCourses();};" +
"$('#videoForm').onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target);const r=await fetch('/api/courses/'+f.get('course_id')+'/videos',{method:'POST',body:f}).then(x=>x.json());const msg=$('#videoMsg');if(r.ok){msg.textContent='آپلود شد';msg.classList.add('ok');e.target.reset();loadVideoCourses();}else{msg.textContent=r.error;msg.classList.remove('ok');}};" +
"$('#lessonForm').onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target);await fetch('/api/lessons',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:f.get('title'),type:f.get('type'),content:f.get('content')})});e.target.reset();loadLessons();};" +
"$('#bookForm').onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target);await fetch('/api/books',{method:'POST',body:f});e.target.reset();loadBooks();};" +
"$('#ytForm').onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target);await fetch('/api/youtube',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:f.get('title'),url:f.get('url')})});e.target.reset();loadYt();};" +
"window.delCourse=async id=>{if(!confirm('حذف شود؟'))return;await fetch('/api/courses/'+id,{method:'DELETE'});loadCourses();loadVideoCourses();};" +
"window.delVideo=async id=>{if(!confirm('حذف شود؟'))return;await fetch('/api/videos/'+id,{method:'DELETE'});loadVideoCourses();};" +
"window.delLesson=async id=>{if(!confirm('حذف شود؟'))return;await fetch('/api/lessons/'+id,{method:'DELETE'});loadLessons();};" +
"window.delBook=async id=>{if(!confirm('حذف شود؟'))return;await fetch('/api/books/'+id,{method:'DELETE'});loadBooks();};" +
"window.delYt=async id=>{if(!confirm('حذف شود؟'))return;await fetch('/api/youtube/'+id,{method:'DELETE'});loadYt();};" +
"window.enrollAction=async(uid,cid,action)=>{await fetch('/api/admin/enroll/'+uid+'/'+cid+'/'+action,{method:'POST'});loadEnroll();};" +
"window.setSub=async(uid,type)=>{if(!confirm('آیا از تغییر اشتراک این کاربر مطمئن هستید؟'))return;await fetch('/api/admin/set-sub/'+uid+'/'+type,{method:'POST'});loadEnroll();};" +
"window.approveComment=async id=>{await fetch('/api/admin/comments/'+id+'/approve',{method:'POST'});loadComments();};" +
"window.delComment=async id=>{if(!confirm('حذف شود؟'))return;await fetch('/api/admin/comments/'+id,{method:'DELETE'});loadComments();};" +
"init();";

app.listen(PORT, () => {
  console.log('');
  console.log('🎉 ============================================');
  console.log('   سایت Fashenglish با موفقیت اجرا شد!');
  console.log('   http://localhost:' + PORT);
  console.log('   ادمین: ' + (process.env.ADMIN_EMAIL || '-'));
  console.log('   رمز: ' + (process.env.ADMIN_PASS || '-'));
  console.log('   تلگرام: ' + TELEGRAM_ID);
  console.log('🎉 ============================================');
  console.log('');
});
