require('dotenv').config();
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;

// 🧠 إعداد الاتصال بقاعدة البيانات Neon
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
});

const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'password';
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || '';
const JWT_SECRET = process.env.JWT_SECRET || 'change-me-to-a-secret';

app.use(cors());
app.use(express.json());
app.use(helmet());
app.set('trust proxy', 1);

// 🧱 إنشاء الجداول لو مش موجودة
(async () => {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      name TEXT,
      password TEXT NOT NULL,
      role TEXT DEFAULT 'user',
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS subscriptions (
      id SERIAL PRIMARY KEY,
      email TEXT,
      full_name TEXT,
      package TEXT,
      duration TEXT,
      price TEXT,
      status TEXT DEFAULT 'pending',
      created_at TIMESTAMP DEFAULT NOW(),
      updated_at TIMESTAMP
    );
  `);
})();

// 📌 Rate Limiter
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 6,
  message: { ok: false, message: 'Too many login attempts, try again later.' },
});

// 🧩 Middleware للتحقق من التوكن
function requireAuth(req, res, next) {
  const auth = req.headers.authorization || '';
  const parts = auth.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') return res.status(401).json({ ok: false, message: 'missing token' });
  try {
    const payload = jwt.verify(parts[1], JWT_SECRET);
    req.user = payload;
    next();
  } catch (err) {
    return res.status(401).json({ ok: false, message: 'invalid token' });
  }
}

// 🧾 إنشاء اشتراك جديد
app.post('/api/subscriptions', async (req, res) => {
  const { email, fullName, package, duration, price } = req.body;
  try {
    const result = await pool.query(
      `INSERT INTO subscriptions (email, full_name, package, duration, price) 
       VALUES ($1, $2, $3, $4, $5) RETURNING *`,
      [email, fullName, package, duration, price]
    );
    res.status(201).json({ ok: true, entry: result.rows[0] });
  } catch (err) {
    console.error('Insert error:', err);
    res.status(500).json({ ok: false, message: 'DB error' });
  }
});

// 🧾 عرض الاشتراكات الخاصة بالمستخدم
app.get('/api/subscriptions/me', requireAuth, async (req, res) => {
  const email = req.user.email;
  try {
    const result = await pool.query(`SELECT * FROM subscriptions WHERE email = $1 ORDER BY created_at DESC`, [email]);
    res.json({ ok: true, list: result.rows });
  } catch (err) {
    res.status(500).json({ ok: false, message: 'DB error' });
  }
});

// 🧑‍💻 عرض كل الاشتراكات (أدمن فقط)
app.get('/api/subscriptions', requireAuth, async (req, res) => {
  const payload = req.user || {};
  if (!(payload.username === ADMIN_USER || payload.role === 'admin')) return res.status(403).json({ ok: false, message: 'forbidden' });
  try {
    const result = await pool.query(`SELECT * FROM subscriptions ORDER BY created_at DESC`);
    res.json({ ok: true, list: result.rows });
  } catch (err) {
    res.status(500).json({ ok: false, message: 'DB error' });
  }
});

// ✅ تحديث حالة اشتراك (أدمن)
app.post('/api/subscriptions/:id/status', requireAuth, async (req, res) => {
  const id = req.params.id;
  const { status } = req.body;
  const payload = req.user || {};
  if (!(payload.username === ADMIN_USER || payload.role === 'admin')) return res.status(403).json({ ok: false, message: 'forbidden' });

  if (!['pending', 'approved', 'rejected'].includes(status)) return res.status(400).json({ ok: false, message: 'invalid status' });

  try {
    const result = await pool.query(
      `UPDATE subscriptions SET status = $1, updated_at = NOW() WHERE id = $2 RETURNING *`,
      [status, id]
    );
    res.json({ ok: true, entry: result.rows[0] });
  } catch (err) {
    res.status(500).json({ ok: false, message: 'DB error' });
  }
});

// 🧍 تسجيل مستخدم جديد
app.post('/api/users/register', async (req, res) => {
  const { email, password, name } = req.body || {};
  if (!email || !password) return res.status(400).json({ ok: false, message: 'email & password required' });

  try {
    const hashed = await bcrypt.hash(password, 10);
    const role = (ADMIN_EMAIL && email.toLowerCase() === ADMIN_EMAIL.toLowerCase()) ? 'admin' : 'user';
    const result = await pool.query(
      `INSERT INTO users (email, name, password, role) VALUES ($1, $2, $3, $4) RETURNING *`,
      [email, name, hashed, role]
    );
    const user = result.rows[0];
    const token = jwt.sign({ email: user.email, id: user.id, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '12h' });
    res.status(201).json({ ok: true, token });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ ok: false, message: 'email already registered' });
    res.status(500).json({ ok: false, message: 'DB error' });
  }
});

// 🔐 تسجيل دخول مستخدم
app.post('/api/users/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ ok: false, message: 'email & password required' });

  try {
    const result = await pool.query(`SELECT * FROM users WHERE email = $1`, [email]);
    const user = result.rows[0];
    if (!user) return res.status(401).json({ ok: false, message: 'invalid credentials' });

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(401).json({ ok: false, message: 'invalid credentials' });

    const token = jwt.sign({ email: user.email, id: user.id, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '12h' });
    res.json({ ok: true, token });
  } catch (err) {
    res.status(500).json({ ok: false, message: 'DB error' });
  }
});

// 🔑 دخول أدمن
app.post('/api/auth/login', authLimiter, (req, res) => {
  const { username, password } = req.body || {};
  if (username === ADMIN_USER && password === ADMIN_PASS) {
    const token = jwt.sign({ username }, JWT_SECRET, { expiresIn: '12h' });
    return res.json({ ok: true, token });
  }
  res.status(401).json({ ok: false, message: 'invalid credentials' });
});

// 🩺 اختبار السيرفر
app.get('/api/ping', (req, res) => res.json({ ok: true }));

// 🚀 تشغيل السيرفر
app.listen(PORT, () => console.log(`✅ Server running on http://localhost:${PORT}`));
