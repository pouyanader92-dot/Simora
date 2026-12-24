const express = require('express');
const path = require('path');
const crypto = require('crypto');

// برای اجرای محلی؛ روی Render متغیرها از تنظیمات سرویس می‌آیند.
try { process.loadEnvFile(path.join(__dirname, '.env')); } catch { /* فایل .env اختیاری است */ }

const config = require('./config');
const APP_PASSWORD = process.env.APP_PASSWORD || config.password;
const JSONBIN_MASTER_KEY = process.env.JSONBIN_MASTER_KEY || config.jsonbinMasterKey;
const JSONBIN_BIN_ID = process.env.JSONBIN_BIN_ID || config.jsonbinBinId;
const STORAGE = JSONBIN_MASTER_KEY && JSONBIN_BIN_ID ? 'jsonbin' : 'browser';
if (!APP_PASSWORD) {
  console.error('رمز ورود در config.js تنظیم نشده است');
  process.exit(1);
}

const PORT = process.env.PORT || 3000;
const API = process.env.JSONBIN_URL || 'https://api.jsonbin.io/v3';
const SESSION_MS = 12 * 60 * 60 * 1000;
// با هر راه‌اندازی مجدد سرور، ورودهای قبلی باطل می‌شوند.
const SECRET = crypto.randomBytes(32);

const app = express();
app.set('trust proxy', 1); // Render پشت پراکسی است
app.use(express.json({ limit: '90kb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  next();
});

/* ---------- ورود ---------- */
const sign = (v) => crypto.createHmac('sha256', SECRET).update(v).digest('base64url');
const hash = (v) => crypto.createHash('sha256').update(String(v)).digest();

function isLoggedIn(req) {
  const match = /(?:^|;\s*)session=([^;]+)/.exec(req.headers.cookie || '');
  if (!match) return false;
  const [expires, mac] = match[1].split('.');
  if (!expires || !mac) return false;
  const good = sign(expires);
  return mac.length === good.length &&
    crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(good)) &&
    Number(expires) > Date.now();
}

function setCookie(req, res, value, maxAge) {
  res.setHeader('Set-Cookie',
    `session=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}` + (req.secure ? '; Secure' : ''));
}

// محدودیت تلاش ناموفق: ۸ بار در ۱۵ دقیقه برای هر IP
const attempts = new Map();

app.post('/api/login', (req, res) => {
  const now = Date.now();
  let entry = attempts.get(req.ip);
  if (!entry || entry.until < now) entry = { count: 0, until: now + 15 * 60 * 1000 };
  if (entry.count >= 8) return res.status(429).json({ error: 'تلاش زیاد بود؛ چند دقیقه بعد امتحان کنید' });

  const expected = APP_PASSWORD.startsWith('sha256:') ? Buffer.from(APP_PASSWORD.slice(7), 'hex') : hash(APP_PASSWORD);
  if (!crypto.timingSafeEqual(hash(req.body?.password ?? ''), expected)) {
    entry.count += 1;
    attempts.set(req.ip, entry);
    return res.status(401).json({ error: 'رمز عبور اشتباه است' });
  }
  attempts.delete(req.ip);
  const expires = String(now + SESSION_MS);
  setCookie(req, res, `${expires}.${sign(expires)}`, SESSION_MS / 1000);
  res.json({ ok: true });
});

app.post('/api/logout', (req, res) => {
  setCookie(req, res, '', 0);
  res.json({ ok: true });
});

/* ---------- JSONBin ---------- */
async function jsonbin(method, url, body, extraHeaders) {
  const response = await fetch(API + url, {
    method,
    headers: {
      'X-Master-Key': JSONBIN_MASTER_KEY,
      ...(body ? { 'Content-Type': 'application/json' } : {}),
      ...extraHeaders
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(15000)
  });
  const json = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(`JSONBin ${response.status}: ${json.message || ''}`);
    error.status = response.status;
    throw error;
  }
  return json;
}

async function readIndex() {
  const { record } = await jsonbin('GET', `/b/${JSONBIN_BIN_ID}/latest`);
  // اگر bin محتوای دیگری دارد، رویش نمی‌نویسیم.
  if (!record || !Array.isArray(record.candidates)) {
    throw new Error('bin فهرست باید به شکل {"candidates":[]} باشد');
  }
  return record;
}
const writeIndex = (index) => jsonbin('PUT', `/b/${JSONBIN_BIN_ID}`, index);

// نوشتن‌ها پشت سر هم انجام می‌شوند تا دو ذخیره‌ی هم‌زمان فهرست را خراب نکنند.
let queue = Promise.resolve();
function locked(task) {
  const run = queue.then(task);
  queue = run.catch(() => {});
  return run;
}

/* ---------- کاندیداها ---------- */
const SCORES = ['skill', 'creativity', 'responsibility', 'teamwork', 'discipline', 'motivation', 'learning'];

function cleanData(input) {
  const data = {};
  for (const [key, value] of Object.entries(input || {})) {
    if (key === 'signature') continue;
    if (typeof value === 'string') data[key] = value;
    else if (Array.isArray(value)) data[key] = value.filter((v) => typeof v === 'string');
  }
  for (const name of SCORES) {
    const key = 'score-' + name;
    if (!data[key]) continue;
    const n = Math.round(Number(data[key]));
    data[key] = Number.isFinite(n) ? String(Math.min(10, Math.max(1, n))) : '';
  }
  return data;
}

function summary(id, data) {
  return {
    id,
    name: String(data.candidateName || '').slice(0, 80),
    date: String(data.interviewDate || '').slice(0, 10),
    total: SCORES.reduce((sum, n) => sum + (Number(data['score-' + n]) || 0), 0),
    result: String(data.result || '').slice(0, 20),
    updatedAt: new Date().toISOString()
  };
}

const api = express.Router();
api.use((req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  if (!isLoggedIn(req)) return res.status(401).json({ error: 'دوباره وارد شوید' });
  next();
});

api.get('/config', (req, res) => res.json({ storage: STORAGE }));

// بانک سؤال فقط بعد از ورود در دسترس است و برای هر مهارت ۳۰۰ سؤال دارد
// (۱۰۰ آسان، ۱۰۰ متوسط، ۱۰۰ سخت). سؤال‌ها مهارت‌به‌مهارت فرستاده می‌شوند
// تا کل بانک ۴۵۰۰ سؤالی یکجا لود نشود.
const QUESTIONS = require('./views/questions.json');
const LEVELS = ['easy', 'medium', 'hard'];

api.get('/questions', (req, res) => {
  const counts = {};
  for (const [skill, levels] of Object.entries(QUESTIONS)) {
    counts[skill] = Object.fromEntries(LEVELS.map((level) => [level, (levels[level] || []).length]));
  }
  res.json(counts);
});

api.get('/questions/:skill/:level', (req, res) => {
  const { skill, level } = req.params;
  if (!Object.hasOwn(QUESTIONS, skill) || !LEVELS.includes(level)) {
    return res.status(404).json({ error: 'این مهارت یا سطح سؤال وجود ندارد' });
  }
  res.json(QUESTIONS[skill][level]);
});

const route = (handler) => (req, res, next) => handler(req, res).catch(next);

// فقط شناسه‌هایی که در فهرست هستند قابل خواندن/تغییرند.
function findEntry(index, id) {
  const position = index.candidates.findIndex((c) => c.id === id);
  if (position === -1) {
    const error = new Error('not found');
    error.status = 404;
    error.expose = 'این کاندید پیدا نشد';
    throw error;
  }
  return position;
}

api.get('/candidates', route(async (req, res) => {
  res.json((await readIndex()).candidates);
}));

api.get('/candidates/:id', route(async (req, res) => {
  findEntry(await readIndex(), req.params.id);
  const { record } = await jsonbin('GET', `/b/${encodeURIComponent(req.params.id)}/latest`);
  res.json(record);
}));

api.post('/candidates', route((req, res) => locked(async () => {
  const data = cleanData(req.body?.data);
  if (!data.candidateName?.trim()) return res.status(400).json({ error: 'نام کاندید را وارد کنید' });
  const index = await readIndex();
  const { metadata } = await jsonbin('POST', '/b', data, { 'X-Bin-Private': 'true', 'X-Bin-Name': 'simora-candidate' });
  index.candidates.unshift(summary(metadata.id, data));
  try {
    await writeIndex(index);
  } catch (error) {
    await jsonbin('DELETE', `/b/${metadata.id}`).catch(() => {});
    throw error;
  }
  res.status(201).json({ id: metadata.id });
})));

api.put('/candidates/:id', route((req, res) => locked(async () => {
  const data = cleanData(req.body?.data);
  if (!data.candidateName?.trim()) return res.status(400).json({ error: 'نام کاندید را وارد کنید' });
  const index = await readIndex();
  const position = findEntry(index, req.params.id);
  await jsonbin('PUT', `/b/${encodeURIComponent(req.params.id)}`, data);
  index.candidates[position] = summary(req.params.id, data);
  await writeIndex(index);
  res.json({ id: req.params.id });
})));

api.delete('/candidates/:id', route((req, res) => locked(async () => {
  const index = await readIndex();
  index.candidates.splice(findEntry(index, req.params.id), 1);
  await writeIndex(index);
  await jsonbin('DELETE', `/b/${encodeURIComponent(req.params.id)}`).catch((e) => console.error(e.message));
  res.json({ ok: true });
})));

app.use('/api', api);

/* ---------- صفحه‌ها ---------- */
app.get('/health', (req, res) => {
  res.json({ ok: true, app: 'simora-interview-form' });
});

app.get(['/', '/index.html'], (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(__dirname, 'views', isLoggedIn(req) ? 'app.html' : 'login.html'));
});

app.use(express.static(path.join(__dirname, 'public'), { maxAge: '1h', index: false }));

app.use((req, res) => res.redirect('/'));

app.use((error, req, res, next) => {
  console.error(error.message);
  if (error.type === 'entity.too.large') return res.status(413).json({ error: 'حجم متن‌ها زیاد است' });
  if (error.expose && typeof error.expose === 'string') return res.status(error.status).json({ error: error.expose });
  res.status(502).json({ error: 'ارتباط با دیتابیس برقرار نشد' });
});

app.listen(PORT, () => {
  console.log(`Simora interview form: http://localhost:${PORT}`);
});
