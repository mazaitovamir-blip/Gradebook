// Школьный журнал v2. Запуск: node server.js
// Переменные окружения: PORT, TEACHER_CODE (по умолчанию "teacher"), DATABASE_URL (Neon/Postgres)
// ВАЖНО: схема хранения НЕ менялась — всё лежит в таблице store (id=1, data jsonb),
// новые поля (предмет учителя, тип оценки, макс. балл) добавляются поверх старых данных.
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const PORT = process.env.PORT || 3000;
const CODE = process.env.TEACHER_CODE || 'teacher';
const DB = path.join(process.env.DATA_DIR || __dirname, 'db.json');

let db = { users: [], grades: [], sessions: {} };
let pool = null;
if (process.env.DATABASE_URL) {
  const { Pool } = require('pg');
  pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false }, max: 3 });
}

// Старые оценки (1–5) приводим к новой модели, ничего не удаляя: старое поле value остаётся.
function normGrade(g) {
  if (g.kind && g.max) return;
  g.kind = g.kind || 'current';
  g.score = g.score != null ? g.score : g.value;
  g.max = g.max || 5;
}

async function init() {
  if (pool) {
    await pool.query('create table if not exists store (id int primary key, data jsonb not null)');
    const r = await pool.query('select data from store where id = 1');
    if (r.rows[0]) db = Object.assign(db, r.rows[0].data);
  } else {
    try { db = Object.assign(db, JSON.parse(fs.readFileSync(DB, 'utf8'))); } catch (e) {}
  }
  db.users = db.users || []; db.grades = db.grades || []; db.sessions = db.sessions || {};
  db.grades.forEach(normGrade);
}

let chain = Promise.resolve();
function save() {
  if (!pool) {
    fs.writeFileSync(DB + '.tmp', JSON.stringify(db, null, 1));
    fs.renameSync(DB + '.tmp', DB);
    return Promise.resolve();
  }
  const snap = JSON.stringify(db);
  chain = chain
    .then(() => pool.query('insert into store (id, data) values (1, $1) on conflict (id) do update set data = excluded.data', [snap]))
    .catch(e => console.error('Ошибка сохранения:', e.message));
  return chain;
}

function hash(pw, salt) { return crypto.scryptSync(pw, salt, 32); }
function send(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((ok, no) => {
    let d = '';
    req.on('data', c => { d += c; if (d.length > 10000) { no(new Error('big')); req.destroy(); } });
    req.on('end', () => { try { ok(d ? JSON.parse(d) : {}); } catch (e) { no(e); } });
  });
}
const pub = u => ({ id: u.id, role: u.role, name: u.name, surname: u.surname, subject: u.subject || '' });
const clean = s => String(s || '').trim().slice(0, 40);
const note = s => String(s || '').trim().slice(0, 200);
async function startSession(user) {
  const token = crypto.randomBytes(24).toString('hex');
  db.sessions[token] = user.id;
  await save();
  return { token, user: pub(user) };
}

const server = http.createServer(async (req, res) => {
  try {
    const p = new URL(req.url, 'http://x').pathname;
    if (req.method === 'GET' && (p === '/' || p === '/index.html')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(fs.readFileSync(path.join(__dirname, 'index.html')));
    }
    if (!p.startsWith('/api/')) return send(res, 404, { error: 'Не найдено' });

    const token = (req.headers.authorization || '').replace('Bearer ', '');
    const user = db.users.find(u => u.id === db.sessions[token]);
    const body = req.method === 'POST' ? await readBody(req) : {};

    if (req.method === 'POST' && p === '/api/register') {
      const role = body.role, name = clean(body.name), surname = clean(body.surname), pw = String(body.password || '');
      if (!['student', 'teacher'].includes(role)) return send(res, 400, { error: 'Неверная роль' });
      if (!name || !surname) return send(res, 400, { error: 'Укажите имя и фамилию' });
      if (pw.length < 4) return send(res, 400, { error: 'Пароль: минимум 4 символа' });
      if (role === 'teacher' && String(body.code || 'teacher').trim() !== CODE)
        return send(res, 403, { error: 'Неверный код учителя' });
      const subject = role === 'teacher' ? clean(body.subject) : '';
      if (role === 'teacher' && !subject) return send(res, 400, { error: 'Укажите ваш предмет' });
      if (db.users.some(u => u.role === role && u.name.toLowerCase() === name.toLowerCase() && u.surname.toLowerCase() === surname.toLowerCase()))
        return send(res, 409, { error: 'Такой пользователь уже зарегистрирован' });
      const salt = crypto.randomBytes(16).toString('hex');
      const u = { id: crypto.randomUUID(), role, name, surname, salt, hash: hash(pw, salt).toString('hex') };
      if (subject) u.subject = subject;
      db.users.push(u);
      return send(res, 200, await startSession(u));
    }

    if (req.method === 'POST' && p === '/api/login') {
      const name = clean(body.name).toLowerCase(), surname = clean(body.surname).toLowerCase();
      const u = db.users.find(x => x.role === body.role && x.name.toLowerCase() === name && x.surname.toLowerCase() === surname);
      const ok = u && crypto.timingSafeEqual(hash(String(body.password || ''), u.salt), Buffer.from(u.hash, 'hex'));
      if (!ok) return send(res, 401, { error: 'Неверное имя, фамилия или пароль' });
      return send(res, 200, await startSession(u));
    }

    if (!user) return send(res, 401, { error: 'Нужно войти' });

    if (req.method === 'POST' && p === '/api/logout') {
      delete db.sessions[token]; await save();
      return send(res, 200, { ok: true });
    }
    if (req.method === 'GET' && p === '/api/me') return send(res, 200, pub(user));

    // Настройки учителя: смена предмета (влияет только на новые оценки)
    if (req.method === 'POST' && p === '/api/settings') {
      if (user.role !== 'teacher') return send(res, 403, { error: 'Только для учителя' });
      const subject = clean(body.subject);
      if (!subject) return send(res, 400, { error: 'Укажите предмет' });
      user.subject = subject; await save();
      return send(res, 200, pub(user));
    }

    if (req.method === 'GET' && p === '/api/students') {
      if (user.role !== 'teacher') return send(res, 403, { error: 'Только для учителя' });
      return send(res, 200, db.users.filter(u => u.role === 'student').map(pub));
    }
    if (req.method === 'GET' && p === '/api/grades') {
      return send(res, 200, user.role === 'teacher' ? db.grades : db.grades.filter(g => g.sid === user.id));
    }
    if (req.method === 'POST' && p === '/api/grades') {
      if (user.role !== 'teacher') return send(res, 403, { error: 'Только для учителя' });
      if (!user.subject) return send(res, 400, { error: 'Сначала выберите свой предмет в настройках' });
      const kind = ['current', 'sor', 'soch'].includes(body.kind) ? body.kind : 'current';
      let score = Number(body.score != null ? body.score : body.value), max;
      if (kind === 'current') {
        max = 10;
        if (!Number.isInteger(score) || score < 1 || score > 10) return send(res, 400, { error: 'Оценка от 1 до 10' });
      } else {
        max = Number(body.max);
        if (!Number.isInteger(max) || max < 1 || max > 100) return send(res, 400, { error: 'Макс. балл: целое число от 1 до 100' });
        if (!Number.isFinite(score) || score < 0 || score > max) return send(res, 400, { error: 'Набранный балл: от 0 до ' + max });
        score = Math.round(score * 10) / 10;
      }
      if (!db.users.some(u => u.id === body.sid && u.role === 'student')) return send(res, 400, { error: 'Ученик не найден' });
      const g = {
        id: crypto.randomUUID(), sid: body.sid, subject: user.subject, kind, score, max, value: score,
        title: note(body.title), date: new Date().toISOString().slice(0, 10),
        tid: user.id, teacher: user.surname + ' ' + user.name[0] + '.'
      };
      db.grades.push(g); await save();
      return send(res, 200, g);
    }
    if (req.method === 'DELETE' && p.startsWith('/api/grades/')) {
      if (user.role !== 'teacher') return send(res, 403, { error: 'Только для учителя' });
      const id = p.split('/').pop();
      const g = db.grades.find(x => x.id === id);
      if (!g) return send(res, 404, { error: 'Оценка не найдена' });
      if (g.tid !== user.id) return send(res, 403, { error: 'Можно удалять только свои оценки' });
      db.grades = db.grades.filter(x => x.id !== id); await save();
      return send(res, 200, { ok: true });
    }
    send(res, 404, { error: 'Не найдено' });
  } catch (e) {
    send(res, 400, { error: 'Неверный запрос' });
  }
});
init()
  .then(() => server.listen(PORT, () => console.log('Журнал: http://localhost:' + PORT + (pool ? '  (база: Postgres)' : '  (файл db.json)'))))
  .catch(e => { console.error('Не удалось запустить:', e.message); process.exit(1); });
