const express = require('express');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');

const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET;
const ADMIN_HASH = process.env.ADMIN_PASSWORD_HASH;
const PROD = process.env.NODE_ENV === 'production' || Boolean(process.env.VERCEL);

if (!SECRET || SECRET.length < 32) {
  throw new Error('Ustaw JWT_SECRET (min. 32 znaki).');
}
if (!process.env.DATABASE_URL) {
  throw new Error('Brak DATABASE_URL.');
}

const sslConfig =
  process.env.PGSSLMODE === 'disable'
    ? false
    : { rejectUnauthorized: process.env.PG_SSL_REJECT_UNAUTHORIZED === 'true' };

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: sslConfig,
  max: Number(process.env.PG_POOL_MAX || 5),
  idleTimeoutMillis: 10000,
  connectionTimeoutMillis: 10000
});

const sql = (s) => {
  s = s
    .replace(/datetime\('now','-13 days'\)/g, "(CURRENT_TIMESTAMP - INTERVAL '13 days')")
    .replace(/datetime\('now','\+ '\|\|\?\|\| ' days'\)/g, "(CURRENT_TIMESTAMP + ($1 * INTERVAL '1 day'))")
    .replace(/datetime\('now'\)/g, 'CURRENT_TIMESTAMP')
    .replace(/date\('now','-13 days'\)/g, "(CURRENT_DATE - INTERVAL '13 days')")
    .replace(/date\('now'\)/g, 'CURRENT_DATE')
    .replace(/date\(created_at\)/g, 'created_at::date');
  let i = 0;
  return s.replace(/\?/g, () => '$' + (++i));
};

const db = {
  prepare(statement) {
    return {
      async get(...args) {
        const result = await pool.query(sql(statement), args);
        return result.rows[0];
      },
      async all(...args) {
        const result = await pool.query(sql(statement), args);
        return result.rows;
      },
      async run(...args) {
        let statementSql = statement.trim();
        if (/^INSERT\s/i.test(statementSql) && !/\bRETURNING\b/i.test(statementSql)) {
          statementSql += ' RETURNING id';
        }
        const result = await pool.query(sql(statementSql), args);
        return { changes: result.rowCount, lastInsertRowid: result.rows[0]?.id };
      }
    };
  }
};

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users(
      id BIGSERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS licenses(
      id BIGSERIAL PRIMARY KEY,
      key TEXT UNIQUE NOT NULL,
      type TEXT NOT NULL,
      duration_days INTEGER,
      status TEXT NOT NULL DEFAULT 'unused',
      customer TEXT,
      server_name TEXT,
      assigned_email TEXT,
      user_id BIGINT REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
      activated_at TIMESTAMPTZ,
      expires_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS license_events(
      id BIGSERIAL PRIMARY KEY,
      license_id BIGINT NOT NULL,
      action TEXT NOT NULL,
      detail TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS audit_log(
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT,
      action TEXT NOT NULL,
      ip TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS servers(
      id BIGSERIAL PRIMARY KEY,
      license_key TEXT UNIQUE NOT NULL,
      server_name TEXT NOT NULL,
      hostname TEXT,
      players INTEGER NOT NULL DEFAULT 0,
      version TEXT,
      last_seen TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS detections(
      id BIGSERIAL PRIMARY KEY,
      server_name TEXT NOT NULL,
      player_name TEXT,
      player_id INTEGER,
      identifier TEXT,
      detector TEXT NOT NULL,
      severity TEXT NOT NULL,
      details TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS tickets(
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT,
      username TEXT,
      discord_id TEXT,
      channel_id TEXT,
      subject TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
      closed_at TIMESTAMPTZ
    );
  `);
}

const audit = async (uid, action, ip) =>
  db.prepare('INSERT INTO audit_log(user_id,action,ip) VALUES(?,?,?)').run(uid ?? null, action, ip ?? null);

let dbReady;
const ensureDb = async (req, res, next) => {
  try {
    dbReady ||= initDb();
    await dbReady;
    next();
  } catch (error) {
    dbReady = null;
    console.error('PostgreSQL initialization failed:', error);
    res.status(503).json({ error: 'Baza danych jest chwilowo niedostępna.' });
  }
};

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));
app.use(cookieParser());

app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin'
  });
  if (req.method !== 'GET' && req.method !== 'HEAD' && !req.is('application/json')) {
    return res.status(415).json({ error: 'Wymagany JSON.' });
  }
  next();
});

// Statyki i strony HTML nie wymagają odpytywania bazy przy każdym assetcie
app.get('/dashboard', (req, res) =>
  readToken(req, 'cgg_session', 'user')
    ? res.sendFile(path.join(__dirname, 'private/dashboard.html'))
    : res.redirect('/')
);
app.get('/admin', (req, res) =>
  readToken(req, 'cgg_admin', 'admin')
    ? res.sendFile(path.join(__dirname, 'private/admin.html'))
    : res.redirect('/')
);
app.use('/downloads', express.static(path.join(__dirname, 'downloads')));
app.use(express.static(path.join(__dirname, 'public')));

app.use('/api', ensureDb);

const cookieOpts = (maxAge) => ({
  httpOnly: true,
  sameSite: 'strict',
  secure: PROD,
  maxAge
});
const sign = (payload, exp) => jwt.sign(payload, SECRET, { expiresIn: exp });
function readToken(req, name, type) {
  try {
    const p = jwt.verify(req.cookies?.[name], SECRET);
    return p.type === type ? p : null;
  } catch {
    return null;
  }
}
const needUser = (req, res, next) => {
  const p = readToken(req, 'cgg_session', 'user');
  if (!p) return res.status(401).json({ error: 'Zaloguj się.' });
  req.uid = p.sub;
  next();
};
const needAdmin = (req, res, next) => {
  if (!readToken(req, 'cgg_admin', 'admin')) return res.status(401).json({ error: 'Brak dostępu.' });
  next();
};

const authLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Zbyt wiele prób. Spróbuj za kilka minut.' }
});
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/;
const USER = /^[a-zA-Z0-9_]{3,20}$/;
const str = (v) => (typeof v === 'string' ? v : '');

app.post('/api/auth/register', authLimit, async (req, res) => {
  const email = str(req.body.email).trim().toLowerCase();
  const username = str(req.body.username).trim();
  const password = str(req.body.password);
  if (!EMAIL.test(email)) return res.status(400).json({ error: 'Podaj poprawny adres e-mail.' });
  if (!USER.test(username)) return res.status(400).json({ error: 'Nazwa: 3-20 znaków, litery, cyfry i _.' });
  if (password.length < 8 || password.length > 72) {
    return res.status(400).json({ error: 'Hasło musi mieć od 8 do 72 znaków.' });
  }
  try {
    const hash = await bcrypt.hash(password, 12);
    const r = await db
      .prepare('INSERT INTO users(email,username,password_hash) VALUES(?,?,?)')
      .run(email, username, hash);
    await audit(Number(r.lastInsertRowid), 'register', req.ip);
    res.cookie('cgg_session', sign({ sub: Number(r.lastInsertRowid), type: 'user' }, '7d'), cookieOpts(7 * 864e5));
    res.status(201).json({ ok: true });
  } catch (e) {
    if (e?.code === '23505' || /UNIQUE constraint/i.test(String(e?.message))) {
      return res.status(409).json({ error: 'E-mail lub nazwa użytkownika jest już zajęta.' });
    }
    console.error(e);
    res.status(500).json({ error: 'Błąd serwera.' });
  }
});

app.post('/api/auth/login', authLimit, async (req, res) => {
  const login = str(req.body.login).trim().toLowerCase();
  const password = str(req.body.password);
  const u = await db.prepare('SELECT * FROM users WHERE email=? OR lower(username)=?').get(login, login);
  const ok = await bcrypt.compare(
    password,
    u ? u.password_hash : '$2a$12$invalidinvalidinvalidinvalidinvalidinvalidinvalidinvalidi'
  );
  if (!u || !ok) return res.status(401).json({ error: 'Nieprawidłowy login lub hasło.' });
  await audit(u.id, 'login', req.ip);
  res.cookie('cgg_session', sign({ sub: u.id, type: 'user' }, '7d'), cookieOpts(7 * 864e5));
  res.json({ ok: true });
});

app.post('/api/auth/logout', async (req, res) => {
  res.clearCookie('cgg_session');
  res.clearCookie('cgg_admin');
  res.json({ ok: true });
});

app.get('/api/me', needUser, async (req, res) => {
  const u = await db.prepare('SELECT id,email,username,created_at FROM users WHERE id=?').get(req.uid);
  if (!u) return res.status(401).json({ error: 'Zaloguj się.' });
  res.json({ ...u, license: pub(await currentLicense(u.id)) || null });
});

app.post('/api/admin/login', authLimit, async (req, res) => {
  if (!ADMIN_HASH) return res.status(503).json({ error: 'Admin nie jest skonfigurowany.' });
  const ok = await bcrypt.compare(str(req.body.password), ADMIN_HASH);
  await audit(null, ok ? 'admin_login_ok' : 'admin_login_fail', req.ip);
  if (!ok) return res.status(401).json({ error: 'Nieprawidłowe hasło.' });
  res.cookie('cgg_admin', sign({ type: 'admin' }, '2h'), cookieOpts(2 * 36e5));
  res.json({ ok: true });
});

app.get('/api/admin/users', needAdmin, async (req, res) => {
  const page = Math.max(1, parseInt(req.query.page) || 1);
  const size = 20;
  const q = '%' + str(req.query.q).trim().toLowerCase() + '%';
  const total = (await db.prepare('SELECT count(*) n FROM users WHERE lower(email) LIKE ? OR lower(username) LIKE ?').get(q, q)).n;
  const rows = await db
    .prepare(
      `SELECT u.id,u.email,u.username,u.created_at,
        (SELECT l.type FROM licenses l WHERE l.user_id=u.id AND l.status='active'
          AND (l.expires_at IS NULL OR l.expires_at>CURRENT_TIMESTAMP)
          ORDER BY l.expires_at IS NULL DESC, l.expires_at DESC LIMIT 1) AS license
       FROM users u WHERE lower(u.email) LIKE ? OR lower(u.username) LIKE ?
       ORDER BY u.id DESC LIMIT ? OFFSET ?`
    )
    .all(q, q, size, (page - 1) * size);
  res.json({ total: Number(total), page, size, rows });
});

// ---------- Licencje ----------
const TYPES = { '7d': 7, '30d': 30, '90d': 90, '180d': 180, lifetime: null };
const ALPHA = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const KEYRE = /^CRACKGG(-[A-Z0-9]{4}){4}$/;
const newKey = () =>
  'CRACKGG-' +
  [0, 1, 2, 3]
    .map(() => Array.from({ length: 4 }, () => ALPHA[crypto.randomInt(ALPHA.length)]).join(''))
    .join('-');
const LIC_IN = `SELECT l.*, u.username, CASE WHEN l.status='blocked' THEN 'blocked' WHEN l.status='unused' THEN 'unused' WHEN l.expires_at IS NOT NULL AND l.expires_at<=CURRENT_TIMESTAMP THEN 'expired' ELSE 'active' END AS eff FROM licenses l LEFT JOIN users u ON u.id=l.user_id`;
const LIC = `SELECT * FROM (${LIC_IN})`;
const lev = async (id, action, detail) =>
  await db.prepare('INSERT INTO license_events(license_id,action,detail) VALUES(?,?,?)').run(id, action, detail ?? null);
async function currentLicense(uid) {
  return await db
    .prepare(LIC + " WHERE user_id=? AND eff='active' ORDER BY expires_at IS NULL DESC, expires_at DESC LIMIT 1")
    .get(uid);
}
const pub = (l) =>
  l && {
    type: l.type,
    status: l.eff,
    activated_at: l.activated_at,
    expires_at: l.expires_at,
    duration_days: l.duration_days,
    key_hint: '…' + l.key.slice(-4)
  };
const needLicense = async (req, res, next) => {
  const l = await currentLicense(req.uid);
  if (!l) return res.status(403).json({ error: 'Brak aktywnej licencji.', code: 'NO_LICENSE' });
  req.license = l;
  next();
};
const actLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Zbyt wiele prób. Spróbuj za kilka minut.' }
});
const optStr = (v, n) => str(v).trim().slice(0, n) || null;

app.get('/api/license', needUser, async (req, res) => {
  const rows = await db.prepare(LIC + ' WHERE user_id=? ORDER BY id DESC').all(req.uid);
  res.json({ current: pub(await currentLicense(req.uid)) || null, licenses: rows.map(pub) });
});

app.post('/api/license/activate', actLimit, needUser, async (req, res) => {
  const k = str(req.body?.key).trim().toUpperCase().replace(/\s+/g, '');
  if (!KEYRE.test(k)) {
    return res.status(400).json({ error: 'Nieprawidłowy format klucza. Oczekiwany: CRACKGG-XXXX-XXXX-XXXX-XXXX.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // Lock the row so two requests cannot activate the same key simultaneously.
    const found = await client.query(
      'SELECT id, type, duration_days, status, user_id, assigned_email FROM licenses WHERE upper(trim("key")) = $1 FOR UPDATE',
      [k]
    );
    const license = found.rows[0];
    if (!license) {
      await client.query('ROLLBACK');
      await audit(req.uid, 'license_activate_fail', req.ip);
      return res.status(404).json({ error: 'Nie znaleziono takiego klucza. Sprawdź, czy został wygenerowany w tym samym panelu.' });
    }
    if (license.status !== 'unused' || license.user_id !== null) {
      await client.query('ROLLBACK');
      await audit(req.uid, 'license_activate_fail', req.ip);
      return res.status(409).json({ error: 'Ten klucz został już użyty albo jest zablokowany.' });
    }

    const userResult = await client.query('SELECT email FROM users WHERE id = $1', [req.uid]);
    const user = userResult.rows[0];
    if (!user) {
      await client.query('ROLLBACK');
      return res.status(401).json({ error: 'Sesja użytkownika wygasła. Zaloguj się ponownie.' });
    }
    if (license.assigned_email && license.assigned_email.toLowerCase() !== user.email.toLowerCase()) {
      await client.query('ROLLBACK');
      return res.status(403).json({ error: 'Ten klucz jest przypisany do innego adresu e-mail.' });
    }

    const updated = await client.query(
      `UPDATE licenses
       SET status = 'active', user_id = $1, activated_at = CURRENT_TIMESTAMP,
           expires_at = CASE WHEN $2::integer IS NULL THEN NULL
                             ELSE CURRENT_TIMESTAMP + ($2::integer * INTERVAL '1 day') END
       WHERE id = $3 AND status = 'unused' AND user_id IS NULL
       RETURNING id`,
      [req.uid, license.duration_days, license.id]
    );
    if (updated.rowCount !== 1) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Nie udało się aktywować klucza. Odśwież stronę i spróbuj ponownie.' });
    }

    await client.query(
      'INSERT INTO license_events(license_id, action, detail) VALUES($1, $2, $3)',
      [license.id, 'activated', 'Konto: ' + req.uid]
    );
    await client.query('COMMIT');
    await audit(req.uid, 'license_activate', req.ip);

    const current = await currentLicense(req.uid);
    return res.json({ ok: true, current: pub(current) });
  } catch (error) {
    try { await client.query('ROLLBACK'); } catch {}
    console.error('License activation failed:', error);
    return res.status(500).json({ error: 'Błąd serwera podczas aktywacji licencji. Sprawdź logi Vercel.' });
  } finally {
    client.release();
  }
});

app.get('/api/panel/overview', needUser, needLicense, async (req, res) => {
  res.json({ license: pub(req.license), servers: 0, players_online: 0, banned: 0, detections: 0 });
});

app.get('/api/admin/stats', needAdmin, async (req, res) => {
  const by = Object.fromEntries(
    (await db.prepare(`SELECT eff, count(*) n FROM (${LIC_IN}) GROUP BY eff`).all()).map((r) => [r.eff, Number(r.n)])
  );
  const days = await db
    .prepare("SELECT created_at::date d, count(*) n FROM users WHERE created_at>=(CURRENT_DATE - INTERVAL '13 days') GROUP BY d")
    .all();
  const recent = await db
    .prepare(
      'SELECT a.action,a.ip,a.created_at,u.username FROM audit_log a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 8'
    )
    .all();
  res.json({
    users: Number((await db.prepare('SELECT count(*) n FROM users').get()).n),
    generated: Object.values(by).reduce((a, b) => a + Number(b), 0),
    active: Number(by.active || 0),
    expired: Number(by.expired || 0),
    unused: Number(by.unused || 0),
    blocked: Number(by.blocked || 0),
    servers: Number((await db.prepare('SELECT count(*) n FROM servers').get()).n),
    detections: Number((await db.prepare('SELECT count(*) n FROM detections').get()).n),
    days,
    recent
  });
});

app.get('/api/admin/logs', needAdmin, async (req, res) => {
  const page = Math.max(1, parseInt(req.query.page) || 1);
  const size = 25;
  const total = Number((await db.prepare('SELECT count(*) n FROM audit_log').get()).n);
  const rows = await db
    .prepare(
      'SELECT a.id,a.action,a.ip,a.created_at,u.username FROM audit_log a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT ? OFFSET ?'
    )
    .all(size, (page - 1) * size);
  res.json({ total: Number(total), page, size, rows });
});

app.post('/api/admin/licenses/generate', needAdmin, async (req, res) => {
  const type = str(req.body.type);
  const count = parseInt(req.body.count) || 1;
  if (!(type in TYPES)) return res.status(400).json({ error: 'Nieznany typ licencji.' });
  if (count < 1 || count > 100) return res.status(400).json({ error: 'Liczba kluczy: od 1 do 100.' });
  const email = optStr(req.body.assigned_email, 120);
  if (email && !EMAIL.test(email.toLowerCase())) return res.status(400).json({ error: 'Niepoprawny e-mail klienta.' });
  const customer = optStr(req.body.customer, 60);
  const server = optStr(req.body.server_name, 60);
  const keys = [];
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    for (let i = 0; i < count; i++) {
      const k = newKey();
      const r = await client.query(
        'INSERT INTO licenses(key,type,duration_days,customer,server_name,assigned_email) VALUES($1,$2,$3,$4,$5,$6) RETURNING id',
        [k, type, TYPES[type], customer, server, email ? email.toLowerCase() : null]
      );
      await client.query('INSERT INTO license_events(license_id,action,detail) VALUES($1,$2,$3)', [
        r.rows[0].id,
        'created',
        'Typ: ' + type
      ]);
      keys.push(k);
    }
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK');
    console.error(e);
    return res.status(500).json({ error: 'Nie udało się wygenerować kluczy.' });
  } finally {
    client.release();
  }
  await audit(null, `license_generate ${count}x ${type}`, req.ip);
  res.status(201).json({ keys });
});

app.get('/api/admin/licenses', needAdmin, async (req, res) => {
  const page = Math.max(1, parseInt(req.query.page) || 1);
  const size = 15;
  const q = '%' + str(req.query.q).trim().toLowerCase() + '%';
  const st = str(req.query.status);
  const where =
    "(lower(key) LIKE ? OR lower(coalesce(customer,'')) LIKE ? OR lower(coalesce(server_name,'')) LIKE ? OR lower(coalesce(username,'')) LIKE ?)" +
    (['unused', 'active', 'expired', 'blocked'].includes(st) ? ` AND eff='${st}'` : '');
  const total = (await db.prepare(`SELECT count(*) n FROM (${LIC_IN}) WHERE ${where}`).get(q, q, q, q)).n;
  const rows = await db
    .prepare(`${LIC} WHERE ${where} ORDER BY id DESC LIMIT ? OFFSET ?`)
    .all(q, q, q, q, size, (page - 1) * size);
  res.json({ total: Number(total), page, size, rows });
});

const lid = (req) => parseInt(req.params.id) || 0;
app.post('/api/admin/licenses/:id/block', needAdmin, async (req, res) => {
  const r = await db.prepare("UPDATE licenses SET status='blocked' WHERE id=?").run(lid(req));
  if (!r.changes) return res.status(404).json({ error: 'Nie znaleziono klucza.' });
  await lev(lid(req), 'blocked');
  await audit(null, 'license_block #' + lid(req), req.ip);
  res.json({ ok: true });
});
app.post('/api/admin/licenses/:id/unblock', needAdmin, async (req, res) => {
  const r = await db
    .prepare("UPDATE licenses SET status=CASE WHEN user_id IS NULL THEN 'unused' ELSE 'active' END WHERE id=? AND status='blocked'")
    .run(lid(req));
  if (!r.changes) return res.status(404).json({ error: 'Nie znaleziono zablokowanego klucza.' });
  await lev(lid(req), 'unblocked');
  await audit(null, 'license_unblock #' + lid(req), req.ip);
  res.json({ ok: true });
});
app.patch('/api/admin/licenses/:id', needAdmin, async (req, res) => {
  const email = optStr(req.body.assigned_email, 120);
  if (email && !EMAIL.test(email.toLowerCase())) return res.status(400).json({ error: 'Niepoprawny e-mail klienta.' });
  const r = await db
    .prepare('UPDATE licenses SET customer=?, server_name=?, assigned_email=? WHERE id=?')
    .run(optStr(req.body.customer, 60), optStr(req.body.server_name, 60), email ? email.toLowerCase() : null, lid(req));
  if (!r.changes) return res.status(404).json({ error: 'Nie znaleziono klucza.' });
  await lev(lid(req), 'edited');
  res.json({ ok: true });
});
app.delete('/api/admin/licenses/:id', needAdmin, async (req, res) => {
  const r = await db.prepare('DELETE FROM licenses WHERE id=?').run(lid(req));
  if (!r.changes) return res.status(404).json({ error: 'Nie znaleziono klucza.' });
  await db.prepare('DELETE FROM license_events WHERE license_id=?').run(lid(req));
  await audit(null, 'license_delete #' + lid(req), req.ip);
  res.json({ ok: true });
});
app.get('/api/admin/licenses/:id/history', needAdmin, async (req, res) => {
  res.json({
    rows: await db.prepare('SELECT action,detail,created_at FROM license_events WHERE license_id=? ORDER BY id DESC').all(lid(req))
  });
});

// ---------- Integracja FiveM, Discord i wykrycia ----------
const FIVEM_TOKEN = process.env.FIVEM_INGEST_TOKEN || '';
const BOT_TOKEN = process.env.CRACKGG_BOT_TOKEN || '';
const safeEqual = (a, b) => {
  const x = Buffer.from(String(a || ''));
  const y = Buffer.from(String(b || ''));
  return x.length === y.length && x.length > 0 && crypto.timingSafeEqual(x, y);
};
const needFiveM = (req, res, next) => {
  if (!FIVEM_TOKEN || !safeEqual(req.get('x-fivem-token'), FIVEM_TOKEN)) {
    return res.status(401).json({ error: 'Nieprawidłowy token zasobu.' });
  }
  next();
};
const needBot = (req, res, next) => {
  if (!BOT_TOKEN || !safeEqual(req.get('x-crackgg-bot-token'), BOT_TOKEN)) {
    return res.status(401).json({ error: 'Bot nie jest autoryzowany.' });
  }
  next();
};

app.post('/api/fivem/heartbeat', needFiveM, async (req, res) => {
  const licenseKey = str(req.body.license_key).trim().toUpperCase();
  const license = await db
    .prepare("SELECT * FROM licenses WHERE key=? AND status='active' AND (expires_at IS NULL OR expires_at>CURRENT_TIMESTAMP)")
    .get(licenseKey);
  if (!license) return res.status(403).json({ error: 'Licencja nieaktywna.' });
  const name = optStr(req.body.server_name, 64) || 'FiveM server';
  const hostname = optStr(req.body.hostname, 128);
  const version = optStr(req.body.version, 32);
  const players = Math.max(0, Math.min(2048, parseInt(req.body.players) || 0));
  await db
    .prepare(
      `INSERT INTO servers(license_key,server_name,hostname,players,version,last_seen) VALUES(?,?,?,?,?,CURRENT_TIMESTAMP)
       ON CONFLICT(license_key) DO UPDATE SET server_name=excluded.server_name,hostname=excluded.hostname,players=excluded.players,version=excluded.version,last_seen=CURRENT_TIMESTAMP`
    )
    .run(licenseKey, name, hostname, players, version);
  res.json({ ok: true, server_id: license.id, heartbeat: Date.now() });
});

app.post('/api/fivem/detection', needFiveM, async (req, res) => {
  const licenseKey = str(req.body.license_key).trim().toUpperCase();
  const license = await db
    .prepare("SELECT * FROM licenses WHERE key=? AND status='active' AND (expires_at IS NULL OR expires_at>CURRENT_TIMESTAMP)")
    .get(licenseKey);
  if (!license) return res.status(403).json({ error: 'Licencja nieaktywna.' });
  const detector = str(req.body.detector).slice(0, 64);
  const severity = ['low', 'medium', 'high', 'critical'].includes(req.body.severity) ? req.body.severity : 'low';
  if (!detector) return res.status(400).json({ error: 'Brak nazwy detektora.' });
  await db
    .prepare(
      `INSERT INTO detections(server_name,player_name,player_id,identifier,detector,severity,details)
       VALUES(?,?,?,?,?,?,?)`
    )
    .run(
      optStr(req.body.server_name, 64) || license.server_name || 'FiveM',
      optStr(req.body.player_name, 64),
      Number.isInteger(req.body.player_id) ? req.body.player_id : null,
      optStr(req.body.identifier, 128),
      detector,
      severity,
      optStr(req.body.details, 500)
    );
  res.status(201).json({ ok: true });
});

app.get('/api/admin/detections', needAdmin, async (req, res) => {
  const rows = await db.prepare('SELECT * FROM detections ORDER BY id DESC LIMIT 200').all();
  res.json({ rows });
});
app.get('/api/admin/servers', needAdmin, async (req, res) => {
  const rows = await db
    .prepare(
      "SELECT server_name,hostname,players,version,last_seen,CASE WHEN last_seen>=(CURRENT_TIMESTAMP - INTERVAL '2 minutes') THEN 'online' ELSE 'offline' END status FROM servers ORDER BY last_seen DESC"
    )
    .all();
  res.json({ rows });
});

app.post('/api/bot/licenses/generate', needBot, async (req, res) => {
  const type = str(req.body.type);
  const count = Math.max(1, Math.min(10, parseInt(req.body.count) || 1));
  if (!(type in TYPES)) return res.status(400).json({ error: 'Nieznany typ licencji.' });
  const customer = optStr(req.body.customer, 60);
  const email = optStr(req.body.assigned_email, 120);
  if (email && !EMAIL.test(email.toLowerCase())) return res.status(400).json({ error: 'Niepoprawny e-mail.' });
  const keys = [];
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    for (let i = 0; i < count; i++) {
      const k = newKey();
      const r = await client.query(
        'INSERT INTO licenses(key,type,duration_days,customer,assigned_email) VALUES($1,$2,$3,$4,$5) RETURNING id',
        [k, type, TYPES[type], customer, email ? email.toLowerCase() : null]
      );
      await client.query('INSERT INTO license_events(license_id,action,detail) VALUES($1,$2,$3)', [
        r.rows[0].id,
        'created',
        'Discord bot: ' + type
      ]);
      keys.push(k);
    }
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK');
    console.error(e);
    return res.status(500).json({ error: 'Nie udało się wygenerować licencji.' });
  } finally {
    client.release();
  }
  await audit(null, `discord_license_generate ${count}x ${type}`, req.ip);
  res.status(201).json({ keys });
});

app.post('/api/bot/tickets', needBot, async (req, res) => {
  const subject = optStr(req.body.subject, 100);
  if (!subject) return res.status(400).json({ error: 'Podaj temat ticketa.' });
  const r = await db
    .prepare('INSERT INTO tickets(user_id,username,discord_id,channel_id,subject) VALUES(?,?,?,?,?)')
    .run(
      optStr(req.body.user_id, 64),
      optStr(req.body.username, 64),
      optStr(req.body.discord_id, 32),
      optStr(req.body.channel_id, 32),
      subject
    );
  res.status(201).json({ id: Number(r.lastInsertRowid), status: 'open' });
});

app.get('/api/bot/tickets', needBot, async (req, res) => {
  res.json({ rows: await db.prepare("SELECT * FROM tickets WHERE status='open' ORDER BY id DESC LIMIT 100").all() });
});

app.patch('/api/bot/tickets/:id/close', needBot, async (req, res) => {
  const r = await db
    .prepare("UPDATE tickets SET status='closed',closed_at=CURRENT_TIMESTAMP WHERE id=? AND status='open'")
    .run(parseInt(req.params.id) || 0);
  if (!r.changes) return res.status(404).json({ error: 'Ticket nie istnieje lub jest zamknięty.' });
  res.json({ ok: true });
});

if (require.main === module) {
  app.listen(PORT, () => console.log('CrackGG działa na http://localhost:' + PORT));
}

module.exports = app;
