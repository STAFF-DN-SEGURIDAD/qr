const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const QRCode = require('qrcode');
const crypto = require('crypto');
const path = require('path');
const db = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;

const isProd = process.env.NODE_ENV === 'production';

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

if (isProd) app.set('trust proxy', 1); // necesario en Render para que la cookie 'secure' funcione

app.use(session({
  secret: process.env.SESSION_SECRET || 'cambia-este-secreto-en-produccion',
  resave: false,
  saveUninitialized: false,
  cookie: {
    maxAge: 1000 * 60 * 60 * 24 * 7, // 7 dias
    secure: isProd, // cookie solo por HTTPS en producción
    sameSite: 'lax'
  }
}));

function requireAuth(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({ error: 'No autenticado' });
  }
  next();
}

// ---------- AUTH ----------

// El registro público fue eliminado. Los usuarios ahora se crean únicamente
// desde el panel de administración (ver sección ADMIN más abajo).

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user || !bcrypt.compareSync(password || '', user.password_hash)) {
    return res.status(401).json({ error: 'Usuario o contraseña incorrectos' });
  }
  req.session.userId = user.id;
  req.session.username = user.username;
  req.session.role = user.role;
  res.json({ ok: true, username: user.username, role: user.role });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/me', (req, res) => {
  if (!req.session.userId) return res.json({ loggedIn: false });
  res.json({ loggedIn: true, username: req.session.username, role: req.session.role });
});

// ---------- QR: GENERAR ----------

// mode: 'single' (1 uso) | 'multi' (N usos) | 'unlimited'
app.post('/api/qrcodes', requireAuth, async (req, res) => {
  const { label, mode, uses } = req.body || {};
  let maxUses = null;

  if (mode === 'single') maxUses = 1;
  else if (mode === 'multi') {
    const n = parseInt(uses, 10);
    if (!n || n < 1) return res.status(400).json({ error: 'Cantidad de usos inválida' });
    maxUses = n;
  } else if (mode === 'unlimited') {
    maxUses = null;
  } else {
    return res.status(400).json({ error: 'Modo inválido' });
  }

  const token = crypto.randomBytes(16).toString('hex');

  db.prepare(`
    INSERT INTO qrcodes (token, label, max_uses, created_by)
    VALUES (?, ?, ?, ?)
  `).run(token, label || null, maxUses, req.session.username);

  const qrPayload = `QRAPP:${token}`;
  const qrDataUrl = await QRCode.toDataURL(qrPayload, { width: 320, margin: 1 });

  res.json({ token, qrDataUrl, maxUses });
});

// Listar todos los QR generados (visibles para cualquier usuario logueado)
app.get('/api/qrcodes', requireAuth, (req, res) => {
  const rows = db.prepare(`
    SELECT token, label, max_uses, used_count, created_by, created_at, active
    FROM qrcodes ORDER BY created_at DESC
  `).all();
  res.json(rows);
});

// Desactivar manualmente un QR
app.post('/api/qrcodes/:token/deactivate', requireAuth, (req, res) => {
  const info = db.prepare('UPDATE qrcodes SET active = 0 WHERE token = ?').run(req.params.token);
  if (info.changes === 0) return res.status(404).json({ error: 'No encontrado' });
  res.json({ ok: true });
});

// ---------- QR: VALIDAR / CONSUMIR ----------

const consumeTx = db.transaction((token, username) => {
  const row = db.prepare('SELECT * FROM qrcodes WHERE token = ?').get(token);

  if (!row) {
    db.prepare('INSERT INTO scan_log (token, scanned_by, result) VALUES (?, ?, ?)').run(token, username, 'not_found');
    return { status: 'not_found' };
  }
  if (!row.active) {
    db.prepare('INSERT INTO scan_log (token, scanned_by, result) VALUES (?, ?, ?)').run(token, username, 'inactive');
    return { status: 'inactive', row };
  }
  if (row.max_uses !== null && row.used_count >= row.max_uses) {
    db.prepare('INSERT INTO scan_log (token, scanned_by, result) VALUES (?, ?, ?)').run(token, username, 'exhausted');
    return { status: 'exhausted', row };
  }

  const newCount = row.used_count + 1;
  db.prepare('UPDATE qrcodes SET used_count = ? WHERE token = ?').run(newCount, token);

  db.prepare('INSERT INTO scan_log (token, scanned_by, result) VALUES (?, ?, ?)').run(token, username, 'ok');
  return { status: 'ok', row: { ...row, used_count: newCount } };
});

app.post('/api/scan', requireAuth, (req, res) => {
  let { text } = req.body || {};
  if (!text) return res.status(400).json({ error: 'Falta el texto escaneado' });

  const match = text.match(/^QRAPP:([a-f0-9]{32})$/);
  const token = match ? match[1] : text.trim(); // permite pegar el token a mano también

  const result = consumeTx(token, req.session.username);
  res.json(result);
});

function requireAdmin(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'No autenticado' });
  if (req.session.role !== 'admin') return res.status(403).json({ error: 'No autorizado' });
  next();
}

// ---------- ADMIN: USUARIOS ----------

app.get('/api/admin/users', requireAdmin, (req, res) => {
  const rows = db.prepare('SELECT id, username, role, created_at FROM users ORDER BY created_at DESC').all();
  res.json(rows);
});

app.post('/api/admin/users', requireAdmin, (req, res) => {
  const { username, password, role } = req.body || {};
  if (!username || !password || password.length < 4) {
    return res.status(400).json({ error: 'Usuario y contraseña (mín. 4 caracteres) son requeridos' });
  }
  if (role !== 'admin' && role !== 'user') {
    return res.status(400).json({ error: 'Rol inválido' });
  }
  const exists = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
  if (exists) return res.status(400).json({ error: 'Ese usuario ya existe' });

  const hash = bcrypt.hashSync(password, 10);
  const info = db.prepare('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)').run(username, hash, role);
  res.json({ ok: true, id: info.lastInsertRowid });
});

app.put('/api/admin/users/:id', requireAdmin, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const target = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!target) return res.status(404).json({ error: 'Usuario no encontrado' });

  const { username, password, role } = req.body || {};

  if (username && username !== target.username) {
    const exists = db.prepare('SELECT id FROM users WHERE username = ? AND id != ?').get(username, id);
    if (exists) return res.status(400).json({ error: 'Ese usuario ya existe' });
    db.prepare('UPDATE users SET username = ? WHERE id = ?').run(username, id);
  }

  if (password) {
    if (password.length < 4) return res.status(400).json({ error: 'La contraseña debe tener mín. 4 caracteres' });
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(bcrypt.hashSync(password, 10), id);
  }

  if (role && (role === 'admin' || role === 'user')) {
    // Evitar quedarse sin ningún admin
    if (target.role === 'admin' && role === 'user') {
      const adminCount = db.prepare("SELECT COUNT(*) c FROM users WHERE role = 'admin'").get().c;
      if (adminCount <= 1) return res.status(400).json({ error: 'Debe existir al menos un administrador' });
    }
    db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, id);
  }

  // Si el admin se edita a sí mismo, refrescar la sesión
  if (id === req.session.userId) {
    const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
    req.session.username = updated.username;
    req.session.role = updated.role;
  }

  res.json({ ok: true });
});

app.delete('/api/admin/users/:id', requireAdmin, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const target = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!target) return res.status(404).json({ error: 'Usuario no encontrado' });

  if (id === req.session.userId) {
    return res.status(400).json({ error: 'No podés eliminar tu propio usuario mientras estás logueado' });
  }
  if (target.role === 'admin') {
    const adminCount = db.prepare("SELECT COUNT(*) c FROM users WHERE role = 'admin'").get().c;
    if (adminCount <= 1) return res.status(400).json({ error: 'Debe existir al menos un administrador' });
  }

  db.prepare('DELETE FROM users WHERE id = ?').run(id);
  res.json({ ok: true });
});

// ---------- ADMIN: ESTADÍSTICAS ----------

app.get('/api/admin/stats', requireAdmin, (req, res) => {
  const totalUsers = db.prepare('SELECT COUNT(*) c FROM users').get().c;
  const totalQrCodes = db.prepare('SELECT COUNT(*) c FROM qrcodes').get().c;
  const totalScansOk = db.prepare("SELECT COUNT(*) c FROM scan_log WHERE result = 'ok'").get().c;
  const totalScansExhausted = db.prepare("SELECT COUNT(*) c FROM scan_log WHERE result = 'exhausted'").get().c;
  const totalScansInvalid = db.prepare("SELECT COUNT(*) c FROM scan_log WHERE result IN ('not_found','inactive')").get().c;

  const activeQrCodes = db.prepare(`
    SELECT COUNT(*) c FROM qrcodes
    WHERE active = 1 AND (max_uses IS NULL OR used_count < max_uses)
  `).get().c;
  const exhaustedQrCodes = totalQrCodes - activeQrCodes;

  const qrByMode = {
    single: db.prepare('SELECT COUNT(*) c FROM qrcodes WHERE max_uses = 1').get().c,
    multi: db.prepare('SELECT COUNT(*) c FROM qrcodes WHERE max_uses > 1').get().c,
    unlimited: db.prepare('SELECT COUNT(*) c FROM qrcodes WHERE max_uses IS NULL').get().c,
  };

  const topGenerators = db.prepare(`
    SELECT created_by AS username, COUNT(*) AS total
    FROM qrcodes GROUP BY created_by ORDER BY total DESC LIMIT 5
  `).all();

  const topScanners = db.prepare(`
    SELECT scanned_by AS username, COUNT(*) AS total
    FROM scan_log WHERE result = 'ok' GROUP BY scanned_by ORDER BY total DESC LIMIT 5
  `).all();

  const recentScans = db.prepare(`
    SELECT token, scanned_by, result, scanned_at
    FROM scan_log ORDER BY scanned_at DESC LIMIT 10
  `).all();

  const last7Days = db.prepare(`
    SELECT date(scanned_at) AS day, COUNT(*) AS total
    FROM scan_log
    WHERE scanned_at >= datetime('now', '-7 days')
    GROUP BY day ORDER BY day ASC
  `).all();

  res.json({
    totalUsers, totalQrCodes, activeQrCodes, exhaustedQrCodes,
    totalScansOk, totalScansExhausted, totalScansInvalid,
    qrByMode, topGenerators, topScanners, recentScans, last7Days
  });
});

app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});
