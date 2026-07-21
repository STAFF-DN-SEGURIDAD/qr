const Database = require('better-sqlite3');
const path = require('path');

// En Render, si montaste un disco persistente en /var/data, la base de datos
// se guarda ahí para que sobreviva a los redeploys. En local usa la carpeta del proyecto.
const dbPath = process.env.DB_PATH || (require('fs').existsSync('/var/data')
  ? '/var/data/data.sqlite'
  : path.join(__dirname, 'data.sqlite'));

const db = new Database(dbPath);

db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user', -- 'admin' | 'user'
    created_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS qrcodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT UNIQUE NOT NULL,
    label TEXT,
    max_uses INTEGER,         -- NULL = ilimitado
    used_count INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL,
    created_at TEXT DEFAULT (datetime('now')),
    active INTEGER NOT NULL DEFAULT 1
  );

  CREATE TABLE IF NOT EXISTS scan_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT NOT NULL,
    scanned_by TEXT NOT NULL,
    result TEXT NOT NULL,     -- 'ok' | 'exhausted' | 'not_found' | 'inactive'
    scanned_at TEXT DEFAULT (datetime('now'))
  );
`);

module.exports = db;

// ---- Crea el superusuario automáticamente si todavía no existe ningún admin ----
const bcrypt = require('bcryptjs');
const adminExists = db.prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1").get();
if (!adminExists) {
  const username = process.env.ADMIN_USER || 'NicoCordoba';
  const password = process.env.ADMIN_PASS || 'Damian123';
  const hash = bcrypt.hashSync(password, 10);
  db.prepare('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)').run(username, hash, 'admin');
  console.log('========================================');
  console.log(' Superusuario creado automáticamente');
  console.log(` Usuario: ${username}`);
  console.log(` Contraseña: ${password}`);
  console.log(' -> Cambiala apenas ingreses por primera vez');
  console.log('========================================');
}
