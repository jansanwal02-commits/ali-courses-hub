// Dual-mode database layer for ALI COURSES HUB:
// - Uses PostgreSQL (Vercel Postgres / Neon / Supabase) via parameterized queries when DATABASE_URL or POSTGRES_URL is set.
// - Falls back cleanly to an in-memory store when no database URL is configured (e.g., AI Studio preview).
import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import pg from 'pg';

const { Pool } = pg;

export const DEFAULT_ADMIN_EMAIL = 'jansanwal02@gmail.com';

export const config = {
  siteName: process.env.SITE_NAME || 'ALI COURSES HUB',
  currency: process.env.CURRENCY || 'Rs.',
  siteUrl: process.env.SITE_URL || 'http://localhost:3000',
};

export function getAdminEmail() {
  return (process.env.ADMIN_EMAIL || DEFAULT_ADMIN_EMAIL).trim().toLowerCase();
}

export function isAdminEmail(email) {
  return String(email || '').trim().toLowerCase() === getAdminEmail();
}

export function hasEnvAdminPassword() {
  return Boolean(process.env.ADMIN_PASSWORD && process.env.ADMIN_PASSWORD.length > 0);
}

const DB_URL = process.env.DATABASE_URL || process.env.POSTGRES_URL || '';
const usePg = Boolean(DB_URL);

let pool = null;
if (usePg) {
  pool = new Pool({
    connectionString: DB_URL,
    ssl: DB_URL.includes('localhost') || DB_URL.includes('127.0.0.1')
      ? false
      : { rejectUnauthorized: false },
  });
}

// In-memory fallback store (used only when DATABASE_URL / POSTGRES_URL is unset)
let nextAdminId = 1;
let nextMemberId = 1;
let nextCourseId = 1;
let nextFundRequestId = 1;
let nextPurchaseId = 1;
let nextOtpId = 1;

const mem = {
  admins: [],
  members: [],
  courses: [],
  settings: new Map([['logo_path', 'assets/ali-courses-hub-logo.png']]),
  fund_requests: [],
  purchases: [],
  email_otps: [],
  uploaded_files: new Map(),
};

let schemaReadyPromise = null;
export async function ensureDatabaseReady() {
  if (!usePg) return;
  if (!schemaReadyPromise) {
    schemaReadyPromise = pool.query(`
      CREATE TABLE IF NOT EXISTS admins (
        id SERIAL PRIMARY KEY,
        email VARCHAR(190) NOT NULL UNIQUE,
        password_hash VARCHAR(255) NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS members (
        id SERIAL PRIMARY KEY,
        name VARCHAR(160) NOT NULL,
        email VARCHAR(190) NOT NULL UNIQUE,
        password_hash VARCHAR(255) NOT NULL,
        wallet_balance NUMERIC(12, 2) NOT NULL DEFAULT 0.00,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS courses (
        id SERIAL PRIMARY KEY,
        title VARCHAR(190) NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        price NUMERIC(12, 2) NOT NULL,
        thumbnail VARCHAR(255) NOT NULL DEFAULT '',
        is_trending BOOLEAN NOT NULL DEFAULT FALSE,
        is_active BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS settings (
        setting_key VARCHAR(100) PRIMARY KEY,
        setting_value TEXT NOT NULL DEFAULT ''
      );
      CREATE TABLE IF NOT EXISTS fund_requests (
        id SERIAL PRIMARY KEY,
        member_id INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
        amount NUMERIC(12, 2) NOT NULL,
        method VARCHAR(20) NOT NULL CHECK (method IN ('JazzCash', 'Easypaisa')),
        sender_name VARCHAR(160) NOT NULL DEFAULT '',
        transaction_id VARCHAR(190) NOT NULL,
        proof_path VARCHAR(255) NOT NULL,
        status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        reviewed_at TIMESTAMPTZ NULL
      );
      CREATE TABLE IF NOT EXISTS purchases (
        id SERIAL PRIMARY KEY,
        member_id INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
        course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
        amount NUMERIC(12, 2) NOT NULL,
        status VARCHAR(20) NOT NULL DEFAULT 'approved' CHECK (status IN ('approved', 'refunded')),
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS email_otps (
        id SERIAL PRIMARY KEY,
        email VARCHAR(190) NOT NULL,
        role VARCHAR(10) NOT NULL CHECK (role IN ('member', 'admin')),
        code_hash CHAR(64) NOT NULL,
        expires_at TIMESTAMPTZ NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        used BOOLEAN NOT NULL DEFAULT FALSE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS uploaded_files (
        filename VARCHAR(120) PRIMARY KEY,
        bucket VARCHAR(20) NOT NULL CHECK (bucket IN ('courses', 'payments')),
        mime_type VARCHAR(40) NOT NULL,
        data BYTEA NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      INSERT INTO settings (setting_key, setting_value)
      VALUES ('logo_path', 'assets/ali-courses-hub-logo.png')
      ON CONFLICT (setting_key) DO NOTHING;
    `).catch((err) => {
      schemaReadyPromise = null;
      throw err;
    });
  }
  await schemaReadyPromise;
}

export function isUsingPostgres() {
  return usePg;
}

export function formatMoney(value) {
  const num = Number(value) || 0;
  return `${config.currency} ${num.toLocaleString('en-US', {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  })}`;
}

// Settings
export async function getSetting(key, fallback = '') {
  if (usePg) {
    await ensureDatabaseReady();
    const { rows } = await pool.query(
      'SELECT setting_value FROM settings WHERE setting_key = $1',
      [String(key)],
    );
    return rows.length ? rows[0].setting_value : fallback;
  }
  return mem.settings.has(key) ? mem.settings.get(key) : fallback;
}

export async function getSettingsMap(keys) {
  const result = {};
  if (usePg) {
    await ensureDatabaseReady();
    const { rows } = await pool.query(
      'SELECT setting_key, setting_value FROM settings WHERE setting_key = ANY($1::text[])',
      [keys],
    );
    const map = new Map(rows.map((r) => [r.setting_key, r.setting_value]));
    for (const k of keys) result[k] = map.get(k) ?? '';
    return result;
  }
  for (const k of keys) result[k] = mem.settings.get(k) ?? '';
  return result;
}

export async function setSetting(key, value) {
  if (usePg) {
    await ensureDatabaseReady();
    await pool.query(
      `INSERT INTO settings (setting_key, setting_value)
       VALUES ($1, $2)
       ON CONFLICT (setting_key) DO UPDATE SET setting_value = EXCLUDED.setting_value`,
      [String(key), String(value ?? '')],
    );
    return;
  }
  mem.settings.set(String(key), String(value ?? ''));
}

// Admins
export async function hasAnyAdmin() {
  if (hasEnvAdminPassword()) return true;
  if (usePg) {
    await ensureDatabaseReady();
    const { rows } = await pool.query('SELECT COUNT(*)::int AS cnt FROM admins');
    return rows[0].cnt > 0;
  }
  return mem.admins.length > 0;
}

export async function findAdminByEmail(email) {
  const normalized = String(email || '').trim().toLowerCase();
  if (!isAdminEmail(normalized)) return null;
  if (usePg) {
    await ensureDatabaseReady();
    const { rows } = await pool.query(
      'SELECT id, email, password_hash FROM admins WHERE email = $1',
      [normalized],
    );
    return rows[0] || null;
  }
  return mem.admins.find((a) => a.email === normalized) || null;
}

export async function verifyAdminCredentials(email, password) {
  const normalized = String(email || '').trim().toLowerCase();
  if (!isAdminEmail(normalized)) return null;

  // Configured ADMIN_PASSWORD env var always takes precedence over any claimed hash.
  if (hasEnvAdminPassword()) {
    const envBuf = Buffer.from(process.env.ADMIN_PASSWORD, 'utf8');
    const suppliedBuf = Buffer.from(String(password || ''), 'utf8');
    if (envBuf.length === suppliedBuf.length && crypto.timingSafeEqual(envBuf, suppliedBuf)) {
      return { id: 1, email: normalized };
    }
    return null;
  }

  const admin = await findAdminByEmail(normalized);
  if (!admin) return null;
  const ok = await bcrypt.compare(String(password || ''), admin.password_hash);
  return ok ? { id: admin.id, email: admin.email } : null;
}

// One-time first-run admin setup strictly for getAdminEmail() (jansanwal02@gmail.com).
export async function claimInitialAdminPassword(email, password) {
  if (hasEnvAdminPassword()) {
    throw new Error('Admin password is already managed by environment configuration.');
  }
  const normalized = String(email || '').trim().toLowerCase();
  if (!isAdminEmail(normalized)) {
    throw new Error(`Only the designated admin email (${getAdminEmail()}) can complete setup.`);
  }
  const pw = String(password || '');
  if (pw.length < 10) {
    throw new Error('Choose a password of at least 10 characters.');
  }

  const passwordHash = await bcrypt.hash(pw, 10);
  if (usePg) {
    await ensureDatabaseReady();
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('LOCK TABLE admins IN EXCLUSIVE MODE');
      const countRes = await client.query('SELECT COUNT(*)::int AS cnt FROM admins');
      if (countRes.rows[0].cnt > 0) {
        throw new Error('Admin setup has already been completed.');
      }
      const inserted = await client.query(
        'INSERT INTO admins (email, password_hash) VALUES ($1, $2) RETURNING id, email',
        [normalized, passwordHash],
      );
      await client.query('COMMIT');
      return inserted.rows[0];
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  if (mem.admins.length > 0) {
    throw new Error('Admin setup has already been completed.');
  }
  const admin = {
    id: nextAdminId++,
    email: normalized,
    password_hash: passwordHash,
    created_at: new Date(),
  };
  mem.admins.push(admin);
  return { id: admin.id, email: admin.email };
}

// Members
export async function findMemberByEmail(email) {
  const normalized = String(email || '').trim().toLowerCase();
  if (usePg) {
    await ensureDatabaseReady();
    const { rows } = await pool.query(
      'SELECT id, name, email, password_hash, wallet_balance FROM members WHERE email = $1',
      [normalized],
    );
    if (!rows[0]) return null;
    return { ...rows[0], wallet_balance: Number(rows[0].wallet_balance) };
  }
  return mem.members.find((m) => m.email === normalized) || null;
}

export async function findMemberById(id) {
  const numId = Number(id);
  if (usePg) {
    await ensureDatabaseReady();
    const { rows } = await pool.query(
      'SELECT id, name, email, wallet_balance FROM members WHERE id = $1',
      [numId],
    );
    if (!rows[0]) return null;
    return { ...rows[0], wallet_balance: Number(rows[0].wallet_balance) };
  }
  return mem.members.find((m) => m.id === numId) || null;
}

export async function createMember({ name, email, passwordHash }) {
  const normalized = String(email || '').trim().toLowerCase();
  if (usePg) {
    await ensureDatabaseReady();
    const { rows } = await pool.query(
      'INSERT INTO members (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id, name, email, wallet_balance',
      [String(name).trim(), normalized, passwordHash],
    );
    return { ...rows[0], wallet_balance: Number(rows[0].wallet_balance) };
  }
  if (mem.members.some((m) => m.email === normalized)) {
    throw new Error('DUPLICATE_EMAIL');
  }
  const member = {
    id: nextMemberId++,
    name: String(name).trim(),
    email: normalized,
    password_hash: passwordHash,
    wallet_balance: 0,
    created_at: new Date(),
  };
  mem.members.push(member);
  return member;
}

// Courses
export async function getActiveCourses({ sortTrending = false } = {}) {
  if (usePg) {
    await ensureDatabaseReady();
    const order = sortTrending
      ? 'ORDER BY is_trending DESC, created_at DESC'
      : 'ORDER BY id ASC';
    const { rows } = await pool.query(
      `SELECT id, title, description, price, thumbnail, is_trending, is_active, created_at
       FROM courses WHERE is_active = TRUE ${order}`,
    );
    return rows.map((r) => ({ ...r, price: Number(r.price), is_active: r.is_active ? 1 : 0, is_trending: r.is_trending ? 1 : 0 }));
  }
  const active = mem.courses.filter((c) => c.is_active === 1);
  if (!sortTrending) return active;
  return [...active].sort((a, b) => {
    if (b.is_trending !== a.is_trending) return b.is_trending - a.is_trending;
    return b.created_at.getTime() - a.created_at.getTime();
  });
}

export async function getAllCoursesDesc() {
  if (usePg) {
    await ensureDatabaseReady();
    const { rows } = await pool.query(
      'SELECT id, title, description, price, thumbnail, is_trending, is_active, created_at FROM courses ORDER BY id DESC',
    );
    return rows.map((r) => ({ ...r, price: Number(r.price), is_active: r.is_active ? 1 : 0, is_trending: r.is_trending ? 1 : 0 }));
  }
  return [...mem.courses].sort((a, b) => b.id - a.id);
}

export async function createCourse({ title, description, price, thumbnail, isTrending }) {
  if (usePg) {
    await ensureDatabaseReady();
    const { rows } = await pool.query(
      `INSERT INTO courses (title, description, price, thumbnail, is_trending, is_active)
       VALUES ($1, $2, $3, $4, $5, TRUE)
       RETURNING id, title, description, price, thumbnail, is_trending, is_active, created_at`,
      [String(title).trim(), String(description || '').trim(), Number(price), thumbnail || '', Boolean(isTrending)],
    );
    return rows[0];
  }
  const course = {
    id: nextCourseId++,
    title: String(title).trim(),
    description: String(description || '').trim(),
    price: Number(price),
    thumbnail: thumbnail || '',
    is_trending: isTrending ? 1 : 0,
    is_active: 1,
    created_at: new Date(),
  };
  mem.courses.push(course);
  return course;
}

export async function hideCourseById(id) {
  const numId = Number(id);
  if (usePg) {
    await ensureDatabaseReady();
    await pool.query('UPDATE courses SET is_active = FALSE WHERE id = $1', [numId]);
    return true;
  }
  const course = mem.courses.find((c) => c.id === numId);
  if (course) {
    course.is_active = 0;
    return true;
  }
  return false;
}

// Fund requests
export async function createFundRequest({ memberId, amount, method, senderName, transactionId, proofPath }) {
  if (usePg) {
    await ensureDatabaseReady();
    const { rows } = await pool.query(
      `INSERT INTO fund_requests (member_id, amount, method, sender_name, transaction_id, proof_path, status)
       VALUES ($1, $2, $3, $4, $5, $6, 'pending')
       RETURNING id`,
      [Number(memberId), Number(amount), method, String(senderName || '').trim(), String(transactionId || '').trim(), proofPath],
    );
    return rows[0];
  }
  const req = {
    id: nextFundRequestId++,
    member_id: Number(memberId),
    amount: Number(amount),
    method,
    sender_name: String(senderName || '').trim(),
    transaction_id: String(transactionId || '').trim(),
    proof_path: proofPath,
    status: 'pending',
    created_at: new Date(),
    reviewed_at: null,
  };
  mem.fund_requests.push(req);
  return req;
}

export async function getFundRequestsWithEmailDesc() {
  if (usePg) {
    await ensureDatabaseReady();
    const { rows } = await pool.query(
      `SELECT f.id, f.member_id, f.amount, f.method, f.sender_name, f.transaction_id, f.proof_path, f.status, m.email
       FROM fund_requests f
       JOIN members m ON m.id = f.member_id
       ORDER BY f.id DESC`,
    );
    return rows.map((r) => ({ ...r, amount: Number(r.amount) }));
  }
  return [...mem.fund_requests]
    .sort((a, b) => b.id - a.id)
    .map((req) => {
      const member = mem.members.find((m) => m.id === req.member_id);
      return { ...req, email: member ? member.email : '' };
    });
}

export async function reviewFundRequest({ id, action }) {
  const numId = Number(id);
  const newStatus = action === 'approve' ? 'approved' : 'rejected';

  if (usePg) {
    await ensureDatabaseReady();
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const reqRes = await client.query(
        'SELECT * FROM fund_requests WHERE id = $1 FOR UPDATE',
        [numId],
      );
      const reqRow = reqRes.rows[0];
      if (!reqRow || reqRow.status !== 'pending') {
        throw new Error('Request is no longer pending.');
      }
      if (newStatus === 'approved') {
        await client.query(
          'UPDATE members SET wallet_balance = wallet_balance + $1 WHERE id = $2',
          [Number(reqRow.amount), reqRow.member_id],
        );
      }
      await client.query(
        'UPDATE fund_requests SET status = $1, reviewed_at = NOW() WHERE id = $2',
        [newStatus, numId],
      );
      await client.query('COMMIT');
      return newStatus;
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  const reqRow = mem.fund_requests.find((r) => r.id === numId);
  if (!reqRow || reqRow.status !== 'pending') {
    throw new Error('Request is no longer pending.');
  }
  if (newStatus === 'approved') {
    const member = mem.members.find((m) => m.id === reqRow.member_id);
    if (!member) throw new Error('Member not found.');
    member.wallet_balance = Number((member.wallet_balance + reqRow.amount).toFixed(2));
  }
  reqRow.status = newStatus;
  reqRow.reviewed_at = new Date();
  return newStatus;
}

// Purchases
export async function getMemberOwnedCourses(memberId) {
  const numId = Number(memberId);
  if (usePg) {
    await ensureDatabaseReady();
    const { rows } = await pool.query(
      `SELECT c.title, c.description
       FROM purchases p
       JOIN courses c ON c.id = p.course_id
       WHERE p.member_id = $1 AND p.status = 'approved'
       ORDER BY p.id DESC`,
      [numId],
    );
    return rows;
  }
  return mem.purchases
    .filter((p) => p.member_id === numId && p.status === 'approved')
    .map((p) => mem.courses.find((c) => c.id === p.course_id))
    .filter(Boolean)
    .map((c) => ({ title: c.title, description: c.description }));
}

export async function purchaseCourse({ memberId, courseId }) {
  const numMemberId = Number(memberId);
  const numCourseId = Number(courseId);

  if (usePg) {
    await ensureDatabaseReady();
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const mRes = await client.query(
        'SELECT id, wallet_balance FROM members WHERE id = $1 FOR UPDATE',
        [numMemberId],
      );
      const cRes = await client.query(
        'SELECT id, price FROM courses WHERE id = $1 AND is_active = TRUE',
        [numCourseId],
      );
      const member = mRes.rows[0];
      const course = cRes.rows[0];
      if (!member || !course || Number(member.wallet_balance) < Number(course.price)) {
        throw new Error('Insufficient wallet balance or course unavailable.');
      }
      await client.query(
        'UPDATE members SET wallet_balance = wallet_balance - $1 WHERE id = $2',
        [Number(course.price), numMemberId],
      );
      await client.query(
        "INSERT INTO purchases (member_id, course_id, amount, status) VALUES ($1, $2, $3, 'approved')",
        [numMemberId, numCourseId, Number(course.price)],
      );
      await client.query('COMMIT');
      return true;
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  const member = mem.members.find((m) => m.id === numMemberId);
  const course = mem.courses.find((c) => c.id === numCourseId && c.is_active === 1);
  if (!member || !course || Number(member.wallet_balance) < Number(course.price)) {
    throw new Error('Insufficient wallet balance or course unavailable.');
  }
  member.wallet_balance = Number((member.wallet_balance - course.price).toFixed(2));
  mem.purchases.push({
    id: nextPurchaseId++,
    member_id: member.id,
    course_id: course.id,
    amount: course.price,
    status: 'approved',
    created_at: new Date(),
  });
  return true;
}

// Email OTP storage (stores HMAC-SHA256 hash only)
export async function createOtpRecord({ email, role, codeHash, ttlMinutes = 10 }) {
  const normalized = String(email || '').trim().toLowerCase();
  const expiresAt = new Date(Date.now() + ttlMinutes * 60 * 1000);

  if (usePg) {
    await ensureDatabaseReady();
    await pool.query(
      'UPDATE email_otps SET used = TRUE WHERE email = $1 AND role = $2 AND used = FALSE',
      [normalized, role],
    );
    await pool.query(
      'INSERT INTO email_otps (email, role, code_hash, expires_at) VALUES ($1, $2, $3, $4)',
      [normalized, role, codeHash, expiresAt.toISOString()],
    );
    return;
  }

  for (const row of mem.email_otps) {
    if (row.email === normalized && row.role === role && !row.used) {
      row.used = true;
    }
  }
  mem.email_otps.push({
    id: nextOtpId++,
    email: normalized,
    role,
    code_hash: codeHash,
    expires_at: expiresAt,
    attempts: 0,
    used: false,
    created_at: new Date(),
  });
}

export async function verifyOtpRecord({ email, role, codeHash }) {
  const normalized = String(email || '').trim().toLowerCase();
  const suppliedBuf = Buffer.from(String(codeHash), 'utf8');

  if (usePg) {
    await ensureDatabaseReady();
    const { rows } = await pool.query(
      `SELECT id, code_hash, expires_at, attempts
       FROM email_otps
       WHERE email = $1 AND role = $2 AND used = FALSE
       ORDER BY id DESC
       LIMIT 1`,
      [normalized, role],
    );
    const row = rows[0];
    if (!row) return { ok: false, error: 'No active code found. Please sign in again.' };
    if (new Date(row.expires_at).getTime() < Date.now()) {
      await pool.query('UPDATE email_otps SET used = TRUE WHERE id = $1', [row.id]);
      return { ok: false, error: 'Verification code expired. Request a new code.' };
    }
    if (row.attempts >= 5) {
      await pool.query('UPDATE email_otps SET used = TRUE WHERE id = $1', [row.id]);
      return { ok: false, error: 'Too many invalid attempts. Request a new code.' };
    }
    const storedBuf = Buffer.from(String(row.code_hash).trim(), 'utf8');
    if (storedBuf.length !== suppliedBuf.length || !crypto.timingSafeEqual(storedBuf, suppliedBuf)) {
      await pool.query('UPDATE email_otps SET attempts = attempts + 1 WHERE id = $1', [row.id]);
      return { ok: false, error: 'Invalid verification code.' };
    }
    await pool.query('UPDATE email_otps SET used = TRUE WHERE id = $1', [row.id]);
    return { ok: true };
  }

  const row = [...mem.email_otps]
    .reverse()
    .find((r) => r.email === normalized && r.role === role && !r.used);
  if (!row) return { ok: false, error: 'No active code found. Please sign in again.' };
  if (row.expires_at.getTime() < Date.now()) {
    row.used = true;
    return { ok: false, error: 'Verification code expired. Request a new code.' };
  }
  if (row.attempts >= 5) {
    row.used = true;
    return { ok: false, error: 'Too many invalid attempts. Request a new code.' };
  }
  const storedBuf = Buffer.from(String(row.code_hash), 'utf8');
  if (storedBuf.length !== suppliedBuf.length || !crypto.timingSafeEqual(storedBuf, suppliedBuf)) {
    row.attempts += 1;
    return { ok: false, error: 'Invalid verification code.' };
  }
  row.used = true;
  return { ok: true };
}

// Uploaded file storage (serverless-safe on Vercel via Postgres BYTEA, or memory fallback)
export async function saveUploadedFile({ filename, bucket, mimeType, buffer }) {
  if (usePg) {
    await ensureDatabaseReady();
    await pool.query(
      `INSERT INTO uploaded_files (filename, bucket, mime_type, data)
       VALUES ($1, $2, $3, $4)`,
      [filename, bucket, mimeType, buffer],
    );
    return;
  }
  mem.uploaded_files.set(`${bucket}/${filename}`, { mimeType, buffer });
}

export async function getUploadedFile({ filename, bucket }) {
  if (usePg) {
    await ensureDatabaseReady();
    const { rows } = await pool.query(
      'SELECT mime_type, data FROM uploaded_files WHERE filename = $1 AND bucket = $2',
      [filename, bucket],
    );
    if (!rows[0]) return null;
    return { mimeType: rows[0].mime_type, buffer: rows[0].data };
  }
  return mem.uploaded_files.get(`${bucket}/${filename}`) || null;
}

// Admin stats
export async function getAdminStats() {
  if (usePg) {
    await ensureDatabaseReady();
    const [mRes, cRes, fRes] = await Promise.all([
      pool.query('SELECT COUNT(*)::int AS cnt FROM members'),
      pool.query('SELECT COUNT(*)::int AS cnt FROM courses'),
      pool.query("SELECT COUNT(*)::int AS cnt FROM fund_requests WHERE status = 'pending'"),
    ]);
    return {
      memberCount: mRes.rows[0].cnt,
      courseCount: cRes.rows[0].cnt,
      pendingFundCount: fRes.rows[0].cnt,
    };
  }
  return {
    memberCount: mem.members.length,
    courseCount: mem.courses.length,
    pendingFundCount: mem.fund_requests.filter((r) => r.status === 'pending').length,
  };
}
