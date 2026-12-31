-- ALI COURSES HUB — PostgreSQL Schema (Vercel Postgres / Neon / Supabase)
-- Run this entire script once in your database SQL editor.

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

-- One-time email login codes (stores SHA-256 hash of the 6-digit OTP, never plaintext)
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

-- Uploaded course thumbnails & private payment proof screenshots (serverless-safe for Vercel)
CREATE TABLE IF NOT EXISTS uploaded_files (
  filename VARCHAR(120) PRIMARY KEY,
  bucket VARCHAR(20) NOT NULL CHECK (bucket IN ('courses', 'payments')),
  mime_type VARCHAR(40) NOT NULL,
  data BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Helpful indexes
CREATE INDEX IF NOT EXISTS idx_courses_active_trending ON courses (is_active, is_trending DESC, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_fund_requests_status ON fund_requests (status, id DESC);
CREATE INDEX IF NOT EXISTS idx_purchases_member ON purchases (member_id, status);
CREATE INDEX IF NOT EXISTS idx_email_otps_lookup ON email_otps (email, role, used, expires_at DESC);

-- Default website logo setting
INSERT INTO settings (setting_key, setting_value)
VALUES ('logo_path', 'assets/ali-courses-hub-logo.png')
ON CONFLICT (setting_key) DO NOTHING;

-- ADMIN ACCOUNT NOTE:
-- The app recognizes jansanwal02@gmail.com as the admin email by default (ADMIN_EMAIL env var).
-- Do NOT commit plaintext passwords or password hashes into Git.
-- Either set ADMIN_PASSWORD in Vercel Environment Variables, OR open /admin/login on first run
-- to set your admin password securely (bcrypt-hashed and saved in the admins table).
