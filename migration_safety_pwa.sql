-- Incremental migration for PWA, Web Push, Verification, Silent Gender Matching & Clickwrap Logs
ALTER TABLE users ADD COLUMN anon_tag TEXT;
ALTER TABLE users ADD COLUMN phone TEXT;
ALTER TABLE users ADD COLUMN phone_verified INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN verified_gender TEXT;
ALTER TABLE users ADD COLUMN verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED';
ALTER TABLE users ADD COLUMN verif_code TEXT;
ALTER TABLE users ADD COLUMN verif_code_expires_at INTEGER;
ALTER TABLE users ADD COLUMN verif_image_key TEXT;
ALTER TABLE users ADD COLUMN verif_note TEXT;
ALTER TABLE users ADD COLUMN terms_accepted_at INTEGER;
ALTER TABLE users ADD COLUMN terms_accepted_ip TEXT;

UPDATE users SET anon_tag = 'User #' || (100 + rowid) WHERE anon_tag IS NULL;

CREATE TABLE IF NOT EXISTS phone_otps (
  phone TEXT PRIMARY KEY,
  user_id TEXT,
  otp_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  attempts INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  endpoint TEXT UNIQUE NOT NULL,
  p256dh TEXT NOT NULL,
  auth TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_push_user ON push_subscriptions(user_id);

CREATE TABLE IF NOT EXISTS consent_logs (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  action TEXT NOT NULL,
  order_id TEXT,
  accepted_at INTEGER NOT NULL,
  ip_address TEXT NOT NULL,
  user_agent TEXT
);
CREATE INDEX IF NOT EXISTS idx_consent_user ON consent_logs(user_id, accepted_at DESC);

ALTER TABLE orders ADD COLUMN terms_accepted_at INTEGER;
ALTER TABLE orders ADD COLUMN terms_accepted_ip TEXT;
ALTER TABLE orders ADD COLUMN reminder_12h_sent INTEGER NOT NULL DEFAULT 0;
ALTER TABLE orders ADD COLUMN reminder_2h_sent INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_orders_deadline ON orders(status, deadline_at);
