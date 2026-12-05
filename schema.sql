-- RecordMate Marketplace Escrow Schema (Cloudflare D1 / SQLite)
-- Applied via: wrangler d1 execute recordmate --file=schema.sql

-- Users
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'USER', -- 'USER' | 'ADMIN'
  gateway_account_id TEXT,
  campus_name TEXT,
  payout_upi TEXT,
  payout_name TEXT,
  payout_upi_id TEXT,
  payout_bank_account TEXT,
  payout_ifsc TEXT,
  is_blocked INTEGER DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER
);

-- Email OTPs
CREATE TABLE IF NOT EXISTS auth_otps (
  email TEXT PRIMARY KEY,
  otp_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  attempts INTEGER DEFAULT 0
);

-- Orders
CREATE TABLE IF NOT EXISTS orders (
  id TEXT PRIMARY KEY,
  customer_id TEXT NOT NULL REFERENCES users(id),
  worker_id TEXT REFERENCES users(id),
  title TEXT NOT NULL,
  category TEXT NOT NULL,            -- 'FORMATTING' | 'DIAGRAMS' | 'TRANSCRIPTION' | 'NOTES'
  description TEXT NOT NULL,
  page_count INTEGER NOT NULL DEFAULT 5,
  diagram_count INTEGER NOT NULL DEFAULT 0,
  total_amount INTEGER NOT NULL DEFAULT 0,
  platform_fee INTEGER NOT NULL DEFAULT 0,
  worker_payout INTEGER NOT NULL DEFAULT 0,
  amount_inr INTEGER NOT NULL,
  platform_fee_inr INTEGER NOT NULL,
  handover_spot TEXT NOT NULL,       -- 'MAIN_GATE' | 'LIBRARY' | 'CANTEEN' | 'DEPT_LOBBY'
  handover_otp_hash TEXT,
  handover_otp_plain TEXT,
  otp_attempts INTEGER NOT NULL DEFAULT 0,
  booking_paid INTEGER NOT NULL DEFAULT 0,
  worker_switches INTEGER NOT NULL DEFAULT 0,
  accepted_at INTEGER,
  status TEXT NOT NULL DEFAULT 'CREATED', -- CREATED | PAID_ESCROW | ACCEPTED | HANDOVER_SUBMITTED | COMPLETED_APPROVED | PAYOUT_QUEUED | PAID_OUT | DISPUTED | CANCELLED
  cf_order_id TEXT,
  cf_transfer_id TEXT,
  gateway_order_id TEXT,
  gateway_payment_id TEXT UNIQUE,
  proof_image_key TEXT,
  deadline_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_orders_users ON orders(customer_id, worker_id);

-- Private Order Messages
CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  order_id TEXT NOT NULL REFERENCES orders(id),
  sender_id TEXT NOT NULL REFERENCES users(id),
  body TEXT,
  image_key TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_order_time ON messages(order_id, created_at ASC);

-- Abuse & Dispute Reports
CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  order_id TEXT NOT NULL REFERENCES orders(id),
  reporter_id TEXT NOT NULL REFERENCES users(id),
  reason TEXT NOT NULL,
  utr_image_key TEXT,
  status TEXT NOT NULL DEFAULT 'OPEN', -- 'OPEN' | 'RESOLVED'
  admin_note TEXT,
  created_at INTEGER NOT NULL
);
