-- RecordMate MVP database schema (Cloudflare D1 / SQLite)
-- Applied via: wrangler d1 execute recordmate --file=schema.sql

-- Users
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'USER', -- 'USER' | 'ADMIN'
  gateway_account_id TEXT,
  campus_name TEXT,
  payout_upi TEXT,                   -- Validated UPI ID for direct customer-to-worker payment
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
  page_count INTEGER NOT NULL DEFAULT 1,
  diagram_count INTEGER NOT NULL DEFAULT 0,
  amount_inr INTEGER NOT NULL,       -- Worker payment (direct UPI at handover)
  platform_fee_inr INTEGER NOT NULL, -- Flat booking fee from env.BOOKING_FEE_INR (default 10)
  handover_spot TEXT NOT NULL,       -- 'MAIN_GATE' | 'LIBRARY' | 'CANTEEN' | 'DEPT_LOBBY'
  handover_otp_hash TEXT,            -- Generated on BOOKING_PAID
  handover_otp_plain TEXT,           -- Returned ONLY to customer_id
  otp_attempts INTEGER NOT NULL DEFAULT 0, -- Brute-force lock at 5 failed attempts
  booking_paid INTEGER NOT NULL DEFAULT 0, -- Preserved across Switch Worker / Overdue reopen
  worker_switches INTEGER NOT NULL DEFAULT 0, -- Max 1 free pre-handover switch
  accepted_at INTEGER,               -- Used for 2-hour anti-lock expiry if unpaid
  status TEXT NOT NULL DEFAULT 'OPEN',
  gateway_order_id TEXT,
  gateway_payment_id TEXT UNIQUE,    -- Prevents duplicate webhook processing
  proof_image_key TEXT,              -- R2 object key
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
  image_key TEXT,                    -- R2 object key (optional)
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_order_time ON messages(order_id, created_at ASC);

-- Abuse & Dispute Reports
CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  order_id TEXT NOT NULL REFERENCES orders(id),
  reporter_id TEXT NOT NULL REFERENCES users(id),
  reason TEXT NOT NULL,
  utr_image_key TEXT,                -- Optional R2 key for UTR / payment screenshot
  status TEXT NOT NULL DEFAULT 'OPEN', -- 'OPEN' | 'RESOLVED'
  admin_note TEXT,
  created_at INTEGER NOT NULL
);
