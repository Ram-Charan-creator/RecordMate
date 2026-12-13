// Reliable Email (Resend / Brevo) + Web Push notifications for RecordMate events.
import { sendWebPush } from './push.js';

function escapeHtml(s) {
  return String(s || '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[c]));
}

export async function sendEmail(env, { to, subject, text, html }) {
  if (!to || !String(to).includes('@')) return { ok: false, skipped: true };
  const appUrl = String((env && env.APP_URL) || 'https://recordmate.proveit.co.in').replace(/\/$/, '');
  const htmlBody =
    html ||
    `<div style="font-family:Inter,system-ui,sans-serif;color:#111827;max-width:520px;margin:auto;padding:16px;border:1px solid #e5e7eb;border-radius:12px;">
      <div style="font-weight:700;font-size:18px;margin-bottom:8px;">Record<span style="color:#F97316;">Mate</span></div>
      <p style="font-size:14px;line-height:1.5;margin:0 0 14px;">${escapeHtml(text)}</p>
      <a href="${appUrl}" style="display:inline-block;background:#F97316;color:#fff;text-decoration:none;font-weight:600;font-size:13px;padding:10px 16px;border-radius:8px;">Open RecordMate</a>
    </div>`;

  const provider = String((env && env.EMAIL_PROVIDER) || '').toLowerCase();
  if ((provider === 'resend' || (!provider && env.RESEND_API_KEY)) && env.RESEND_API_KEY) {
    try {
      const res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${env.RESEND_API_KEY}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: env.EMAIL_FROM || 'RecordMate <noreply@recordmate.proveit.co.in>',
          to,
          subject,
          html: htmlBody,
        }),
      });
      return { ok: res.ok, provider: 'resend' };
    } catch (e) {
      console.warn('Resend email failed:', e && e.message);
      return { ok: false };
    }
  }

  if ((provider === 'brevo' || (!provider && env.BREVO_API_KEY)) && env.BREVO_API_KEY) {
    try {
      const res = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: {
          'api-key': env.BREVO_API_KEY,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          sender: { name: 'RecordMate', email: env.EMAIL_FROM_ADDR || 'noreply@recordmate.proveit.co.in' },
          to: [{ email: to }],
          subject,
          htmlContent: htmlBody,
        }),
      });
      return { ok: res.ok, provider: 'brevo' };
    } catch (e) {
      console.warn('Brevo email failed:', e && e.message);
      return { ok: false };
    }
  }

  // Fallback structured log (never exposes email in API responses)
  console.log(`[ALERT EMAIL] subject="${subject}" body="${text}"`);
  return { ok: false, logged: true };
}

export async function pushToUserIds(env, userIds, payload) {
  const uniqueIds = [...new Set((userIds || []).filter(Boolean))];
  if (!uniqueIds.length || !env || !env.DB) return;

  const placeholders = uniqueIds.map(() => '?').join(',');
  const subsRes = await env.DB.prepare(
    `SELECT id, endpoint, p256dh, auth FROM push_subscriptions WHERE user_id IN (${placeholders}) LIMIT 100`
  )
    .bind(...uniqueIds)
    .all();

  const subs = subsRes.results || [];
  for (const sub of subs) {
    const res = await sendWebPush(env, sub, payload);
    if (res && res.gone) {
      await env.DB.prepare('DELETE FROM push_subscriptions WHERE id = ?').bind(sub.id).run();
    }
  }
}

export async function notifyUsers(env, users, { title, body, url = '/dashboard.html', kind = 'INFO', orderId = null, emailSubject }) {
  const list = (users || []).filter(Boolean);
  if (!list.length) return;
  const appUrl = String((env && env.APP_URL) || 'https://recordmate.proveit.co.in').replace(/\/$/, '');
  const fullUrl = url.startsWith('http') ? url : `${appUrl}${url.startsWith('/') ? url : '/' + url}`;
  const ts = Date.now();

  const dbWrites =
    env && env.DB
      ? list.map((u) =>
          env.DB.prepare(
            'INSERT INTO notifications (id, user_id, title, body, url, kind, order_id, is_read, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)'
          )
            .bind(crypto.randomUUID(), u.id, String(title || 'RecordMate'), String(body || ''), url, kind, orderId, ts)
            .run()
        )
      : [];

  await Promise.allSettled([
    ...dbWrites,
    pushToUserIds(
      env,
      list.map((u) => u.id),
      { title, body, url, kind, orderId }
    ),
    ...list.map((u) =>
      u.email
        ? sendEmail(env, {
            to: u.email,
            subject: emailSubject || title,
            text: `${body} — Open: ${fullUrl}`,
          })
        : Promise.resolve()
    ),
  ]);
}

// (a) New OPEN/PAID order posted -> notify only matching-gender verified workers
export async function notifyMatchingWorkersNewOrder(env, order, customer) {
  if (!order || !customer || customer.verification_status !== 'VERIFIED' || !['M', 'F'].includes(customer.verified_gender)) {
    return;
  }
  const workersRes = await env.DB.prepare(
    "SELECT id, email FROM users WHERE role = 'USER' AND is_blocked = 0 AND verification_status = 'VERIFIED' AND verified_gender = ? AND id != ? LIMIT 100"
  )
    .bind(customer.verified_gender, customer.id)
    .all();
  const workers = workersRes.results || [];
  if (!workers.length) return;

  const amount = Number(order.worker_payout || order.amount_inr || 0);
  await notifyUsers(env, workers, {
    title: 'New RecordMate Request',
    body: `"${order.title}" (${order.page_count || 5}p) — Earn ₹${amount}. Accept now!`,
    url: `/order.html?id=${encodeURIComponent(order.id)}`,
    kind: 'ORDER_NEW',
    orderId: order.id,
    emailSubject: `New matched request on RecordMate: ${order.title}`,
  });
}

// (b) Order ACCEPTED -> notify customer to pay via Cashfree to confirm deal
export async function notifyOrderAccepted(env, order) {
  const customer = await env.DB.prepare('SELECT id, email FROM users WHERE id = ?').bind(order.customer_id).first();
  if (!customer) return;
  const amt = Number(order.total_amount || order.amount_inr || 0);
  const alreadyPaid = Number(order.booking_paid || 0) === 1;
  await notifyUsers(env, [customer], {
    title: 'Helper Accepted Your Request!',
    body: alreadyPaid
      ? `A verified helper accepted "${order.title}". Chat is active in Order Room.`
      : `A verified helper accepted "${order.title}". Pay ₹${amt} via Cashfree to confirm the deal & unlock chat.`,
    url: `/order.html?id=${encodeURIComponent(order.id)}`,
    kind: 'ORDER_ACCEPTED',
    orderId: order.id,
  });
}

// (c1) BOOKING_PAID / PAID_ESCROW -> notify customer
export async function notifyOrderPaid(env, order, customer) {
  const c = customer || (await env.DB.prepare('SELECT id, email FROM users WHERE id = ?').bind(order.customer_id).first());
  if (!c) return;
  await notifyUsers(env, [c], {
    title: 'Payment Confirmed!',
    body: `Payment confirmed for "${order.title}". Private chat & your 6-digit handover OTP are unlocked.`,
    url: `/order.html?id=${encodeURIComponent(order.id)}`,
    kind: 'PAYMENT',
    orderId: order.id,
  });
}

// (c2) New chat message -> notify recipient participant
export async function notifyNewChatMessage(env, order, senderId, messageText) {
  const targetId = senderId === order.customer_id ? order.worker_id : order.customer_id;
  if (!targetId) return;
  const target = await env.DB.prepare('SELECT id, email FROM users WHERE id = ?').bind(targetId).first();
  if (!target) return;
  const preview = messageText ? messageText.slice(0, 80) : 'Sent an image';
  await notifyUsers(env, [target], {
    title: `New message: ${order.title}`,
    body: preview,
    url: `/order.html?id=${encodeURIComponent(order.id)}`,
    kind: 'CHAT',
    orderId: order.id,
  });
}

// (d) HANDOVER_READY / HANDOVER_SUBMITTED -> notify customer
export async function notifyHandoverReady(env, order) {
  const customer = await env.DB.prepare('SELECT id, email FROM users WHERE id = ?').bind(order.customer_id).first();
  if (!customer) return;
  await notifyUsers(env, [customer], {
    title: 'Proof Ready for Handover!',
    body: `Helper uploaded proof for "${order.title}". Inspect proof & meet at the daytime safe zone (9 AM–6 PM).`,
    url: `/order.html?id=${encodeURIComponent(order.id)}`,
    kind: 'HANDOVER',
    orderId: order.id,
  });
}

// (e) Cron job: 12h & 2h deadline reminders + auto-reopen unpaid ACCEPTED > 2h
export async function runDeadlineReminders(env) {
  if (!env || !env.DB) return { checked: 0, sent12h: 0, sent2h: 0, reopenedUnpaid: 0 };
  const ts = Date.now();
  const twoHoursMs = 2 * 60 * 60 * 1000;
  const reopenRes = await env.DB.prepare(
    "UPDATE orders SET worker_id = NULL, accepted_at = NULL, status = 'OPEN', updated_at = ? " +
      "WHERE status = 'ACCEPTED' AND booking_paid = 0 AND accepted_at IS NOT NULL AND accepted_at < ?"
  )
    .bind(ts, ts - twoHoursMs)
    .run();
  const reopenedUnpaid = reopenRes && reopenRes.meta ? Number(reopenRes.meta.changes || 0) : 0;
  const twelveHoursMs = 12 * 60 * 60 * 1000;

  const res = await env.DB.prepare(
    "SELECT * FROM orders WHERE status IN ('PAID_ESCROW', 'ACCEPTED', 'HANDOVER_SUBMITTED', 'HANDOVER_READY') " +
      'AND deadline_at > ? AND deadline_at <= ? AND (reminder_12h_sent = 0 OR reminder_2h_sent = 0) LIMIT 50'
  )
    .bind(ts, ts + twelveHoursMs)
    .all();

  const orders = res.results || [];
  let sent12h = 0;
  let sent2h = 0;

  for (const o of orders) {
    const remaining = Number(o.deadline_at) - ts;
    const participantIds = [o.customer_id, o.worker_id].filter(Boolean);
    if (!participantIds.length) continue;
    const placeholders = participantIds.map(() => '?').join(',');
    const uRes = await env.DB.prepare(`SELECT id, email FROM users WHERE id IN (${placeholders})`)
      .bind(...participantIds)
      .all();
    const participants = uRes.results || [];

    if (remaining <= twoHoursMs && Number(o.reminder_2h_sent || 0) === 0) {
      const upd = await env.DB.prepare(
        'UPDATE orders SET reminder_2h_sent = 1, reminder_12h_sent = 1 WHERE id = ? AND reminder_2h_sent = 0'
      )
        .bind(o.id)
        .run();
      if (upd && upd.meta && upd.meta.changes === 1) {
        sent2h++;
        await notifyUsers(env, participants, {
          title: '2-Hour Deadline Reminder',
          body: `"${o.title}" is due in under 2 hours! Meet at the daytime safe zone (9 AM–6 PM) to complete handover.`,
          url: `/order.html?id=${encodeURIComponent(o.id)}`,
        });
      }
    } else if (remaining <= twelveHoursMs && Number(o.reminder_12h_sent || 0) === 0) {
      const upd = await env.DB.prepare(
        'UPDATE orders SET reminder_12h_sent = 1 WHERE id = ? AND reminder_12h_sent = 0'
      )
        .bind(o.id)
        .run();
      if (upd && upd.meta && upd.meta.changes === 1) {
        sent12h++;
        await notifyUsers(env, participants, {
          title: '12-Hour Deadline Reminder',
          body: `"${o.title}" is due within 12 hours. Coordinate handover in the Order Room.`,
          url: `/order.html?id=${encodeURIComponent(o.id)}`,
        });
      }
    }
  }

  return { checked: orders.length, sent12h, sent2h };
}
