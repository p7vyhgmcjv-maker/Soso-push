// worker-push/src/push.js
var encoder = new TextEncoder();
function b64urlEncode(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(value) {
  const normalized = String(value).replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
function concatBytes(...chunks) {
  const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}
async function hkdf(ikm, salt, info, length) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info },
    key,
    length * 8
  );
  return new Uint8Array(bits);
}
async function vapidAuthorization(endpoint, vapid) {
  const audience = new URL(endpoint).origin;
  let jwk;
  if (vapid.privateJwk) {
    jwk = { ...vapid.privateJwk, ext: true };
  } else {
    const publicKey = b64urlDecode(vapid.publicKey);
    const privateKey = b64urlDecode(vapid.privateKey);
    if (publicKey.length !== 65 || publicKey[0] !== 4) throw new Error("Invalid VAPID public key");
    if (privateKey.length !== 32) throw new Error("Invalid VAPID private key");
    jwk = {
      kty: "EC",
      crv: "P-256",
      x: b64urlEncode(publicKey.slice(1, 33)),
      y: b64urlEncode(publicKey.slice(33, 65)),
      d: b64urlEncode(privateKey),
      ext: true
    };
  }
  const key = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  const header = b64urlEncode(encoder.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const claims = b64urlEncode(
    encoder.encode(
      JSON.stringify({
        aud: audience,
        exp: Math.floor(Date.now() / 1e3) + 12 * 60 * 60,
        sub: vapid.subject || "mailto:soso@example.com"
      })
    )
  );
  const unsigned = `${header}.${claims}`;
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, encoder.encode(unsigned))
  );
  return `vapid t=${unsigned}.${b64urlEncode(signature)}, k=${vapid.publicKey}`;
}
async function encryptPayload(payloadText, subscription) {
  const userPublicKey = b64urlDecode(subscription.keys.p256dh);
  const authSecret = b64urlDecode(subscription.keys.auth);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const recordSize = 4096;
  const ephemeral = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  const ephemeralPublic = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));
  const uaKey = await crypto.subtle.importKey(
    "raw",
    userPublicKey,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const sharedSecret = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, ephemeral.privateKey, 256)
  );
  const info = concatBytes(encoder.encode("WebPush: info\0"), userPublicKey, ephemeralPublic);
  const ikm = await hkdf(sharedSecret, authSecret, info, 32);
  const contentKey = await hkdf(ikm, salt, encoder.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(ikm, salt, encoder.encode("Content-Encoding: nonce\0"), 12);
  const plaintext = encoder.encode(payloadText);
  const padded = concatBytes(plaintext, new Uint8Array([2]));
  const aesKey = await crypto.subtle.importKey("raw", contentKey, "AES-GCM", false, ["encrypt"]);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, tagLength: 128 }, aesKey, padded)
  );
  const header = new Uint8Array(21);
  header.set(salt, 0);
  new DataView(header.buffer).setUint32(16, recordSize, false);
  header[20] = 65;
  return concatBytes(header, ephemeralPublic, ciphertext);
}
async function sendWebPush(subscription, payloadText, vapid, { ttl = 3600, urgency = "normal" } = {}) {
  if (!subscription?.endpoint || !subscription?.keys?.p256dh || !subscription?.keys?.auth) {
    return { ok: false, status: 0, error: "invalid-subscription" };
  }
  const body = await encryptPayload(payloadText, subscription);
  const authorization = await vapidAuthorization(subscription.endpoint, vapid);
  const response = await fetch(subscription.endpoint, {
    method: "POST",
    headers: {
      Authorization: authorization,
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      TTL: String(ttl),
      Urgency: urgency
    },
    body
  });
  if (response.ok) return { ok: true, status: response.status };
  const detail = await response.text().catch(() => "");
  return { ok: false, status: response.status, error: detail.slice(0, 300) };
}

// worker-push/src/index.js
var json = (data, status = 200, extra = {}) => new Response(JSON.stringify(data), {
  status,
  headers: {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    ...extra
  }
});
var isStr = (v, max = 500) => typeof v === "string" && v.length > 0 && v.length <= max;
var isDeviceId = (v) => typeof v === "string" && /^[a-zA-Z0-9_-]{16,80}$/.test(v);
var nowIso = () => (/* @__PURE__ */ new Date()).toISOString();
var schemaReady = false;
async function ensureSchema(env) {
  if (schemaReady) return;
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS subscribers (
      device_id TEXT PRIMARY KEY,
      token TEXT NOT NULL,
      subscription TEXT NOT NULL,
      settings TEXT NOT NULL,
      messages TEXT NOT NULL,
      reminders TEXT NOT NULL DEFAULT '[]',
      timezone TEXT NOT NULL DEFAULT 'UTC',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS sends (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      device_id TEXT NOT NULL,
      slot TEXT NOT NULL,
      message_id TEXT,
      sent_at TEXT NOT NULL,
      UNIQUE(device_id, slot)
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS secrets (
      name TEXT PRIMARY KEY,
      value TEXT NOT NULL
    )`)
  ]);
  schemaReady = true;
}
async function getVapid(env) {
  const row = await env.DB.prepare("SELECT value FROM secrets WHERE name = 'vapid'").first();
  if (row) return JSON.parse(row.value);
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const publicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const record = {
    publicKey: b64urlEncode(publicRaw),
    privateJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d },
    subject: env.VAPID_SUBJECT || "mailto:soso.app@example.com",
    createdAt: nowIso()
  };
  await env.DB.prepare("INSERT OR IGNORE INTO secrets (name, value) VALUES ('vapid', ?)").bind(JSON.stringify(record)).run();
  const stored = await env.DB.prepare("SELECT value FROM secrets WHERE name = 'vapid'").first();
  return JSON.parse(stored.value);
}
function sanitizeNotif(input = {}) {
  const clampInt = (v, min, max, fallback) => {
    const n = Number.parseInt(v, 10);
    return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fallback;
  };
  const times = Array.isArray(input.times) ? input.times.filter((t) => typeof t === "string" && /^([01]\d|2[0-3]):[0-5]\d$/.test(t)).slice(0, 12) : [];
  const weekdays = Array.isArray(input.weekdays) ? [...new Set(input.weekdays.map(Number).filter((d) => Number.isInteger(d) && d >= 0 && d <= 6))] : [0, 1, 2, 3, 4, 5, 6];
  return {
    enabled: !!input.enabled,
    times,
    perDay: clampInt(input.perDay, 1, 12, times.length || 3),
    weekdays: weekdays.length ? weekdays : [0, 1, 2, 3, 4, 5, 6],
    quietStart: /^\d{2}:\d{2}$/.test(input.quietStart) ? input.quietStart : "23:00",
    quietEnd: /^\d{2}:\d{2}$/.test(input.quietEnd) ? input.quietEnd : "07:00",
    favoritesOnly: !!input.favoritesOnly,
    avoidRepeat: input.avoidRepeat !== false,
    randomMode: input.randomMode !== false,
    excludeIds: Array.isArray(input.excludeIds) ? input.excludeIds.filter((id) => typeof id === "string" && id.length <= 64).slice(0, 500) : [],
    origin: typeof input.origin === "string" && /^https?:\/\//.test(input.origin) ? input.origin.slice(0, 200) : ""
  };
}
function sanitizeMessages(input) {
  if (!Array.isArray(input)) return [];
  return input.filter((m) => m && isStr(String(m.text || ""), 1200)).slice(0, 800).map((m) => ({
    id: typeof m.id === "string" ? m.id.slice(0, 64) : crypto.randomUUID(),
    text: String(m.text).slice(0, 1200),
    favorite: !!m.favorite,
    title: isStr(String(m.title || ""), 160) ? String(m.title).slice(0, 160) : ""
  }));
}
function sanitizeReminders(input) {
  if (!Array.isArray(input)) return [];
  return input.filter((r) => r && isStr(String(r.id || ""), 64)).slice(0, 200).map((r) => ({
    id: String(r.id).slice(0, 64),
    title: String(r.title || "").slice(0, 140),
    messageId: typeof r.messageId === "string" ? r.messageId.slice(0, 64) : null,
    date: /^\d{4}-\d{2}-\d{2}$/.test(r.date) ? r.date : null,
    time: /^\d{2}:\d{2}$/.test(r.time) ? r.time : "09:00",
    repeat: ["once", "daily", "weekly"].includes(r.repeat) ? r.repeat : "once",
    weekdays: Array.isArray(r.weekdays) ? [...new Set(r.weekdays.map(Number).filter((d) => Number.isInteger(d) && d >= 0 && d <= 6))] : [],
    enabled: r.enabled !== false
  })).filter((r) => r.date);
}
function localParts(timeZone, date = /* @__PURE__ */ new Date()) {
  let tz = timeZone;
  try {
    new Intl.DateTimeFormat("en-GB", { timeZone: tz }).format();
  } catch {
    tz = "UTC";
  }
  const fmt = new Intl.DateTimeFormat("en-GB", {
    timeZone: tz,
    hourCycle: "h23",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    weekday: "short"
  });
  const parts = Object.fromEntries(
    fmt.formatToParts(date).filter((p) => p.type !== "literal").map((p) => [p.type, p.value])
  );
  const map = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
  const hour = parts.hour === "24" ? "00" : parts.hour;
  return {
    time: `${hour}:${parts.minute}`,
    hour: Number(hour),
    minute: Number(parts.minute),
    date: `${parts.year}-${parts.month}-${parts.day}`,
    weekday: map[parts.weekday] ?? date.getUTCDay()
  };
}
var toMinutes = (t) => {
  const [h, m] = String(t || "00:00").split(":").map(Number);
  return h * 60 + m;
};
function inQuietHours(settings, nowMinutes) {
  const start = toMinutes(settings.quietStart);
  const end = toMinutes(settings.quietEnd);
  if (start === end) return false;
  return start < end ? nowMinutes >= start && nowMinutes < end : nowMinutes >= start || nowMinutes < end;
}
function pickMessage(subscriber, settings, lastMessageId) {
  const excluded = new Set(settings.excludeIds || []);
  let pool = subscriber.messages.filter((m) => settings.favoritesOnly ? m.favorite : true);
  const notExcluded = pool.filter((m) => !excluded.has(m.id));
  if (notExcluded.length) pool = notExcluded;
  if (!pool.length) return null;
  if (settings.avoidRepeat && pool.length > 1 && lastMessageId) {
    const filtered = pool.filter((m) => m.id !== lastMessageId);
    if (filtered.length) pool = filtered;
  }
  if (settings.randomMode === false) {
    const index = subscriber.sentCount % pool.length;
    return pool[index];
  }
  return pool[crypto.getRandomValues(new Uint32Array(1))[0] % pool.length];
}
function nextRuns(settings, timeZone, count = 5) {
  if (!settings.enabled || !settings.times.length) return [];
  const runs = [];
  const now = /* @__PURE__ */ new Date();
  for (let dayOffset = 0; dayOffset < 14 && runs.length < count; dayOffset += 1) {
    const probe = new Date(now.getTime() + dayOffset * 864e5);
    const { date, weekday } = localParts(timeZone, probe);
    if (!settings.weekdays.includes(weekday)) continue;
    for (const time of [...settings.times].sort()) {
      const [h, m] = time.split(":").map(Number);
      if (dayOffset === 0) {
        const { hour, minute } = localParts(timeZone);
        if (h * 60 + m <= hour * 60 + minute) continue;
      }
      runs.push({ date, time });
      if (runs.length >= count) break;
    }
  }
  return runs;
}
async function readSubscriber(env, deviceId) {
  const row = await env.DB.prepare("SELECT * FROM subscribers WHERE device_id = ?").bind(deviceId).first();
  if (!row) return null;
  return {
    deviceId: row.device_id,
    token: row.token,
    subscription: JSON.parse(row.subscription),
    settings: JSON.parse(row.settings),
    messages: JSON.parse(row.messages),
    reminders: row.reminders ? JSON.parse(row.reminders) : [],
    timezone: row.timezone,
    sentCount: 0
  };
}
async function sendToSubscriber(env, subscriber, message, kind = "message") {
  const settings = subscriber.settings;
  const origin = settings.origin || "";
  const text = message ? message.text : kind === "test" ? "Test notification — your reminders are working ♡" : "A little reminder ♡";
  const payload = JSON.stringify({
    title: message?.title || "SOSO ♡",
    body: text,
    icon: origin ? `${origin}/icons/icon-192.png` : "/icons/icon-192.png",
    badge: origin ? `${origin}/icons/badge-72.png` : "/icons/badge-72.png",
    tag: `soso-${Date.now()}`,
    url: "/#/home",
    kind
  });
  const result = await sendWebPush(subscriber.subscription, payload, await getVapid(env));
  if (!result.ok && (result.status === 404 || result.status === 410)) {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM subscribers WHERE device_id = ?").bind(subscriber.deviceId),
      env.DB.prepare("DELETE FROM sends WHERE device_id = ?").bind(subscriber.deviceId)
    ]);
  }
  return result;
}
async function recordSend(env, deviceId, slot, messageId) {
  await env.DB.prepare("INSERT OR IGNORE INTO sends (device_id, slot, message_id, sent_at) VALUES (?, ?, ?, ?)").bind(deviceId, slot, messageId || null, nowIso()).run();
}
async function hasSent(env, deviceId, slot) {
  const row = await env.DB.prepare("SELECT 1 AS hit FROM sends WHERE device_id = ? AND slot = ?").bind(deviceId, slot).first();
  return !!row;
}
async function lastSend(env, deviceId) {
  return env.DB.prepare("SELECT slot, message_id, sent_at FROM sends WHERE device_id = ? ORDER BY id DESC LIMIT 1").bind(deviceId).first();
}
async function schedulerTick(env) {
  await ensureSchema(env);
  const rows = await env.DB.prepare("SELECT * FROM subscribers").all();
  const results = [];
  for (const row of rows.results || []) {
    const subscriber = {
      deviceId: row.device_id,
      token: row.token,
      subscription: JSON.parse(row.subscription),
      settings: JSON.parse(row.settings),
      messages: JSON.parse(row.messages),
      reminders: row.reminders ? JSON.parse(row.reminders) : [],
      timezone: row.timezone
    };
    const settings = subscriber.settings;
    const now = localParts(subscriber.timezone);
    const last = await lastSend(env, subscriber.deviceId);
    subscriber.sentCount = await env.DB.prepare("SELECT COUNT(*) AS n FROM sends WHERE device_id = ?").bind(subscriber.deviceId).first().then((r) => r?.n || 0);
    if (settings.enabled && settings.times?.length && settings.weekdays.includes(now.weekday) && !inQuietHours(settings, now.hour * 60 + now.minute) && settings.times.includes(now.time)) {
      const slot = `${now.date}T${now.time}`;
      if (!await hasSent(env, subscriber.deviceId, slot)) {
        const message = pickMessage(subscriber, settings, last?.message_id);
        if (message) {
          const sent = await sendToSubscriber(env, subscriber, message);
          if (sent.ok) await recordSend(env, subscriber.deviceId, slot, message.id);
          results.push({ device: subscriber.deviceId.slice(0, 8), slot, kind: "message", ok: sent.ok, status: sent.status });
        }
      }
    }
    for (const reminder of subscriber.reminders || []) {
      if (!reminder.enabled || reminder.time !== now.time) continue;
      let due = false;
      if (reminder.repeat === "once") due = reminder.date === now.date;
      else if (reminder.repeat === "daily") due = now.date >= reminder.date;
      else if (reminder.repeat === "weekly") {
        const days = reminder.weekdays.length ? reminder.weekdays : [(/* @__PURE__ */ new Date(`${reminder.date}T00:00:00Z`)).getUTCDay()];
        due = now.date >= reminder.date && days.includes(now.weekday);
      }
      if (!due) continue;
      const slot = `rem:${reminder.id}:${now.date}T${now.time}`;
      if (await hasSent(env, subscriber.deviceId, slot)) continue;
      const linked = subscriber.messages.find((m) => m.id === reminder.messageId);
      const message = linked || pickMessage(subscriber, settings, last?.message_id);
      if (!message) continue;
      const sent = await sendToSubscriber(env, subscriber, { ...message, title: reminder.title || message.title });
      if (sent.ok) await recordSend(env, subscriber.deviceId, slot, message.id);
      results.push({ device: subscriber.deviceId.slice(0, 8), slot, kind: "reminder", ok: sent.ok, status: sent.status });
    }
  }
  return results;
}
var ORIGIN_FALLBACK = "https://soso-54p1es.freebuff.site";
function cors(req, env) {
  const allowed = String(env.SOSO_ALLOWED_ORIGINS || ORIGIN_FALLBACK).split(",").map((o) => o.trim()).filter(Boolean);
  const origin = req.headers.get("Origin");
  const allowAll = allowed.includes("*");
  const headers = {
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-Admin-Key",
    "Access-Control-Max-Age": "86400"
  };
  if (origin && (allowAll || allowed.includes(origin))) {
    headers["Access-Control-Allow-Origin"] = allowAll ? "*" : origin;
    headers.Vary = "Origin";
  }
  return headers;
}
var index_default = {
  async fetch(request, env) {
    const url = new URL(request.url);
    const headers = cors(request, env);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers });
    if (!url.pathname.startsWith("/api/")) return json({ ok: false, error: "Not found." }, 404, headers);
    try {
      await ensureSchema(env);
      if (url.pathname === "/api/health") {
        const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM subscribers").first();
        const vapid = await getVapid(env);
        return json(
          {
            ok: true,
            push: true,
            subscribers: count?.n || 0,
            vapidPublicKey: vapid.publicKey.slice(0, 12) + "…",
            time: nowIso()
          },
          200,
          headers
        );
      }
      if (url.pathname === "/api/push/config") {
        const vapid = await getVapid(env);
        return json(
          { ok: true, publicKey: vapid.publicKey, subject: vapid.subject },
          200,
          headers
        );
      }
      if (url.pathname === "/api/push/subscribe" && request.method === "POST") {
        const body = await request.json();
        const { deviceId, subscription, settings, messages, reminders, timezone } = body || {};
        if (!isDeviceId(deviceId)) return json({ ok: false, error: "Invalid device id." }, 400, headers);
        if (!subscription?.endpoint || !subscription?.keys?.p256dh || !subscription?.keys?.auth) {
          return json({ ok: false, error: "Invalid push subscription." }, 400, headers);
        }
        if (String(subscription.endpoint).length > 1e3) {
          return json({ ok: false, error: "Subscription endpoint too long." }, 400, headers);
        }
        const token = [...crypto.getRandomValues(new Uint8Array(24))].map((b) => b.toString(16).padStart(2, "0")).join("");
        const cleanSettings = sanitizeNotif(settings);
        const cleanMessages = sanitizeMessages(messages);
        const tz = typeof timezone === "string" ? timezone.slice(0, 64) : "UTC";
        await env.DB.prepare(
          `INSERT INTO subscribers (device_id, token, subscription, settings, messages, reminders, timezone, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(device_id) DO UPDATE SET
             token = excluded.token,
             subscription = excluded.subscription,
             settings = excluded.settings,
             messages = excluded.messages,
             reminders = excluded.reminders,
             timezone = excluded.timezone,
             updated_at = excluded.updated_at`
        ).bind(
          deviceId,
          token,
          JSON.stringify(subscription),
          JSON.stringify(cleanSettings),
          JSON.stringify(cleanMessages),
          JSON.stringify(sanitizeReminders(reminders)),
          tz,
          nowIso(),
          nowIso()
        ).run();
        return json(
          { ok: true, token, nextRuns: nextRuns(cleanSettings, tz), messageCount: cleanMessages.length },
          200,
          headers
        );
      }
      if (url.pathname === "/api/push/sync" && request.method === "POST") {
        const body = await request.json();
        const { deviceId, token, settings, messages, reminders, timezone } = body || {};
        if (!isDeviceId(deviceId)) return json({ ok: false, error: "Invalid device id." }, 400, headers);
        const existing = await readSubscriber(env, deviceId);
        if (!existing || existing.token !== token) {
          return json({ ok: false, error: "Unknown device. Please re-enable notifications." }, 401, headers);
        }
        const cleanSettings = sanitizeNotif({ ...settings, origin: settings?.origin || existing.settings.origin });
        const cleanMessages = sanitizeMessages(messages);
        const tz = typeof timezone === "string" ? timezone.slice(0, 64) : existing.timezone;
        await env.DB.prepare(
          `UPDATE subscribers
             SET settings = ?, messages = ?, reminders = ?, timezone = ?, updated_at = ?
           WHERE device_id = ?`
        ).bind(
          JSON.stringify(cleanSettings),
          JSON.stringify(cleanMessages),
          JSON.stringify(sanitizeReminders(reminders)),
          tz,
          nowIso(),
          deviceId
        ).run();
        return json({ ok: true, nextRuns: nextRuns(cleanSettings, tz), messageCount: cleanMessages.length }, 200, headers);
      }
      if (url.pathname === "/api/push/test" && request.method === "POST") {
        const body = await request.json();
        const { deviceId, token } = body || {};
        if (!isDeviceId(deviceId)) return json({ ok: false, error: "Invalid device id." }, 400, headers);
        const subscriber = await readSubscriber(env, deviceId);
        if (!subscriber || subscriber.token !== token) {
          return json({ ok: false, error: "Unknown device." }, 401, headers);
        }
        subscriber.sentCount = 0;
        const message = pickMessage(subscriber, subscriber.settings, null);
        const sent = await sendToSubscriber(
          env,
          subscriber,
          message || { text: "This is how your SOSO reminders will look ♡" },
          "test"
        );
        return json({ ok: sent.ok, status: sent.status, error: sent.error }, sent.ok ? 200 : 502, headers);
      }
      if (url.pathname === "/api/push/status") {
        const deviceId = url.searchParams.get("deviceId");
        const token = url.searchParams.get("token");
        if (!isDeviceId(deviceId)) return json({ ok: false, error: "Invalid device id." }, 400, headers);
        const subscriber = await readSubscriber(env, deviceId);
        if (!subscriber || subscriber.token !== token) {
          return json({ ok: false, subscribed: false }, 200, headers);
        }
        const last = await lastSend(env, deviceId);
        const sentCount = await env.DB.prepare("SELECT COUNT(*) AS n FROM sends WHERE device_id = ?").bind(deviceId).first();
        return json(
          {
            ok: true,
            subscribed: true,
            nextRuns: nextRuns(subscriber.settings, subscriber.timezone),
            lastSend: last || null,
            sentCount: sentCount?.n || 0,
            messageCount: subscriber.messages.length,
            timezone: subscriber.timezone
          },
          200,
          headers
        );
      }
      if (url.pathname === "/api/push/unsubscribe" && request.method === "POST") {
        const { deviceId, token } = await request.json() || {};
        if (!isDeviceId(deviceId)) return json({ ok: false, error: "Invalid device id." }, 400, headers);
        const subscriber = await readSubscriber(env, deviceId);
        if (subscriber && (!token || subscriber.token === token)) {
          await env.DB.batch([
            env.DB.prepare("DELETE FROM subscribers WHERE device_id = ?").bind(deviceId),
            env.DB.prepare("DELETE FROM sends WHERE device_id = ?").bind(deviceId)
          ]);
        }
        return json({ ok: true }, 200, headers);
      }
      const adminKey = url.searchParams.get("key") || request.headers.get("X-Admin-Key");
      if (url.pathname.startsWith("/api/admin/")) {
        if (!env.ADMIN_KEY || adminKey !== env.ADMIN_KEY) {
          return json({ ok: false, error: "Unauthorized." }, 401, headers);
        }
        if (url.pathname === "/api/admin/stats") {
          const rows = await env.DB.prepare(
            `SELECT device_id, timezone, length(messages) AS messages_len, updated_at,
                    (SELECT COUNT(*) FROM sends WHERE sends.device_id = subscribers.device_id) AS sent
             FROM subscribers`
          ).all();
          const list = [];
          for (const row of rows.results || []) {
            const subscriber = await readSubscriber(env, row.device_id);
            list.push({
              device: row.device_id,
              timezone: row.timezone,
              messagesBytes: row.messages_len,
              sent: row.sent,
              updatedAt: row.updated_at,
              settings: {
                enabled: subscriber.settings.enabled,
                times: subscriber.settings.times,
                weekdays: subscriber.settings.weekdays,
                quiet: [subscriber.settings.quietStart, subscriber.settings.quietEnd],
                randomMode: subscriber.settings.randomMode
              },
              reminders: subscriber.reminders.length,
              nextRuns: nextRuns(subscriber.settings, subscriber.timezone, 4),
              lastSend: await lastSend(env, row.device_id)
            });
          }
          return json({ ok: true, subscribers: list.length, list, time: nowIso() }, 200, headers);
        }
        if (url.pathname === "/api/admin/test" && request.method === "POST") {
          const rows = await env.DB.prepare("SELECT device_id FROM subscribers").all();
          const out = [];
          for (const row of rows.results || []) {
            const subscriber = await readSubscriber(env, row.device_id);
            const sent = await sendToSubscriber(
              env,
              subscriber,
              { text: "SOSO is connected ♡ your scheduled messages are live." },
              "test"
            );
            out.push({ device: row.device_id.slice(0, 8), ok: sent.ok, status: sent.status, error: sent.error });
          }
          return json({ ok: out.every((o) => o.ok), sent: out }, 200, headers);
        }
        if (url.pathname === "/api/admin/tick" && request.method === "POST") {
          const results = await schedulerTick(env);
          return json({ ok: true, results }, 200, headers);
        }
      }
      return json({ ok: false, error: "Not found." }, 404, headers);
    } catch (error) {
      return json({ ok: false, error: String(error.message || error).slice(0, 300) }, 500, headers);
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(
      schedulerTick(env).catch((error) => {
        console.error("[scheduler]", error.message);
      })
    );
  }
};
export {
  index_default as default,
  schedulerTick
};
