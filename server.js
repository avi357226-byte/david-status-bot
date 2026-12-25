'use strict';
/*
 * בוט סטטוסים מתוזמנים לוואטסאפ — שירות עצמאי, גרסה מרובת־משתמשים (multi-tenant).
 * כל לקוח מחבר את המספר שלו ב־QR משלו (Baileys, חיבור לא־רשמי), ומתזמן סטטוסים למספר שלו בלבד.
 * אזהרה: חיבור לא־רשמי עלול לגרום לחסימת המספר על ידי וואטסאפ. אין הבטחה לבטיחות.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const VERSION = '2.2.0';
const PORT = parseInt(process.env.PORT || '8080', 10);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const ADMIN_CODE = process.env.ADMIN_CODE || '';
const TZ = 'Asia/Jerusalem';
const GUARD_MS = 24 * 60 * 60 * 1000; // הגנת מספר: סטטוס ראשון רק 24 שעות אחרי חיבור חדש (לכל לקוח בנפרד)
const MAX_BODY = 80 * 1024 * 1024;

const CLIENTS_FILE = path.join(DATA_DIR, 'clients.json');
const CLIENTS_DIR = path.join(DATA_DIR, 'clients');
const GLOBAL_LOG_FILE = path.join(DATA_DIR, 'log.json');
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(CLIENTS_DIR, { recursive: true });

// ---------- helpers: storage ----------
function readJson(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
}
function writeJson(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 1));
  fs.renameSync(tmp, file);
}
let globalLogs = readJson(GLOBAL_LOG_FILE, []);
function glog(event, detail) {
  globalLogs.push({ ts: new Date().toISOString(), event, detail: detail || '' });
  if (globalLogs.length > 300) globalLogs = globalLogs.slice(-300);
  writeJson(GLOBAL_LOG_FILE, globalLogs);
  console.log(new Date().toISOString(), event, detail || '');
}

// ---------- helpers: time (Asia/Jerusalem) ----------
function jerusalemToUtcMs(localStr) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(localStr || '');
  if (!m) return NaN;
  const [, y, mo, d, h, mi] = m.map(Number);
  const guess = Date.UTC(y, mo - 1, d, h, mi);
  const fmt = new Intl.DateTimeFormat('en-US', {
    timeZone: TZ, hourCycle: 'h23',
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit'
  });
  const parts = {};
  for (const p of fmt.formatToParts(new Date(guess))) parts[p.type] = p.value;
  const asUtc = Date.UTC(+parts.year, +parts.month - 1, +parts.day, +parts.hour, +parts.minute, +parts.second);
  return guess - (asUtc - guess);
}
function fmtJerusalem(ts) {
  if (!ts) return '';
  return new Intl.DateTimeFormat('he-IL', {
    timeZone: TZ, day: '2-digit', month: '2-digit', year: 'numeric',
    hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
  }).format(new Date(ts));
}
function fmtDateJerusalem(ts) {
  if (!ts) return '';
  return new Intl.DateTimeFormat('en-CA', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(ts));
}
function jerusalemDateStr(addDays) {
  return new Intl.DateTimeFormat('en-CA', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit' })
    .format(new Date(Date.now() + (addDays || 0) * 86400000));
}
// "2027-01-31" או datetime-local → סוף אותו יום בשעון ישראל (ms). ריק → null (בלי תפוגה)
function parseSubUntil(v) {
  if (v === null || v === undefined || v === '') return null;
  if (typeof v === 'number' && isFinite(v)) return v;
  const s = String(v).trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return jerusalemToUtcMs(s + 'T23:59');
  const ms = jerusalemToUtcMs(s);
  return isNaN(ms) ? null : ms;
}

// ---------- client codes (hashed, never stored in plain text) ----------
function hashCode(code) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(code), salt, 32);
  return salt.toString('hex') + ':' + hash.toString('hex');
}
function verifyCode(code, stored) {
  try {
    const [saltHex, hashHex] = String(stored || '').split(':');
    if (!saltHex || !hashHex) return false;
    const expected = Buffer.from(hashHex, 'hex');
    const actual = crypto.scryptSync(String(code), Buffer.from(saltHex, 'hex'), 32);
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  } catch { return false; }
}
function generateClientCode() {
  return String(crypto.randomInt(10000000, 99999999)); // 8 ספרות
}
function safeEqual(a, b) {
  const ba = Buffer.from(String(a || '')), bb = Buffer.from(String(b || ''));
  return ba.length === bb.length && ba.length > 0 && crypto.timingSafeEqual(ba, bb);
}

// ---------- clients store ----------
function clientDir(id) { return path.join(CLIENTS_DIR, id); }
function newClientRecord(name, phone) {
  return {
    id: crypto.randomUUID(),
    name: String(name || '').trim(),
    phone: String(phone || '').trim(),
    codeHash: '',
    enabled: true,
    subUntil: null, // ms; null = בלי תפוגה
    createdAt: Date.now()
  };
}
let store = readJson(CLIENTS_FILE, null);
if (!store || !Array.isArray(store.clients)) store = { clients: [], defaultClientId: null };
function saveClients() { writeJson(CLIENTS_FILE, store); }
function getClient(id) { return store.clients.find(c => c.id === id) || null; }
function clientExpired(c) { return !!(c && c.subUntil && Date.now() > c.subUntil); }
function clientActive(c) { return !!(c && c.enabled && !clientExpired(c)); }
function findClientByCode(code) {
  if (!code) return null;
  for (const c of store.clients) if (verifyCode(code, c.codeHash)) return c;
  return null;
}
function publicClient(c, session) {
  return {
    id: c.id, name: c.name, phone: c.phone, enabled: c.enabled,
    subUntil: c.subUntil, subUntilText: c.subUntil ? fmtDateJerusalem(c.subUntil) : '',
    expired: clientExpired(c), active: clientActive(c),
    createdAt: c.createdAt, isDefault: store.defaultClientId === c.id,
    waState: session ? session.state : 'idle',
    waPhone: session && session.meta ? (session.meta.phone || null) : null,
    pending: session ? session.queue.filter(i => i.status === 'scheduled').length : 0
  };
}

// ---------- migration from v1 single-user data ----------
(function migrateV1() {
  if (store.clients.length) return;
  const legacyQueue = path.join(DATA_DIR, 'queue.json');
  const legacyMeta = path.join(DATA_DIR, 'meta.json');
  const legacyAuth = path.join(DATA_DIR, 'auth');
  const legacyMedia = path.join(DATA_DIR, 'media');
  const hasLegacy = fs.existsSync(legacyQueue) || fs.existsSync(legacyMeta) ||
    (fs.existsSync(legacyAuth) && fs.readdirSync(legacyAuth).length > 0);
  if (!hasLegacy) return;
  const c = newClientRecord('דוד (ברירת מחדל מ־v1)', '');
  const code = generateClientCode();
  c.codeHash = hashCode(code);
  const dir = clientDir(c.id);
  fs.mkdirSync(dir, { recursive: true });
  if (fs.existsSync(legacyAuth)) fs.renameSync(legacyAuth, path.join(dir, 'auth'));
  if (fs.existsSync(legacyMedia)) fs.renameSync(legacyMedia, path.join(dir, 'media'));
  if (fs.existsSync(legacyQueue)) fs.renameSync(legacyQueue, path.join(dir, 'queue.json'));
  if (fs.existsSync(legacyMeta)) fs.renameSync(legacyMeta, path.join(dir, 'meta.json'));
  store.clients.push(c);
  store.defaultClientId = c.id;
  saveClients();
  // הקוד הגולמי של לקוח ברירת המחדל נכתב לקובץ חד־פעמי — לקרוא ולמחוק. בשאר המקרים הקודים נשמרים כגיבוב בלבד.
  fs.writeFileSync(path.join(DATA_DIR, 'default-client-code.txt'),
    'קוד הגישה של לקוח ברירת המחדל (ממיגרציית v1): ' + code + '\nמחק קובץ זה אחרי ששמרת את הקוד.\n');
  glog('migration_v1', 'נתוני v1 הועברו ללקוח ברירת מחדל ' + c.id);
})();

// ---------- per-client sessions ----------
const sessions = new Map(); // clientId -> session
function loadSessionFiles(c) {
  const dir = clientDir(c.id);
  fs.mkdirSync(path.join(dir, 'auth'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'media'), { recursive: true });
  return {
    clientId: c.id,
    sock: null,
    state: 'idle', // idle | qr | connecting | connected | disconnected | logged_out | error | disabled
    lastQr: null,
    reconnectTimer: null,
    reconnectDelay: 5000,
    publishing: false,
    queue: readJson(path.join(dir, 'queue.json'), []),
    meta: readJson(path.join(dir, 'meta.json'), {}),
    logs: readJson(path.join(dir, 'log.json'), [])
  };
}
function getSession(c) {
  let s = sessions.get(c.id);
  if (!s) { s = loadSessionFiles(c); sessions.set(c.id, s); }
  return s;
}
function sessSaveQueue(s) { writeJson(path.join(clientDir(s.clientId), 'queue.json'), s.queue); }
function sessSaveMeta(s) { writeJson(path.join(clientDir(s.clientId), 'meta.json'), s.meta); }
function sessLog(s, event, detail) {
  s.logs.push({ ts: new Date().toISOString(), event, detail: detail || '' });
  if (s.logs.length > 200) s.logs = s.logs.slice(-200);
  writeJson(path.join(clientDir(s.clientId), 'log.json'), s.logs);
  console.log(new Date().toISOString(), '[' + s.clientId.slice(0, 8) + ']', event, detail || '');
}
function guardUntil(s) { return s.meta.firstConnectedAt ? s.meta.firstConnectedAt + GUARD_MS : 0; }
function hasCreds(c) { return fs.existsSync(path.join(clientDir(c.id), 'auth', 'creds.json')); }

function scheduleReconnect(s, ms) {
  if (s.reconnectTimer) return;
  s.reconnectTimer = setTimeout(() => {
    s.reconnectTimer = null;
    const c = getClient(s.clientId);
    if (c && clientActive(c)) startWhatsApp(c).catch(e => sessLog(s, 'wa_reconnect_error', e.message));
  }, ms);
}
function stopSession(c, reason) {
  const s = sessions.get(c.id);
  if (!s) return;
  if (s.reconnectTimer) { clearTimeout(s.reconnectTimer); s.reconnectTimer = null; }
  if (s.sock) { try { s.sock.end(undefined); } catch {} s.sock = null; }
  s.state = 'disabled';
  s.lastQr = null;
  sessLog(s, 'session_stopped', reason || '');
}

async function startWhatsApp(c) {
  const s = getSession(c);
  if (!clientActive(c)) { s.state = 'disabled'; return; }
  if (s.sock) return; // כבר רץ/מתחבר
  let baileys, QRCode;
  try {
    baileys = require('@whiskeysockets/baileys');
    QRCode = require('qrcode');
  } catch (e) {
    s.state = 'error';
    sessLog(s, 'wa_load_error', 'הספרייה לא נטענה: ' + e.message);
    return;
  }
  const { default: makeWASocket, useMultiFileAuthState, DisconnectReason, fetchLatestBaileysVersion } = baileys;
  const pino = require('pino');
  s.state = 'connecting';
  try {
    const authDir = path.join(clientDir(c.id), 'auth');
    const { state, saveCreds } = await useMultiFileAuthState(authDir);
    let version;
    try { ({ version } = await fetchLatestBaileysVersion()); } catch { /* נמשיך בלי גרסה מפורשת */ }
    const sock = makeWASocket({
      auth: state,
      version,
      logger: pino({ level: 'silent' }),
      browser: ['David Status Bot', 'Chrome', '2.0.0'],
      syncFullHistory: false,
      markOnlineOnConnect: false
    });
    s.sock = sock;
    sock.ev.on('creds.update', saveCreds);
    sock.ev.on('connection.update', async (u) => {
      if (s.sock !== sock) return; // סשן ישן שהוחלף
      const { connection, lastDisconnect, qr } = u;
      if (qr) {
        s.state = 'qr';
        try { s.lastQr = await QRCode.toDataURL(qr, { width: 320 }); } catch { s.lastQr = null; }
        sessLog(s, 'wa_qr', 'נוצר QR חדש לסריקה');
      }
      if (connection === 'open') {
        s.state = 'connected';
        s.lastQr = null;
        s.reconnectDelay = 5000;
        s.meta.connectedAt = Date.now();
        if (!s.meta.firstConnectedAt) {
          s.meta.firstConnectedAt = Date.now();
          sessLog(s, 'wa_first_connect', 'חיבור ראשון — הגנת 24 שעות הופעלה');
        }
        try { s.meta.phone = (sock.user && sock.user.id || '').split(':')[0].split('@')[0] || s.meta.phone; } catch {}
        sessSaveMeta(s);
        sessLog(s, 'wa_connected', 'מחובר כמספר ' + (s.meta.phone || '?'));
      }
      if (connection === 'close') {
        s.sock = null;
        const code = lastDisconnect && lastDisconnect.error && lastDisconnect.error.output && lastDisconnect.error.output.statusCode;
        const loggedOut = code === DisconnectReason.loggedOut;
        s.state = loggedOut ? 'logged_out' : 'disconnected';
        sessLog(s, 'wa_close', 'החיבור נסגר, קוד ' + code + (loggedOut ? ' (התנתקות מלאה — נדרש QR חדש)' : ''));
        const cur = getClient(c.id);
        if (!cur || !clientActive(cur)) { s.state = 'disabled'; return; }
        if (loggedOut) {
          s.meta = {}; sessSaveMeta(s);
          fs.rmSync(authDir, { recursive: true, force: true });
          fs.mkdirSync(authDir, { recursive: true });
          scheduleReconnect(s, 3000);
        } else {
          scheduleReconnect(s, s.reconnectDelay);
          s.reconnectDelay = Math.min(s.reconnectDelay * 2, 60000);
        }
      }
    });
    // תזמון מתוך וואטסאפ עצמו: הודעה מעצמי לעצמי עם מדיה וכיתוב "סטטוס HH:MM" (או "סטטוס מחר HH:MM") — לתור של אותו לקוח בלבד
    sock.ev.on('messages.upsert', async (ev) => {
      try {
        for (const msg of ev.messages || []) {
          if (!msg.message || !msg.key.fromMe) continue;
          const ownJid = (sock.user && sock.user.id || '').replace(/:\d+@/, '@');
          if (msg.key.remoteJid !== ownJid) continue;
          const m = msg.message;
          const mediaMsg = m.imageMessage || m.videoMessage;
          const caption = (mediaMsg && mediaMsg.caption) || (m.conversation) || (m.extendedTextMessage && m.extendedTextMessage.text) || '';
          const tm = /סטטוס\s+(מחר\s+)?(\d{1,2}):(\d{2})/.exec(caption);
          if (!tm) continue;
          let at = jerusalemToUtcMs(jerusalemDateStr(tm[1] ? 1 : 0) + 'T' + tm[2].padStart(2, '0') + ':' + tm[3]);
          if (!tm[1] && at <= Date.now()) at += 24 * 3600 * 1000;
          let mediaFile = null, type = 'text';
          if (mediaMsg) {
            const buf = await baileys.downloadMediaMessage(msg, 'buffer', {});
            mediaFile = crypto.randomUUID() + (m.imageMessage ? '.jpg' : '.mp4');
            fs.writeFileSync(path.join(clientDir(c.id), 'media', mediaFile), buf);
            type = m.imageMessage ? 'image' : 'video';
          }
          const item = {
            id: crypto.randomUUID(), type,
            text: type === 'text' ? caption.replace(/סטטוס\s+(מחר\s+)?\d{1,2}:\d{2}/, '').trim() : '',
            caption: type === 'text' ? '' : caption.replace(/סטטוס\s+(מחר\s+)?\d{1,2}:\d{2}/, '').trim(),
            mediaFile, at, status: 'scheduled', createdAt: Date.now(), source: 'whatsapp'
          };
          s.queue.push(item); sessSaveQueue(s);
          sessLog(s, 'scheduled_via_wa', 'תוזמן סטטוס מוואטסאפ ל־' + fmtJerusalem(at));
        }
      } catch (e) { sessLog(s, 'wa_msg_error', e.message); }
    });
  } catch (e) {
    s.state = 'error';
    s.sock = null;
    sessLog(s, 'wa_start_error', e.message);
    scheduleReconnect(s, 15000);
  }
}

async function publishItem(s, item) {
  if (!s.sock || s.state !== 'connected') throw new Error('וואטסאפ לא מחובר כרגע');
  if (Date.now() < guardUntil(s)) throw new Error('הגנת מספר: סטטוס ראשון מתאפשר רק 24 שעות אחרי החיבור הראשון');
  if (item.type === 'text') {
    await s.sock.sendMessage('status@broadcast', { text: item.text, backgroundArgb: 0xFF075E54, font: 0 });
  } else {
    const buf = fs.readFileSync(path.join(clientDir(s.clientId), 'media', item.mediaFile));
    const payload = item.type === 'image'
      ? { image: buf, caption: item.caption || undefined }
      : { video: buf, caption: item.caption || undefined, gifPlayback: false };
    await s.sock.sendMessage('status@broadcast', payload);
  }
}

// ---------- scheduler (per client) ----------
setInterval(async () => {
  for (const c of store.clients) {
    if (!clientActive(c)) continue;
    const s = sessions.get(c.id);
    if (!s || s.publishing) continue;
    const now = Date.now();
    const due = s.queue.filter(i => i.status === 'scheduled' && i.at <= now);
    if (!due.length) continue;
    if (s.state !== 'connected' || now < guardUntil(s)) continue; // יישאר בתור ויפורסם כשאפשר
    s.publishing = true;
    for (const item of due) {
      try {
        await publishItem(s, item);
        item.status = 'sent'; item.result = 'פורסם ב־' + fmtJerusalem(Date.now());
        sessLog(s, 'status_sent', item.id + ' (' + item.type + ')');
      } catch (e) {
        item.status = 'failed'; item.error = e.message;
        sessLog(s, 'status_failed', item.id + ': ' + e.message);
      }
      sessSaveQueue(s);
    }
    s.publishing = false;
  }
}, 30000);

// ---------- subscription watchdog: מנוי שפג או לקוח שהושבת — הסשן מנותק והתזמון חסום ----------
setInterval(() => {
  for (const c of store.clients) {
    const s = sessions.get(c.id);
    if (!s) continue;
    if (!clientActive(c) && s.state !== 'disabled' && s.state !== 'idle') {
      stopSession(c, clientExpired(c) ? 'המנוי פג' : 'הלקוח הושבת');
      glog('session_blocked', c.id + ' — ' + (clientExpired(c) ? 'מנוי פג' : 'הושבת'));
    }
  }
}, 60000);

// ---------- HTTP helpers & auth ----------
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on('data', ch => { size += ch.length; if (size > MAX_BODY) { reject(new Error('הקובץ גדול מדי')); req.destroy(); } else chunks.push(ch); });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
function sendJson(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}
function sendHtml(res, code, html) {
  res.writeHead(code, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}
function getCookie(req, name) {
  const part = (req.headers.cookie || '').split(';').map(s => s.trim()).find(s => s.startsWith(name + '='));
  return part ? decodeURIComponent(part.slice(name.length + 1)) : '';
}
function isAdmin(req) {
  if (!ADMIN_CODE) return false;
  if (safeEqual(req.headers['x-admin-code'], ADMIN_CODE)) return true;
  return safeEqual(getCookie(req, 'admin'), ADMIN_CODE);
}
function clientFromReq(req) {
  const code = req.headers['x-client-code'] || getCookie(req, 'client');
  if (!code) return null;
  return findClientByCode(code);
}
// לקוח מהבקשה + בדיקת פעילות. מחזיר {client} או {error, status}
function requireActiveClient(req) {
  const c = clientFromReq(req);
  if (!c) return { status: 401, error: 'נדרש קוד גישה אישי תקין' };
  if (!c.enabled) return { status: 403, error: 'החשבון מושבת — פנה למנהל השירות' };
  if (clientExpired(c)) return { status: 403, error: 'המנוי פג תוקף — פנה למנהל השירות לחידוש' };
  return { client: c };
}

// ---------- shared queue logic (used by portal + v1-compat admin routes) ----------
function scheduleItem(c, data) {
  const at = jerusalemToUtcMs(data.at);
  if (!data.at || isNaN(at)) return { status: 400, error: 'תאריך/שעה לא תקינים' };
  if (at <= Date.now() - 60000) return { status: 400, error: 'הזמן כבר עבר' };
  const type = ['text', 'image', 'video'].includes(data.type) ? data.type : 'text';
  const s = getSession(c);
  let mediaFile = null;
  if (type !== 'text') {
    if (!data.mediaBase64) return { status: 400, error: 'חסר קובץ מדיה' };
    mediaFile = crypto.randomUUID() + (type === 'image' ? '.jpg' : '.mp4');
    fs.writeFileSync(path.join(clientDir(c.id), 'media', mediaFile), Buffer.from(data.mediaBase64, 'base64'));
  } else if (!data.text || !data.text.trim()) {
    return { status: 400, error: 'חסר טקסט לסטטוס' };
  }
  const item = {
    id: crypto.randomUUID(), type,
    text: type === 'text' ? data.text.trim() : '',
    caption: type === 'text' ? '' : (data.caption || ''),
    mediaFile, at, status: 'scheduled', createdAt: Date.now(), source: 'web'
  };
  s.queue.push(item); sessSaveQueue(s);
  sessLog(s, 'scheduled_web', item.id + ' ל־' + fmtJerusalem(at));
  return { ok: true, id: item.id, atText: fmtJerusalem(at) };
}
function queueView(c) {
  const s = getSession(c);
  return [...s.queue].sort((a, b) => a.at - b.at).slice(-100).map(i => ({
    id: i.id, type: i.type, text: i.text || '', caption: i.caption || '',
    at: i.at, atText: fmtJerusalem(i.at), status: i.status,
    result: i.result || '', error: i.error || '', source: i.source || 'web'
  }));
}
function cancelItem(c, id) {
  const s = getSession(c);
  const item = s.queue.find(i => i.id === id);
  if (!item) return { status: 404, error: 'לא נמצא' };
  if (item.status !== 'scheduled') return { status: 400, error: 'אי אפשר לבטל סטטוס שכבר טופל' };
  item.status = 'cancelled'; sessSaveQueue(s);
  sessLog(s, 'cancelled', item.id);
  return { ok: true };
}
function statusView(c) {
  const s = getSession(c);
  return {
    ok: true, waState: s.state, phone: s.meta.phone || null,
    qrAvailable: !!s.lastQr,
    guardUntil: guardUntil(s) && Date.now() < guardUntil(s) ? fmtJerusalem(guardUntil(s)) : null
  };
}

// ---------- HTML ----------
const CSS = 'body{font-family:system-ui;max-width:680px;margin:20px auto;padding:14px}input,button,textarea,select{font-size:16px;padding:9px;margin:5px 0;width:100%;box-sizing:border-box}.card{border:1px solid #ccc;border-radius:10px;padding:12px;margin:12px 0}.item{border-bottom:1px solid #eee;padding:8px 0}.warn{background:#fdecea;border:1px solid #d33;padding:10px;border-radius:8px}.ok{background:#e6f4ea;border:1px solid #34a853;padding:10px;border-radius:8px}table{width:100%;border-collapse:collapse}td,th{border-bottom:1px solid #eee;padding:6px;text-align:right;font-size:14px}.small{width:auto;display:inline-block;padding:5px 10px;font-size:14px}';
const WARN_HTML = '<div class="warn">⚠️ זהו חיבור <b>לא־רשמי</b> לוואטסאפ. קיים סיכון שוואטסאפ תחסום את המספר המחובר. השימוש באחריות בעל המספר בלבד.</div>';
const LOGOUT_HTML = '<form method="post" action="/logout" style="margin:0 0 10px"><button type="submit" style="width:auto;background:#d33;color:#fff;border:none;border-radius:8px;padding:8px 18px;font-weight:bold;cursor:pointer">🚪 יציאה</button></form>';

const LANDING_HTML = `<!doctype html><html lang="he" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>בוט סטטוסים — כניסה</title><style>${CSS}</style></head>
<body><h2>🤖 בוט סטטוסים מתוזמנים לוואטסאפ</h2>
<div class="card"><h3>כניסת לקוח</h3><p>הזן את קוד הגישה האישי שקיבלת:</p>
<form method="post" action="/client/login"><input type="password" name="code" autocomplete="off" required>
<button type="submit">כניסה לפורטל שלי</button></form></div>
<div class="card"><h3>כניסת מנהל</h3>
<form method="post" action="/login"><input type="password" name="code" autocomplete="off" required>
<button type="submit">כניסת מנהל</button></form></div></body></html>`;

function portalHtml(c) {
  const s = getSession(c);
  const g = guardUntil(s);
  const guardNote = g && Date.now() < g
    ? `<div class="card" style="background:#fff3cd;border-color:#e0a800">⚠️ <b>הגנת מספר פעילה:</b> החיבור חדש. סטטוסים יפורסמו רק מ־${fmtJerusalem(g)} (24 שעות אחרי החיבור הראשון). אפשר לתזמן כבר עכשיו.</div>`
    : '';
  return `<!doctype html><html lang="he" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>הסטטוסים שלי — ${c.name}</title><style>${CSS}</style></head>
<body><h2>🤖 הסטטוסים שלי — ${c.name}</h2>
${LOGOUT_HTML}
${WARN_HTML}
<div class="card"><h3>מצב חיבור</h3><div id="st">טוען…</div><div id="qr"></div></div>
${guardNote}
<div class="card"><h3>תזמון סטטוס חדש</h3>
<label>סוג</label><select id="type"><option value="text">טקסט</option><option value="image">תמונה</option><option value="video">סרטון</option></select>
<label>טקסט הסטטוס / כיתוב למדיה</label><textarea id="text" rows="3"></textarea>
<label>קובץ (לתמונה/סרטון)</label><input type="file" id="file" accept="image/*,video/*">
<label>תאריך ושעה (שעון ישראל)</label><input type="datetime-local" id="at">
<button id="go">⏰ תזמן סטטוס</button><div id="msg"></div></div>
<div class="card"><h3>הסטטוסים שלי</h3><div id="list">טוען…</div></div>
<div class="card"><h3>דרך נוספת</h3><p>אפשר גם לשלוח לעצמך בוואטסאפ (הודעה לעצמך) תמונה או סרטון עם כיתוב: <b>סטטוס 21:30</b> — והוא יתוזמן להיום בשעה הזו (או למחר אם עברה). עם "סטטוס מחר 08:00" — למחר.</p></div>
<script>
async function api(p,o){const r=await fetch(p,o);return r.json()}
async function refresh(){
 const s=await api('/api/client/status');
 document.getElementById('st').innerHTML='מצב: <b>'+s.waState+'</b>'+(s.phone?' | מספר: '+s.phone:'')+(s.guardUntil?' | הגנת 24ש עד: '+s.guardUntil:'');
 document.getElementById('qr').innerHTML=s.qrAvailable?'<p>סרוק מהטלפון שלך: וואטסאפ ← הגדרות ← מכשירים מקושרים ← קישור מכשיר</p><img src="/client/qr.png" width="280">':'';
 const q=await api('/api/client/queue');
 document.getElementById('list').innerHTML=q.items&&q.items.length?q.items.map(i=>'<div class="item">'+(i.type==='text'?'📝':i.type==='image'?'🖼️':'🎬')+' '+i.atText+' — <b>'+i.status+'</b><br>'+(i.text||i.caption||'')+(i.error?'<br>❌ '+i.error:'')+(i.result?'<br>✅ '+i.result:'')+(i.status==='scheduled'?' <button class="small" onclick="cancelItem(\\''+i.id+'\\')">בטל</button>':'')+'</div>').join(''):'אין סטטוסים עדיין';
}
async function cancelItem(id){await api('/api/client/queue/'+id,{method:'DELETE'});refresh()}
document.getElementById('go').onclick=async()=>{
 const type=document.getElementById('type').value,text=document.getElementById('text').value,at=document.getElementById('at').value;
 const body={type,at};if(type==='text')body.text=text;else body.caption=text;
 const f=document.getElementById('file').files[0];
 if(type!=='text'){if(!f){alert('בחר קובץ');return}body.mediaBase64=await new Promise(r=>{const rd=new FileReader();rd.onload=()=>r(rd.result.split(',')[1]);rd.readAsDataURL(f)});body.fileName=f.name}
 const r=await api('/api/client/schedule',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 document.getElementById('msg').textContent=r.ok?('✅ תוזמן ל־'+r.atText):('❌ '+(r.error||'שגיאה'));refresh();
};
refresh();setInterval(refresh,20000);
</script></body></html>`;
}

function adminHtmlPage() {
  return `<!doctype html><html lang="he" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>ניהול לקוחות — בוט סטטוסים</title><style>${CSS}body{max-width:860px}</style></head>
<body><h2>🛠️ ניהול לקוחות — בוט סטטוסים</h2>
${LOGOUT_HTML}
${WARN_HTML}
<div class="card"><h3>הוספת לקוח</h3>
<label>שם הלקוח</label><input id="nname">
<label>טלפון</label><input id="nphone">
<label>שולם עד תאריך (ריק = בלי תפוגה)</label><input type="date" id="nuntil">
<button id="add">➕ הוסף לקוח</button><div id="addmsg"></div></div>
<div class="card"><h3>לקוחות</h3><div id="clients">טוען…</div></div>
<div class="card"><h3>יומן מערכת</h3><div id="glogs">טוען…</div></div>
<script>
async function api(p,o){const r=await fetch(p,o);return r.json()}
function esc(s){return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;')}
async function refresh(){
 const r=await api('/api/admin/clients');
 document.getElementById('clients').innerHTML=r.clients&&r.clients.length?'<table><tr><th>שם</th><th>טלפון</th><th>חיבור</th><th>ממתינים</th><th>שולם עד</th><th>מצב</th><th>פעולות</th></tr>'+r.clients.map(cl=>'<tr><td>'+esc(cl.name)+(cl.isDefault?' ⭐':'')+'</td><td>'+esc(cl.phone||cl.waPhone||'')+'</td><td>'+cl.waState+'</td><td>'+cl.pending+'</td><td><input type="date" id="u-'+cl.id+'" value="'+cl.subUntilText+'"></td><td>'+(cl.expired?'🔴 פג מנוי':cl.enabled?'🟢 פעיל':'⚪ מושבת')+'</td><td>'+
 '<button class="small" onclick="setUntil(\\''+cl.id+'\\')">שמור תאריך</button> '+
 '<button class="small" onclick="toggleC(\\''+cl.id+'\\','+(!cl.enabled)+')">'+(cl.enabled?'השבת':'הפעל')+'</button> '+
 '<button class="small" onclick="regen(\\''+cl.id+'\\')">קוד חדש</button> '+
 '<button class="small" onclick="connC(\\''+cl.id+'\\')">חבר</button> '+
 '<button class="small" onclick="discC(\\''+cl.id+'\\')">נתק</button></td></tr>').join('')+'</table>':'אין לקוחות עדיין';
 const l=await api('/api/admin/logs');
 document.getElementById('glogs').innerHTML=l.logs&&l.logs.length?l.logs.slice().reverse().map(x=>'<div class="item">'+x.ts+' — '+esc(x.event)+' '+esc(x.detail)+'</div>').join(''):'אין אירועים';
}
async function setUntil(id){const v=document.getElementById('u-'+id).value;const r=await api('/api/admin/clients/'+id,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({subUntil:v})});alert(r.ok?'✅ נשמר':'❌ '+(r.error||'שגיאה'));refresh()}
async function toggleC(id,en){const r=await api('/api/admin/clients/'+id,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({enabled:en})});if(!r.ok)alert('❌ '+(r.error||'שגיאה'));refresh()}
async function regen(id){if(!confirm('ליצור קוד גישה חדש? הקוד הישן יפסיק לעבוד.'))return;const r=await api('/api/admin/clients/'+id+'/regenerate-code',{method:'POST'});if(r.ok)alert('הקוד החדש של הלקוח (יוצג פעם אחת בלבד — מסור לו אותו):\\n'+r.code);else alert('❌ '+(r.error||'שגיאה'));refresh()}
async function connC(id){const r=await api('/api/admin/clients/'+id+'/connect',{method:'POST'});if(!r.ok)alert('❌ '+(r.error||'שגיאה'));refresh()}
async function discC(id){const r=await api('/api/admin/clients/'+id+'/disconnect',{method:'POST'});if(!r.ok)alert('❌ '+(r.error||'שגיאה'));refresh()}
document.getElementById('add').onclick=async()=>{
 const body={name:document.getElementById('nname').value,phone:document.getElementById('nphone').value,subUntil:document.getElementById('nuntil').value};
 const r=await api('/api/admin/clients',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 document.getElementById('addmsg').innerHTML=r.ok?'<div class="ok">✅ הלקוח נוצר. <b>קוד הגישה שלו (יוצג פעם אחת בלבד — מסור לו אותו): '+r.code+'</b></div>':'❌ '+(r.error||'שגיאה');
 refresh();
};
refresh();setInterval(refresh,30000);
</script></body></html>`;
}

// ---------- routes ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;
  try {
    // ----- public -----
    if (p === '/health') {
      let connected = 0, pending = 0;
      for (const c of store.clients) {
        const s = sessions.get(c.id);
        if (s && s.state === 'connected') connected++;
        if (s) pending += s.queue.filter(i => i.status === 'scheduled').length;
      }
      return sendJson(res, 200, {
        ok: true, app: 'david-status-bot', version: VERSION,
        adminConfigured: !!ADMIN_CODE,
        clients: { total: store.clients.length, active: store.clients.filter(clientActive).length, connected, pending },
        tz: TZ, timeJerusalem: fmtJerusalem(Date.now())
      });
    }
    if (p === '/logout' && (req.method === 'POST' || req.method === 'GET')) {
      // מוחק את שתי עוגיות ההתחברות (מנהל ולקוח) ומחזיר לדף הכניסה הראשי,
      // כדי שאפשר יהיה לבחור מחדש בין כניסת מנהל לכניסת לקוח באותו דפדפן.
      const clear = name => name + '=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT';
      res.writeHead(302, { 'Set-Cookie': [clear('admin'), clear('client')], Location: '/' });
      return res.end();
    }
    if (p === '/login' && req.method === 'POST') {
      const code = new URLSearchParams(await readBody(req)).get('code') || '';
      if (ADMIN_CODE && safeEqual(code, ADMIN_CODE)) {
        res.writeHead(302, { 'Set-Cookie': 'admin=' + encodeURIComponent(ADMIN_CODE) + '; HttpOnly; Path=/; SameSite=Lax', Location: '/admin' });
        return res.end();
      }
      return sendHtml(res, 401, '<html lang="he" dir="rtl"><body><h3>קוד שגוי</h3><a href="/">נסה שוב</a></body></html>');
    }
    if (p === '/client/login' && req.method === 'POST') {
      const code = new URLSearchParams(await readBody(req)).get('code') || '';
      const c = findClientByCode(code);
      if (!c) return sendHtml(res, 401, '<html lang="he" dir="rtl"><body><h3>קוד לא תקין</h3><a href="/">נסה שוב</a></body></html>');
      if (!c.enabled) return sendHtml(res, 403, '<html lang="he" dir="rtl"><body><h3>החשבון מושבת — פנה למנהל השירות</h3></body></html>');
      if (clientExpired(c)) return sendHtml(res, 403, '<html lang="he" dir="rtl"><body><h3>המנוי פג תוקף — פנה למנהל השירות לחידוש</h3></body></html>');
      res.writeHead(302, { 'Set-Cookie': 'client=' + encodeURIComponent(code) + '; HttpOnly; Path=/; SameSite=Lax', Location: '/portal' });
      return res.end();
    }

    // ----- client portal -----
    if (p === '/portal') {
      const r = requireActiveClient(req);
      if (!r.client) return sendHtml(res, r.status, '<html lang="he" dir="rtl"><body><h3>' + r.error + '</h3><a href="/">לכניסה</a></body></html>');
      return sendHtml(res, 200, portalHtml(r.client));
    }
    if (p === '/client/qr.png') {
      const r = requireActiveClient(req);
      if (!r.client) return sendJson(res, r.status, { ok: false, error: r.error });
      const s = getSession(r.client);
      if (!s.sock && s.state !== 'connecting') startWhatsApp(r.client).catch(e => sessLog(s, 'wa_start_error', e.message));
      if (!s.lastQr) return sendJson(res, 404, { ok: false, error: 'אין QR כרגע (מחובר או מתחבר)' });
      res.writeHead(200, { 'Content-Type': 'image/png' });
      return res.end(Buffer.from(s.lastQr.split(',')[1], 'base64'));
    }
    if (p === '/api/client/status') {
      const r = requireActiveClient(req);
      if (!r.client) return sendJson(res, r.status, { ok: false, error: r.error });
      return sendJson(res, 200, statusView(r.client));
    }
    if (p === '/api/client/queue' && req.method === 'GET') {
      const r = requireActiveClient(req);
      if (!r.client) return sendJson(res, r.status, { ok: false, error: r.error });
      return sendJson(res, 200, { ok: true, items: queueView(r.client) });
    }
    if (p === '/api/client/schedule' && req.method === 'POST') {
      const r = requireActiveClient(req);
      if (!r.client) return sendJson(res, r.status, { ok: false, error: r.error });
      const out = scheduleItem(r.client, JSON.parse(await readBody(req) || '{}'));
      return sendJson(res, out.status || 200, out.error ? { ok: false, error: out.error } : out);
    }
    const clientCancel = /^\/api\/client\/queue\/([\w-]+)$/.exec(p);
    if (clientCancel && req.method === 'DELETE') {
      const r = requireActiveClient(req);
      if (!r.client) return sendJson(res, r.status, { ok: false, error: r.error });
      const out = cancelItem(r.client, clientCancel[1]);
      return sendJson(res, out.status || 200, out.error ? { ok: false, error: out.error } : out);
    }
    if (p === '/api/client/logs') {
      const r = requireActiveClient(req);
      if (!r.client) return sendJson(res, r.status, { ok: false, error: r.error });
      return sendJson(res, 200, { ok: true, logs: getSession(r.client).logs.slice(-50) });
    }

    // ----- admin -----
    if (p === '/admin') {
      if (!isAdmin(req)) return sendHtml(res, 200, LANDING_HTML);
      return sendHtml(res, 200, adminHtmlPage());
    }
    if (p.startsWith('/api/admin/') || p === '/api/admin') {
      if (!isAdmin(req)) return sendJson(res, 401, { ok: false, error: 'נדרש קוד מנהל (ADMIN_CODE)' });
      if (p === '/api/admin/clients' && req.method === 'GET') {
        return sendJson(res, 200, { ok: true, clients: store.clients.map(c => publicClient(c, sessions.get(c.id) ? getSession(c) : null)) });
      }
      if (p === '/api/admin/clients' && req.method === 'POST') {
        const data = JSON.parse(await readBody(req) || '{}');
        if (!data.name || !String(data.name).trim()) return sendJson(res, 400, { ok: false, error: 'חסר שם לקוח' });
        const c = newClientRecord(data.name, data.phone);
        const code = generateClientCode();
        c.codeHash = hashCode(code);
        c.subUntil = parseSubUntil(data.subUntil);
        store.clients.push(c);
        if (!store.defaultClientId) store.defaultClientId = c.id;
        saveClients();
        glog('client_created', c.id + ' (' + c.name + ')');
        // הקוד הגולמי מוחזר פעם אחת בלבד בתשובה זו — בשרת נשמר רק הגיבוב שלו
        return sendJson(res, 200, { ok: true, client: publicClient(c, null), code });
      }
      if (p === '/api/admin/logs') return sendJson(res, 200, { ok: true, logs: globalLogs.slice(-50) });
      const adminClient = /^\/api\/admin\/clients\/([\w-]+)(?:\/(regenerate-code|connect|disconnect|queue))?$/.exec(p);
      if (adminClient) {
        const c = getClient(adminClient[1]);
        if (!c) return sendJson(res, 404, { ok: false, error: 'הלקוח לא נמצא' });
        const action = adminClient[2];
        if (!action && req.method === 'PATCH') {
          const data = JSON.parse(await readBody(req) || '{}');
          if (typeof data.name === 'string' && data.name.trim()) c.name = data.name.trim();
          if (typeof data.phone === 'string') c.phone = data.phone.trim();
          if ('subUntil' in data) c.subUntil = parseSubUntil(data.subUntil);
          if (typeof data.enabled === 'boolean') c.enabled = data.enabled;
          saveClients();
          if (!clientActive(c)) stopSession(c, clientExpired(c) ? 'המנוי פג' : 'הלקוח הושבת');
          else if (hasCreds(c)) startWhatsApp(c).catch(e => sessLog(getSession(c), 'wa_start_error', e.message));
          glog('client_updated', c.id);
          return sendJson(res, 200, { ok: true, client: publicClient(c, sessions.get(c.id) || null) });
        }
        if (action === 'regenerate-code' && req.method === 'POST') {
          const code = generateClientCode();
          c.codeHash = hashCode(code);
          saveClients();
          glog('client_code_regenerated', c.id);
          return sendJson(res, 200, { ok: true, code }); // פעם אחת בלבד
        }
        if (action === 'connect' && req.method === 'POST') {
          if (!clientActive(c)) return sendJson(res, 403, { ok: false, error: 'הלקוח מושבת או שהמנוי פג' });
          await startWhatsApp(c);
          return sendJson(res, 200, { ok: true, waState: getSession(c).state });
        }
        if (action === 'disconnect' && req.method === 'POST') {
          stopSession(c, 'נותק ידנית על ידי המנהל');
          return sendJson(res, 200, { ok: true });
        }
        if (action === 'queue' && req.method === 'GET') {
          return sendJson(res, 200, { ok: true, items: queueView(c) });
        }
      }
      return sendJson(res, 404, { ok: false, error: 'לא נמצא' });
    }

    // ----- v1 backward-compat (admin only, operates on the default client) -----
    if (p === '/' ) {
      if (isAdmin(req)) { res.writeHead(302, { Location: '/admin' }); return res.end(); }
      const r = requireActiveClient(req);
      if (r.client) { res.writeHead(302, { Location: '/portal' }); return res.end(); }
      return sendHtml(res, 200, LANDING_HTML);
    }
    if (['/qr.png', '/api/status', '/api/queue', '/api/schedule', '/api/logs'].includes(p)) {
      if (!isAdmin(req)) return sendJson(res, 401, { ok: false, error: 'נדרש קוד מנהל (ADMIN_CODE)' });
      const def = store.defaultClientId ? getClient(store.defaultClientId) : store.clients[0];
      if (!def) return sendJson(res, 404, { ok: false, error: 'אין עדיין לקוחות — צור לקוח ראשון בפאנל הניהול' });
      if (p === '/qr.png') {
        const s = getSession(def);
        if (!s.sock && s.state !== 'connecting' && clientActive(def)) startWhatsApp(def).catch(() => {});
        if (!s.lastQr) return sendJson(res, 404, { ok: false, error: 'אין QR כרגע (מחובר או מתחבר)' });
        res.writeHead(200, { 'Content-Type': 'image/png' });
        return res.end(Buffer.from(s.lastQr.split(',')[1], 'base64'));
      }
      if (p === '/api/status') return sendJson(res, 200, statusView(def));
      if (p === '/api/queue' && req.method === 'GET') return sendJson(res, 200, { ok: true, items: queueView(def) });
      if (p === '/api/schedule' && req.method === 'POST') {
        if (!clientActive(def)) return sendJson(res, 403, { ok: false, error: 'לקוח ברירת המחדל מושבת או שהמנוי פג' });
        const out = scheduleItem(def, JSON.parse(await readBody(req) || '{}'));
        return sendJson(res, out.status || 200, out.error ? { ok: false, error: out.error } : out);
      }
      if (p === '/api/logs') return sendJson(res, 200, { ok: true, logs: getSession(def).logs.slice(-50) });
    }
    const legacyCancel = /^\/api\/queue\/([\w-]+)$/.exec(p);
    if (legacyCancel && req.method === 'DELETE') {
      if (!isAdmin(req)) return sendJson(res, 401, { ok: false, error: 'נדרש קוד מנהל (ADMIN_CODE)' });
      const def = store.defaultClientId ? getClient(store.defaultClientId) : store.clients[0];
      if (!def) return sendJson(res, 404, { ok: false, error: 'אין עדיין לקוחות' });
      const out = cancelItem(def, legacyCancel[1]);
      return sendJson(res, out.status || 200, out.error ? { ok: false, error: out.error } : out);
    }

    return sendJson(res, 404, { ok: false, error: 'לא נמצא' });
  } catch (e) {
    return sendJson(res, 500, { ok: false, error: e.message });
  }
});

server.listen(PORT, () => {
  glog('server_start', 'פורט ' + PORT + ', גרסה ' + VERSION + (ADMIN_CODE ? '' : ' — ⚠️ ADMIN_CODE לא הוגדר! נתיבי הניהול חסומים'));
  // מחדשים סשנים רק ללקוחות פעילים שכבר יש להם חיבור שמור (creds) — QR חדש נוצר בלחיצה/כניסה לפורטל
  for (const c of store.clients) {
    if (clientActive(c) && hasCreds(c)) {
      startWhatsApp(c).catch(e => sessLog(getSession(c), 'wa_start_error', e.message));
    }
  }
});
