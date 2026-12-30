'use strict';

const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const net = require('net');
const { domainToUnicode } = require('url');

const app = express();
const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = path.join(__dirname, 'public');
const DATA_FILE = process.env.DATA_FILE ? path.resolve(process.env.DATA_FILE) : path.join(__dirname, 'data.json');
const IS_PRODUCTION = process.env.NODE_ENV === 'production';
const SESSION_COOKIE = 'pua_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_URL_LENGTH = 2048;
const MAX_NAME_LENGTH = 80;
const MAX_EMAIL_LENGTH = 254;
const MIN_PASSWORD_LENGTH = 8;
const MAX_PASSWORD_LENGTH = 128;
const ALLOWED_STATUSES = ['new', 'reviewed', 'dismissed'];
const RISK_LEVELS = ['Safe', 'Low', 'Medium', 'High', 'Critical'];
const SORTS = ['newest', 'oldest', 'risk_desc', 'risk_asc'];
const DEMO_EMAIL = 'demo@example.com';
const DEMO_PASSWORD = process.env.DEMO_PASSWORD || 'Demo@1234';
const DEMO_NAME = 'Demo Analyst';

app.disable('x-powered-by');
app.set('trust proxy', 1);

// ---------- Security headers & middleware ----------
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; font-src 'self' data:; object-src 'none'"
  );
  if (IS_PRODUCTION) {
    res.setHeader('Strict-Transport-Security', 'max-age=15552000; includeSubDomains');
  }
  next();
});

const allowedOrigins = (process.env.CORS_ORIGIN || '')
  .split(',')
  .map((value) => value.trim())
  .filter(Boolean);

app.use(
  cors({
    origin: allowedOrigins.length > 0 ? allowedOrigins : true,
    credentials: true,
    methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
  })
);

// CSRF protection for state-changing requests: allow same-origin, configured origins, or non-browser clients.
app.use((req, res, next) => {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.get('origin');
  if (!origin) return next();
  if (allowedOrigins.includes(origin)) return next();
  try {
    const parsed = new URL(origin);
    if (parsed.host === req.get('host') && (parsed.protocol === 'http:' || parsed.protocol === 'https:')) {
      return next();
    }
  } catch (error) {
    // Invalid Origin header falls through to rejection.
  }
  return res.status(403).json({ error: 'Request origin is not allowed.' });
});

app.use(express.json({ limit: '32kb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ---------- Helpers ----------
function nowIso() {
  return new Date().toISOString();
}

function createId(prefix) {
  return prefix + '_' + crypto.randomUUID();
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value));
}

// ---------- Persistence (JSON file, no native dependencies) ----------
let db = null;

function ensureDataShape(raw) {
  const data = isPlainObject(raw) ? raw : {};
  if (!Array.isArray(data.users)) data.users = [];
  if (!Array.isArray(data.url_analysis)) data.url_analysis = [];
  if (!Array.isArray(data.sessions)) data.sessions = [];
  if (!isPlainObject(data.meta)) data.meta = {};
  data.meta.version = 1;
  if (!data.meta.createdAt) data.meta.createdAt = nowIso();
  data.meta.updatedAt = nowIso();
  return data;
}

function saveData() {
  if (!db) return;
  db.meta.updatedAt = nowIso();
  const dir = path.dirname(DATA_FILE);
  fs.mkdirSync(dir, { recursive: true });
  const json = JSON.stringify(db, null, 2);
  const tmp = DATA_FILE + '.' + process.pid + '.tmp';
  fs.writeFileSync(tmp, json, { encoding: 'utf8', mode: 0o600 });
  try {
    fs.renameSync(tmp, DATA_FILE);
  } catch (error) {
    fs.writeFileSync(DATA_FILE, json, { encoding: 'utf8', mode: 0o600 });
    try {
      fs.unlinkSync(tmp);
    } catch (cleanupError) {
      // Ignore cleanup failure.
    }
  }
}

function loadData() {
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  if (!fs.existsSync(DATA_FILE)) {
    db = ensureDataShape({});
    seedDatabase();
    saveData();
    console.log('[data] Created ' + DATA_FILE + ' with sample records.');
    return;
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    db = ensureDataShape(parsed);
    if (db.users.length === 0 && db.url_analysis.length === 0 && db.sessions.length === 0) {
      seedDatabase();
      saveData();
      console.log('[data] Seeded empty data file with sample records.');
      return;
    }
    const before = db.sessions.length;
    const now = Date.now();
    db.sessions = db.sessions.filter((session) => new Date(session.expiresAt).getTime() > now);
    if (db.sessions.length !== before) saveData();
  } catch (error) {
    const backup = DATA_FILE + '.corrupt-' + Date.now() + '.bak';
    try {
      fs.copyFileSync(DATA_FILE, backup);
    } catch (backupError) {
      // Ignore backup failure.
    }
    console.error('[data] Could not parse ' + DATA_FILE + '. Backed up to ' + backup + ' and recreated sample data.', error.message);
    db = ensureDataShape({});
    seedDatabase();
    saveData();
  }
}

// ---------- Password hashing & sessions ----------
const SCRYPT_KEY_LENGTH = 64;

function hashPassword(password, salt) {
  const actualSalt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, actualSalt, SCRYPT_KEY_LENGTH).toString('hex');
  return { salt: actualSalt, hash };
}

function verifyPassword(password, salt, expectedHash) {
  try {
    const actual = crypto.scryptSync(password, salt, SCRYPT_KEY_LENGTH);
    const expected = Buffer.from(expectedHash, 'hex');
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch (error) {
    return false;
  }
}

const DUMMY_SALT = crypto.randomBytes(16).toString('hex');
const DUMMY_HASH = crypto.scryptSync('not-a-real-password', DUMMY_SALT, SCRYPT_KEY_LENGTH).toString('hex');

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function parseCookies(header) {
  const cookies = {};
  if (!header || typeof header !== 'string') return cookies;
  header.split(';').forEach((part) => {
    const index = part.indexOf('=');
    if (index === -1) return;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (!key) return;
    try {
      cookies[key] = decodeURIComponent(value);
    } catch (error) {
      cookies[key] = value;
    }
  });
  return cookies;
}

function getSessionToken(req) {
  const cookies = parseCookies(req.headers.cookie || '');
  return cookies[SESSION_COOKIE] || null;
}

function getAuth(req) {
  const token = getSessionToken(req);
  if (!token) return null;
  const tokenHash = hashToken(token);
  const session = db.sessions.find((item) => item.tokenHash === tokenHash);
  if (!session) return null;
  if (new Date(session.expiresAt).getTime() <= Date.now()) {
    db.sessions = db.sessions.filter((item) => item.id !== session.id);
    saveData();
    return null;
  }
  const user = db.users.find((item) => item.id === session.userId);
  if (!user) {
    db.sessions = db.sessions.filter((item) => item.id !== session.id);
    saveData();
    return null;
  }
  return { user, session };
}

function createSession(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const now = Date.now();
  db.sessions = db.sessions.filter((session) => new Date(session.expiresAt).getTime() > now);
  const existing = db.sessions
    .filter((session) => session.userId === userId)
    .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  if (existing.length >= 10) {
    const removeIds = new Set(existing.slice(9).map((session) => session.id));
    db.sessions = db.sessions.filter((session) => !removeIds.has(session.id));
  }
  db.sessions.push({
    id: createId('ses'),
    userId,
    tokenHash: hashToken(token),
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + SESSION_TTL_MS).toISOString(),
  });
  saveData();
  return token;
}

function shouldUseSecureCookie() {
  if (process.env.COOKIE_SECURE === 'true') return true;
  if (process.env.COOKIE_SECURE === 'false') return false;
  return IS_PRODUCTION;
}

function setSessionCookie(res, token) {
  res.cookie(SESSION_COOKIE, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: shouldUseSecureCookie(),
    maxAge: SESSION_TTL_MS,
    path: '/',
  });
}

function clearSessionCookie(res) {
  res.clearCookie(SESSION_COOKIE, {
    httpOnly: true,
    sameSite: 'lax',
    secure: shouldUseSecureCookie(),
    path: '/',
  });
}

function publicUser(user) {
  return { id: user.id, name: user.name, email: user.email, createdAt: user.createdAt };
}

function requireAuth(req, res, next) {
  const auth = getAuth(req);
  if (!auth) {
    clearSessionCookie(res);
    return res.status(401).json({ error: 'Authentication required. Please sign in.' });
  }
  req.user = auth.user;
  req.session = auth.session;
  return next();
}

// ---------- Rate limiting (in-memory, per IP) ----------
function createRateLimiter(options) {
  const hits = new Map();
  return function rateLimiter(req, res, next) {
    const key = req.ip || (req.socket && req.socket.remoteAddress) || 'unknown';
    const now = Date.now();
    let entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      entry = { count: 0, resetAt: now + options.windowMs };
      hits.set(key, entry);
    }
    entry.count += 1;
    if (entry.count > options.max) {
      const retryAfter = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfter));
      return res.status(429).json({ error: options.message });
    }
    if (hits.size > 5000) {
      for (const [mapKey, value] of hits) {
        if (value.resetAt <= now) hits.delete(mapKey);
      }
    }
    return next();
  };
}

const authLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 60,
  message: 'Too many authentication attempts. Please try again later.',
});
const analyzeLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 240,
  message: 'Too many URL analyses. Please slow down and try again later.',
});

// ---------- Validation ----------
function validateEmail(email) {
  return (
    typeof email === 'string' &&
    email.length > 0 &&
    email.length <= MAX_EMAIL_LENGTH &&
    /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)
  );
}

function validatePassword(password) {
  if (typeof password !== 'string') return 'Password is required.';
  if (password.length < MIN_PASSWORD_LENGTH || password.length > MAX_PASSWORD_LENGTH) {
    return 'Password must be between ' + MIN_PASSWORD_LENGTH + ' and ' + MAX_PASSWORD_LENGTH + ' characters.';
  }
  if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) {
    return 'Password must include at least one letter and one number.';
  }
  return null;
}

// ---------- URL analysis engine ----------
const MULTI_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk', 'ltd.uk', 'plc.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'id.au',
  'co.in', 'net.in', 'org.in', 'gen.in', 'firm.in', 'ind.in', 'ac.in', 'edu.in', 'gov.in',
  'co.nz', 'net.nz', 'org.nz', 'govt.nz', 'ac.nz',
  'co.za', 'org.za', 'net.za', 'gov.za', 'ac.za',
  'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br',
  'com.mx', 'org.mx', 'gob.mx', 'edu.mx',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp', 'ed.jp', 'gr.jp',
  'com.sg', 'net.sg', 'org.sg', 'gov.sg', 'edu.sg',
  'com.hk', 'net.hk', 'org.hk', 'gov.hk', 'edu.hk',
  'com.tw', 'net.tw', 'org.tw', 'gov.tw', 'edu.tw',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn',
  'com.my', 'net.my', 'org.my', 'gov.my', 'edu.my',
  'co.id', 'or.id', 'ac.id', 'go.id', 'web.id',
  'com.ph', 'net.ph', 'org.ph', 'gov.ph', 'edu.ph',
  'com.pk', 'net.pk', 'org.pk', 'gov.pk', 'edu.pk',
  'co.ke', 'or.ke', 'ac.ke', 'go.ke',
  'com.ng', 'org.ng', 'gov.ng', 'edu.ng',
  'com.eg', 'org.eg', 'gov.eg', 'edu.eg',
  'com.sa', 'org.sa', 'gov.sa', 'edu.sa',
  'com.ar', 'org.ar', 'gov.ar', 'edu.ar',
  'com.co', 'org.co', 'gov.co', 'edu.co',
  'com.pe', 'org.pe', 'gob.pe', 'edu.pe',
  'com.tr', 'org.tr', 'gov.tr', 'edu.tr',
  'com.ua', 'org.ua', 'gov.ua', 'edu.ua',
  'com.pl', 'org.pl', 'gov.pl', 'edu.pl',
  'co.il', 'org.il', 'gov.il', 'ac.il',
  'co.kr', 'or.kr', 'go.kr', 'ac.kr',
  'co.th', 'or.th', 'go.th', 'ac.th', 'in.th',
  'com.vn', 'org.vn', 'gov.vn', 'edu.vn',
  'com.ru', 'org.ru', 'net.ru', 'pp.ru',
  'github.io', 'gitlab.io', 'netlify.app', 'vercel.app', 'pages.dev', 'web.app',
  'firebaseapp.com', 'appspot.com', 'herokuapp.com', 'onrender.com', 'azurewebsites.net',
  'blogspot.com', 'wordpress.com', 'wixsite.com', 'weebly.com', 'glitch.me',
]);

const HIGH_RISK_TLDS = new Set([
  'zip', 'mov', 'xyz', 'top', 'club', 'work', 'click', 'link', 'live', 'icu', 'buzz', 'cam',
  'rest', 'quest', 'monster', 'tk', 'ml', 'ga', 'cf', 'gq', 'country', 'stream', 'download',
  'racing', 'win', 'loan', 'review', 'trade', 'date', 'party', 'science', 'men', 'accountant',
  'faith', 'cricket', 'gdn', 'kim', 'pw', 'su', 'cc', 'ws', 'biz', 'info', 'online', 'site',
  'website', 'space', 'store', 'shop', 'pro', 'vip', 'fit', 'life', 'world', 'today', 'email',
  'support', 'help', 'host', 'press', 'uno', 'cyou', 'sbs', 'cfd', 'bar', 'bid', 'black', 'blue',
  'boo', 'broker', 'cash', 'center', 'chat', 'cheap', 'claims', 'clinic', 'credit', 'creditcard',
  'dating', 'deals', 'degree', 'delivery', 'dental', 'dentist', 'digital', 'direct', 'discount',
  'doctor', 'domains', 'education', 'energy', 'engineer', 'enterprises', 'equipment', 'estate',
  'events', 'exchange', 'expert', 'exposed', 'express', 'fail', 'finance', 'financial', 'fishing',
  'flights', 'florist', 'flowers', 'football', 'forsale', 'foundation', 'fun', 'fund', 'furniture',
  'futbol', 'fyi', 'gallery', 'game', 'games', 'garden', 'gift', 'gifts', 'gives', 'glass', 'global',
  'gold', 'golf', 'graphics', 'gratis', 'green', 'gripe', 'group', 'guide', 'guitars', 'guru', 'haus',
  'health', 'healthcare', 'hiphop', 'hockey', 'holdings', 'holiday', 'homes', 'horse', 'hospital',
  'hosting', 'house', 'how', 'industries', 'ink', 'institute', 'insure', 'international', 'investments',
  'irish', 'jetzt', 'jewelry', 'jobs', 'juegos', 'kaufen', 'kitchen', 'kiwi', 'land', 'lawyer', 'lease',
  'legal', 'lgbt', 'limited', 'limo', 'loans', 'lol', 'london', 'love', 'ltd', 'luxe', 'luxury',
  'management', 'market', 'marketing', 'markets', 'mba', 'media', 'memorial', 'miami', 'moda', 'moe',
  'mom', 'money', 'mortgage', 'moscow', 'movie', 'navy', 'network', 'news', 'ngo', 'ninja', 'now',
  'nyc', 'one', 'ong', 'onl', 'ooo', 'organic', 'page', 'paris', 'partners', 'parts', 'photo',
  'photography', 'photos', 'physio', 'pics', 'pictures', 'pink', 'pizza', 'place', 'plumbing', 'plus',
  'poker', 'porn', 'productions', 'prof', 'promo', 'properties', 'property', 'pub', 'qpon', 'recipes',
  'red', 'rehab', 'reise', 'reisen', 'rent', 'rentals', 'repair', 'report', 'republican', 'restaurant',
  'rich', 'rip', 'rocks', 'rodeo', 'run', 'sale', 'salon', 'sarl', 'school', 'schule', 'services',
  'sex', 'sexy', 'shiksha', 'shoes', 'shopping', 'show', 'singles', 'ski', 'soccer', 'social',
  'software', 'solar', 'solutions', 'soy', 'spa', 'sport', 'storage', 'study', 'style', 'sucks',
  'supplies', 'supply', 'surf', 'surgery', 'systems', 'tattoo', 'tax', 'taxi', 'team', 'tech',
  'technology', 'tel', 'tennis', 'theater', 'theatre', 'tickets', 'tips', 'tires', 'tirol', 'toys',
  'trading', 'training', 'travel', 'tube', 'university', 'vacations', 'ventures', 'vet', 'viajes',
  'video', 'villas', 'vin', 'vision', 'vodka', 'vote', 'voting', 'voyage', 'wang', 'watch', 'webcam',
  'wedding', 'wiki', 'works', 'wtf', 'xin', 'yoga', 'zone',
]);

const MODERATE_RISK_TLDS = new Set(['biz', 'info', 'online', 'site', 'website', 'space', 'store', 'shop', 'pro', 'vip', 'fit', 'life', 'world', 'today', 'email', 'support', 'help', 'host', 'press', 'uno', 'cyou', 'sbs', 'cfd', 'bar', 'bid', 'black', 'blue', 'boo', 'broker', 'cash', 'center', 'chat', 'cheap', 'claims', 'clinic', 'credit', 'creditcard', 'dating', 'deals', 'degree', 'delivery', 'dental', 'dentist', 'digital', 'direct', 'discount', 'doctor', 'domains', 'education', 'energy', 'engineer', 'enterprises', 'equipment', 'estate', 'events', 'exchange', 'expert', 'exposed', 'express', 'fail', 'finance', 'financial', 'fishing', 'flights', 'florist', 'flowers', 'football', 'forsale', 'foundation', 'fun', 'fund', 'furniture', 'futbol', 'fyi', 'gallery', 'game', 'games', 'garden', 'gift', 'gifts', 'gives', 'glass', 'global', 'gold', 'golf', 'graphics', 'gratis', 'green', 'gripe', 'group', 'guide', 'guitars', 'guru', 'haus', 'health', 'healthcare', 'hiphop', 'hockey', 'holdings', 'holiday', 'homes', 'horse', 'hospital', 'hosting', 'house', 'how', 'industries', 'ink', 'institute', 'insure', 'international', 'investments', 'irish', 'jetzt', 'jewelry', 'jobs', 'juegos', 'kaufen', 'kitchen', 'kiwi', 'land', 'lawyer', 'lease', 'legal', 'lgbt', 'limited', 'limo', 'loans', 'lol', 'london', 'love', 'ltd', 'luxe', 'luxury', 'management', 'market', 'marketing', 'markets', 'mba', 'media', 'memorial', 'miami', 'moda', 'moe', 'mom', 'money', 'mortgage', 'moscow', 'movie', 'navy', 'network', 'news', 'ngo', 'ninja', 'now', 'nyc', 'one', 'ong', 'onl', 'ooo', 'organic', 'page', 'paris', 'partners', 'parts', 'photo', 'photography', 'photos', 'physio', 'pics', 'pictures', 'pink', 'pizza', 'place', 'plumbing', 'plus', 'poker', 'porn', 'productions', 'prof', 'promo', 'properties', 'property', 'pub', 'qpon', 'recipes', 'red', 'rehab', 'reise', 'reisen', 'rent', 'rentals', 'repair', 'report', 'republican', 'restaurant', 'rich', 'rip', 'rocks', 'rodeo', 'run', 'sale', 'salon', 'sarl', 'school', 'schule', 'services', 'sex', 'sexy', 'shiksha', 'shoes', 'shopping', 'show', 'singles', 'ski', 'soccer', 'social', 'software', 'solar', 'solutions', 'soy', 'spa', 'sport', 'storage', 'study', 'style', 'sucks', 'supplies', 'supply', 'surf', 'surgery', 'systems', 'tattoo', 'tax', 'taxi', 'team', 'tech', 'technology', 'tel', 'tennis', 'theater', 'theatre', 'tickets', 'tips', 'tires', 'tirol', 'toys', 'trading', 'training', 'travel', 'tube', 'university', 'vacations', 'ventures', 'vet', 'viajes', 'video', 'villas', 'vin', 'vision', 'vodka', 'vote', 'voting', 'voyage', 'wang', 'watch', 'webcam', 'wedding', 'wiki', 'works', 'wtf', 'xin', 'yoga', 'zone']);

const SHORTENER_DOMAINS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'cutt.ly', 'rb.gy',
  'shorturl.at', 'rebrand.ly', 'tiny.cc', 'lnkd.in', 's.id', 'v.gd', 'qrco.de', 'adf.ly',
  'bit.do', 'mcaf.ee', 'su.pr', 'tr.im', 'clck.ru', 'shorte.st', 'soo.gd', 'x.co', 'u.to',
  'bl.ink', 'snip.ly', 'urlz.fr', 't.ly', 'short.io', 'linktr.ee', 'bitly.com', 'tinyurl.io',
]);

const BRANDS = [
  'paypal', 'apple', 'microsoft', 'google', 'amazon', 'netflix', 'facebook', 'instagram',
  'whatsapp', 'linkedin', 'dropbox', 'adobe', 'icloud', 'outlook', 'office365', 'gmail',
  'youtube', 'twitter', 'coinbase', 'binance', 'metamask', 'blockchain', 'chase', 'wellsfargo',
  'bankofamerica', 'citibank', 'hsbc', 'barclays', 'sbi', 'hdfc', 'icici', 'axis', 'kotak',
  'paytm', 'phonepe', 'gpay', 'flipkart', 'irctc', 'aadhaar', 'uidai', 'steam', 'roblox',
  'discord', 'spotify', 'dhl', 'fedex', 'ups', 'usps', 'irs', 'ebay', 'walmart', 'bestbuy',
  'costco', 'alibaba', 'aliexpress', 'taobao', 'wechat', 'telegram', 'zoom', 'slack', 'github',
  'gitlab', 'bitbucket', 'atlassian', 'salesforce', 'oracle', 'sap', 'ibm', 'intel', 'nvidia',
  'samsung', 'sony', 'visa', 'mastercard', 'amex', 'discover', 'stripe', 'square', 'cashapp',
  'venmo', 'zelle', 'remitly', 'westernunion', 'moneygram', 'royalmail', 'canadapost', 'auspost',
  'lazada', 'shopee', 'mercadolibre', 'olx', 'indeed', 'upwork', 'fiverr', 'airbnb', 'booking',
  'expedia', 'uber', 'lyft', 'doordash', 'swiggy', 'zomato', 'ola', 'makemytrip', 'docusign',
];

const BRAND_AFFIXES = new Set([
  'secure', 'security', 'login', 'signin', 'verify', 'verification', 'account', 'update',
  'billing', 'support', 'help', 'service', 'online', 'pay', 'payment', 'wallet', 'care',
  'team', 'center', 'portal', 'auth', 'official', 'alert', 'recovery', 'recover', 'unlock',
  'confirm', 'bank', 'banking', 'netbanking', 'mobile', 'app', 'web', 'site', 'cloud',
]);

const SUSPICIOUS_KEYWORDS = [
  'login', 'signin', 'verify', 'verification', 'account', 'secure', 'security', 'update',
  'confirm', 'confirmation', 'password', 'passwd', 'credential', 'credentials', 'wallet',
  'recover', 'recovery', 'unlock', 'suspended', 'suspend', 'alert', 'billing', 'invoice',
  'payment', 'bank', 'banking', 'netbanking', 'otp', 'kyc', 'aadhaar', 'refund', 'prize',
  'winner', 'lottery', 'gift', 'bonus', 'claim', 'urgent', 'limited', 'expire', 'expired',
  'deactivate', 'reactivate', 'validate', 'authenticate', 'webscr', 'support', 'helpdesk',
  'customer', 'portal', 'authorize', 'authorization', 'session', 'token', 'ssn', 'tax',
  'customs', 'parcel', 'delivery', 'shipment', 'tracking', 'failed', 'failure', 'blocked',
  'unusual', 'activity', 'appeal', 'notice', 'document', 'esign', 'e-sign',
];

const SUSPICIOUS_QUERY_PARAMS = new Set([
  'redirect', 'redirect_uri', 'redirect_url', 'url', 'next', 'return', 'returnurl', 'return_url',
  'continue', 'goto', 'target', 'dest', 'destination', 'callback', 'callback_url', 'token',
  'session', 'password', 'passwd', 'email', 'account', 'cmd', 'exec', 'file', 'download',
  'invoice', 'payment', 'pay', 'login', 'auth', 'verify', 'confirm', 'reset', 'recover',
]);

const EXECUTABLE_EXTENSIONS = new Set([
  'exe', 'scr', 'bat', 'cmd', 'msi', 'apk', 'jar', 'vbs', 'ps1', 'hta', 'lnk', 'pif', 'reg',
  'dll', 'com', 'cpl', 'msc', 'wsf', 'wsh', 'jse', 'vbe', 'docm', 'xlsm', 'pptm', 'iso', 'img',
]);
const ARCHIVE_EXTENSIONS = new Set(['zip', 'rar', '7z', 'tar', 'gz', 'tgz', 'cab', 'ace', 'arj', 'lzh']);

function getRegistrableDomain(hostname) {
  const clean = hostname.replace(/\.$/, '').toLowerCase();
  if (!clean || net.isIP(clean.replace(/^\[|\]$/g, ''))) return clean;
  const labels = clean.split('.').filter(Boolean);
  if (labels.length <= 2) return clean;
  const lastTwo = labels.slice(-2).join('.');
  if (MULTI_PART_SUFFIXES.has(lastTwo)) {
    return labels.slice(-3).join('.');
  }
  return lastTwo;
}

function isPrivateHost(hostname) {
  const clean = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (clean === 'localhost' || clean.endsWith('.localhost') || clean.endsWith('.local') || clean.endsWith('.internal') || clean.endsWith('.home.arpa')) {
    return true;
  }
  const ipVersion = net.isIP(clean);
  if (ipVersion === 4) {
    const parts = clean.split('.').map(Number);
    if (parts[0] === 10 || parts[0] === 127 || parts[0] === 0) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
    if (parts[0] >= 224) return true;
    return false;
  }
  if (ipVersion === 6) {
    return clean === '::1' || clean === '::' || clean.startsWith('fc') || clean.startsWith('fd') || clean.startsWith('fe80');
  }
  return false;
}

function getRiskLevel(score) {
  if (score >= 80) return 'Critical';
  if (score >= 55) return 'High';
  if (score >= 35) return 'Medium';
  if (score >= 15) return 'Low';
  return 'Safe';
}

function getSignalSeverity(points) {
  if (points >= 20) return 'critical';
  if (points >= 12) return 'high';
  if (points >= 6) return 'medium';
  return 'low';
}

function normalizeAndValidateUrl(input) {
  if (typeof input !== 'string') {
    return { error: 'URL is required.' };
  }
  let raw = input.trim();
  if (!raw) return { error: 'URL is required.' };
  if (raw.length > MAX_URL_LENGTH) {
    return { error: 'URL is too long. Maximum length is ' + MAX_URL_LENGTH + ' characters.' };
  }
  if (/[\u0000-\u001F\u007F]/.test(raw)) {
    return { error: 'URL contains invalid control characters.' };
  }
  if (/\s/.test(raw)) {
    return { error: 'URL must not contain spaces. Use %20 for spaces in paths.' };
  }

  const explicitScheme = raw.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//);
  if (explicitScheme) {
    const scheme = explicitScheme[1].toLowerCase();
    if (scheme !== 'http' && scheme !== 'https') {
      return { error: 'Only http and https URLs are supported.' };
    }
  } else if (/^(javascript|data|file|ftp|ftps|mailto|tel|blob|vbscript|about|view-source|chrome|ws|wss):/i.test(raw)) {
    return { error: 'Only http and https URLs are supported.' };
  } else if (/^https?:/i.test(raw)) {
    raw = raw.replace(/^https?:/i, (match) => match.toLowerCase() + '//');
  } else if (raw.startsWith('//')) {
    raw = 'https:' + raw;
  } else {
    raw = 'https://' + raw;
  }

  let parsed;
  try {
    parsed = new URL(raw);
  } catch (error) {
    return { error: 'Enter a valid URL, for example https://example.com/login.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { error: 'Only http and https URLs are supported.' };
  }
  if (!parsed.hostname) {
    return { error: 'URL must include a valid hostname.' };
  }
  if (parsed.href.length > MAX_URL_LENGTH) {
    return { error: 'URL is too long. Maximum length is ' + MAX_URL_LENGTH + ' characters.' };
  }
  const hostname = parsed.hostname.toLowerCase();
  if (hostname.length > 253) {
    return { error: 'Hostname is too long.' };
  }
  const labels = hostname.replace(/\.$/, '').split('.');
  if (labels.some((label) => label.length === 0 || label.length > 63)) {
    return { error: 'URL contains an invalid hostname label.' };
  }
  return { url: parsed, submittedUrl: input.trim() };
}

function analyzeUrl(input) {
  const validation = normalizeAndValidateUrl(input);
  if (validation.error) return validation;

  const parsed = validation.url;
  const hostname = parsed.hostname.toLowerCase();
  const hostnameNoBrackets = hostname.replace(/^\[|\]$/g, '');
  const hostnameNoTrailingDot = hostname.replace(/\.$/, '');
  const unicodeHostname = domainToUnicode(hostnameNoTrailingDot) || hostnameNoTrailingDot;
  const registrableDomain = getRegistrableDomain(hostnameNoTrailingDot);
  const labels = hostnameNoTrailingDot.split('.').filter(Boolean);
  const tld = labels.length > 1 ? labels[labels.length - 1] : '';
  const ipVersion = net.isIP(hostnameNoBrackets);
  const isIp = ipVersion !== 0;
  const isPrivate = isPrivateHost(hostnameNoBrackets);
  const signals = [];

  function addSignal(id, title, description, points) {
    if (points <= 0) return;
    signals.push({
      id,
      title,
      description,
      points,
      severity: getSignalSeverity(points),
    });
  }

  // Protocol & transport
  if (parsed.protocol === 'http:') {
    addSignal('no_https', 'Unencrypted HTTP connection', 'The URL uses HTTP, so traffic can be intercepted or modified in transit.', 8);
  }
  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    addSignal('non_standard_port', 'Non-standard port', 'The URL uses port ' + parsed.port + ' instead of the standard web ports.', 5);
  }
  if (parsed.username || parsed.password) {
    addSignal('credentials_in_url', 'Credentials embedded in URL', 'The URL contains a username or password before the hostname, which can disguise the real destination.', 20);
  }

  // Host type
  if (isIp) {
    addSignal('ip_address', 'Raw IP address', 'The destination uses a raw IP address instead of a recognizable domain name.', 25);
  }
  if (isPrivate) {
    addSignal('private_network', 'Private or local network address', 'The URL points to localhost or a private network range, not a public website.', 20);
  }
  if (!isIp && labels.length === 1 && !isPrivate) {
    addSignal('no_public_suffix', 'Hostname has no public suffix', 'The hostname is a single label without a top-level domain, which is unusual for a public website.', 15);
  }
  if (hostname.endsWith('.')) {
    addSignal('trailing_dot', 'Trailing dot in hostname', 'A trailing dot can be used to confuse URL parsers and users.', 5);
  }
  if (hostname.includes('_')) {
    addSignal('hostname_underscore', 'Underscore in hostname', 'Underscores are not valid in normal public hostnames and are often used to evade detection.', 8);
  }

  // Domain structure (skip for raw IP addresses, which are not DNS labels)
  if (!isIp) {
    const suffixParts = MULTI_PART_SUFFIXES.has(labels.slice(-2).join('.')) ? 2 : 1;
    const subdomainCount = Math.max(0, labels.length - suffixParts - 1);
    if (subdomainCount >= 2) {
      const points = subdomainCount >= 4 ? 15 : subdomainCount >= 3 ? 10 : 5;
      addSignal('many_subdomains', 'Multiple subdomains', 'The hostname has ' + subdomainCount + ' subdomains, which can hide the real registrable domain.', points);
    }
    const hyphenCount = (hostnameNoTrailingDot.match(/-/g) || []).length;
    if (hyphenCount >= 1) {
      const points = hyphenCount >= 3 ? 12 : hyphenCount >= 2 ? 8 : 4;
      addSignal('hyphenated_domain', 'Hyphenated domain', 'The hostname contains ' + hyphenCount + ' hyphen' + (hyphenCount === 1 ? '' : 's') + ', a common pattern in lookalike domains.', points);
    }
    const digitCount = (hostnameNoTrailingDot.match(/\d/g) || []).length;
    if (digitCount >= 2) {
      addSignal('digits_in_domain', 'Digits in domain', 'The hostname contains ' + digitCount + ' digits, which can make a lookalike domain look legitimate.', digitCount >= 4 ? 6 : 3);
    }
    if (hostnameNoTrailingDot.length > 30) {
      addSignal('long_hostname', 'Long hostname', 'The hostname is ' + hostnameNoTrailingDot.length + ' characters long, which makes it harder to inspect.', hostnameNoTrailingDot.length > 50 ? 8 : 4);
    }
    if (labels.some((label) => label.length > 40)) {
      addSignal('long_label', 'Very long domain label', 'One hostname label is unusually long, which can obscure the real domain.', 5);
    }
  }

  // TLD reputation
  if (HIGH_RISK_TLDS.has(tld)) {
    addSignal('suspicious_tld', 'High-risk top-level domain', 'The .' + tld + ' top-level domain is frequently abused for phishing and spam.', 12);
  } else if (MODERATE_RISK_TLDS.has(tld)) {
    addSignal('moderate_tld', 'Lower-reputation top-level domain', 'The .' + tld + ' top-level domain is sometimes used for low-cost or disposable sites; verify the operator.', 6);
  }

  // Shorteners
  if (SHORTENER_DOMAINS.has(registrableDomain) || SHORTENER_DOMAINS.has(hostnameNoTrailingDot)) {
    addSignal('shortener', 'URL shortener', 'The link uses a URL shortener, which hides the final destination until it is opened.', 20);
  }

  // Punycode / IDN
  if (hostnameNoTrailingDot.includes('xn--') || unicodeHostname !== hostnameNoTrailingDot) {
    addSignal('punycode', 'Punycode or internationalized hostname', 'The hostname uses encoded international characters that can imitate a trusted brand (homograph attack).', 15);
  }

  // Brand impersonation
  const hostTokens = hostnameNoTrailingDot.split(/[^a-z0-9]+/).filter(Boolean);
  const registrableFirstLabel = registrableDomain.split('.')[0] || '';
  const registrableTokens = registrableFirstLabel.split(/[^a-z0-9]+/).filter(Boolean);
  const matchedHostBrands = BRANDS.filter((brand) => hostTokens.includes(brand));
  const officialBrands = matchedHostBrands.filter((brand) => registrableFirstLabel === brand);
  const impersonatedBrands = matchedHostBrands.filter((brand) => registrableFirstLabel !== brand);
  let brandFlagged = false;

  if (impersonatedBrands.length > 0) {
    brandFlagged = true;
    const brand = impersonatedBrands[0];
    const brandInRegistrable = registrableTokens.includes(brand);
    if (brandInRegistrable) {
      addSignal('brand_impersonation', 'Brand impersonation in domain', 'The domain name contains the brand "' + brand + '" but is not the official ' + brand + ' domain.', 45);
      const lookalike = registrableTokens.some((token) => {
        if (token === brand) return false;
        if (BRAND_AFFIXES.has(token)) return true;
        if (token.startsWith(brand)) return BRAND_AFFIXES.has(token.slice(brand.length));
        if (token.endsWith(brand)) return BRAND_AFFIXES.has(token.slice(0, token.length - brand.length));
        return false;
      });
      if (lookalike) {
        addSignal('brand_lookalike', 'Brand lookalike domain', 'The domain combines the brand "' + brand + '" with words commonly used in phishing pages.', 10);
      }
    } else {
      addSignal('brand_impersonation', 'Brand name in subdomain', 'The brand "' + brand + '" appears in a subdomain, but the registrable domain is ' + registrableDomain + '.', 35);
      addSignal('brand_in_subdomain', 'Brand used as a subdomain', 'Phishing links often place a trusted brand in a subdomain to make the URL look official.', 20);
    }
  } else if (officialBrands.length === 0) {
    // Check for brand + suspicious affix without separators, e.g. paypalsecure.com
    const lookalikeBrand = BRANDS.find((brand) => {
      if (!registrableFirstLabel.includes(brand) || registrableFirstLabel === brand) return false;
      const index = registrableFirstLabel.indexOf(brand);
      const before = registrableFirstLabel.slice(0, index);
      const after = registrableFirstLabel.slice(index + brand.length);
      return (before && BRAND_AFFIXES.has(before)) || (after && BRAND_AFFIXES.has(after));
    });
    if (lookalikeBrand) {
      brandFlagged = true;
      addSignal('brand_impersonation', 'Brand impersonation in domain', 'The domain name contains the brand "' + lookalikeBrand + '" but is not the official ' + lookalikeBrand + ' domain.', 45);
      addSignal('brand_lookalike', 'Brand lookalike domain', 'The domain combines the brand "' + lookalikeBrand + '" with words commonly used in phishing pages.', 10);
    }
  }

  // Brand in path (only when hostname did not already trigger a brand signal)
  if (!brandFlagged) {
    const pathTokens = (parsed.pathname + ' ' + parsed.search).toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    const pathBrand = BRANDS.find((brand) => pathTokens.includes(brand));
    if (pathBrand && registrableFirstLabel !== pathBrand) {
      addSignal('brand_in_path', 'Brand name in URL path', 'The brand "' + pathBrand + '" appears in the path on a different domain, a common trick to make a link look official.', 12);
    }
  }

  // Suspicious keywords
  const keywordHaystack = (hostnameNoTrailingDot + ' ' + parsed.pathname + ' ' + parsed.search).toLowerCase();
  const keywordTokens = new Set(keywordHaystack.split(/[^a-z0-9]+/).filter(Boolean));
  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((keyword) => keywordTokens.has(keyword));
  if (matchedKeywords.length > 0) {
    const points = Math.min(25, matchedKeywords.length * 5);
    addSignal('suspicious_keywords', 'Credential or urgency keywords', 'The URL contains ' + matchedKeywords.length + ' phishing-related keyword' + (matchedKeywords.length === 1 ? '' : 's') + ': ' + matchedKeywords.slice(0, 6).join(', ') + (matchedKeywords.length > 6 ? ', ...' : '') + '.', points);
  }

  // Path & query structure
  const pathSegments = parsed.pathname.split('/').filter(Boolean);
  if (pathSegments.length >= 4) {
    addSignal('deep_path', 'Deep URL path', 'The URL has ' + pathSegments.length + ' path segments, which can bury the real destination.', pathSegments.length >= 6 ? 8 : 4);
  }
  const queryEntries = Array.from(parsed.searchParams.entries());
  if (queryEntries.length >= 4) {
    addSignal('many_query_params', 'Many query parameters', 'The URL has ' + queryEntries.length + ' query parameters, which can make the link harder to read.', queryEntries.length >= 8 ? 8 : 4);
  }
  const suspiciousParams = queryEntries
    .map(([key]) => key.toLowerCase())
    .filter((key) => SUSPICIOUS_QUERY_PARAMS.has(key));
  if (suspiciousParams.length > 0) {
    addSignal('suspicious_query_params', 'Suspicious query parameters', 'The URL uses parameter names often found in redirects or credential-harvesting links: ' + Array.from(new Set(suspiciousParams)).slice(0, 5).join(', ') + '.', 5);
  }
  const queryHasUrl = queryEntries.some(([, value]) => /https?:\/\//i.test(value));
  if (queryHasUrl) {
    addSignal('open_redirect', 'URL embedded in query string', 'A query parameter contains another URL, which can be used for open redirects or to hide the final destination.', 6);
  }

  // Length
  if (parsed.href.length > 75) {
    const points = parsed.href.length > 200 ? 12 : parsed.href.length > 120 ? 8 : 4;
    addSignal('long_url', 'Long URL', 'The URL is ' + parsed.href.length + ' characters long, which can hide suspicious parts from casual inspection.', points);
  }

  // Obfuscation & encoding
  const encodedCount = (parsed.pathname + parsed.search).match(/%[0-9a-fA-F]{2}/g);
  if (encodedCount && encodedCount.length >= 3) {
    addSignal('encoded_characters', 'Heavy percent-encoding', 'The URL contains ' + encodedCount.length + ' percent-encoded characters, which can obfuscate its real content.', 4);
  }
  if (/%00/i.test(parsed.href)) {
    addSignal('null_byte', 'Null byte in URL', 'The URL contains a null byte (%00), a common filter-evasion technique.', 15);
  }
  if (parsed.pathname.includes('//')) {
    addSignal('double_slash_path', 'Double slash in path', 'The path contains repeated slashes, which can confuse URL parsers.', 5);
  }
  if (parsed.href.includes('\\')) {
    addSignal('backslash', 'Backslash in URL', 'The URL contains a backslash, which some browsers treat as a path separator and attackers use to disguise destinations.', 8);
  }

  // File downloads
  const lastSegment = pathSegments.length > 0 ? pathSegments[pathSegments.length - 1].toLowerCase() : '';
  const extensionMatch = lastSegment.match(/\.([a-z0-9]{2,5})$/);
  const fileExtension = extensionMatch ? extensionMatch[1] : '';
  if (EXECUTABLE_EXTENSIONS.has(fileExtension)) {
    addSignal('executable_download', 'Executable or macro-enabled file', 'The URL points to a .' + fileExtension + ' file, which can install malware or run malicious macros.', 15);
  } else if (ARCHIVE_EXTENSIONS.has(fileExtension)) {
    addSignal('archive_download', 'Archive download', 'The URL points to a .' + fileExtension + ' archive, which can hide executable content.', 8);
  }

  // Score & level
  const rawScore = signals.reduce((sum, signal) => sum + signal.points, 0);
  const riskScore = clamp(rawScore, 0, 100);
  const riskLevel = getRiskLevel(riskScore);
  signals.sort((a, b) => b.points - a.points);

  // Summary
  let summary;
  if (signals.length === 0) {
    summary = 'No significant phishing indicators were detected in this URL.';
  } else {
    const topTitles = signals.slice(0, 2).map((signal) => signal.title.toLowerCase());
    summary = riskLevel + ' risk: ' + signals.length + ' suspicious indicator' + (signals.length === 1 ? '' : 's') + ' detected, including ' + topTitles.join(' and ') + '.';
  }

  // Recommendations
  const levelAdvice = {
    Critical: 'Do not open this link or enter any information. If you already interacted with it, change the affected password immediately and contact your security team.',
    High: 'Avoid interacting with this link. Verify the destination through an official app or by typing the organization\'s address manually.',
    Medium: 'Treat this link as suspicious. Do not enter credentials, OTPs, or payment details until you verify the domain independently.',
    Low: 'Be cautious with unsolicited links. Confirm the sender and inspect the domain before sharing any information.',
    Safe: 'No major phishing indicators were found. Continue to verify unexpected requests and type official addresses manually.',
  };
  const signalAdvice = {
    no_https: 'Avoid submitting personal data over HTTP; look for HTTPS and a valid certificate.',
    non_standard_port: 'Be wary of links using unusual ports; legitimate public sites normally use standard web ports.',
    credentials_in_url: 'Never trust or share links containing usernames or passwords before the hostname.',
    ip_address: 'Prefer websites that use a recognizable domain name; raw IP addresses are commonly used in phishing.',
    private_network: 'This address points to a local or private network. Only continue if you trust the source and network.',
    no_public_suffix: 'Check whether the hostname is an internal nickname; public organizations normally use a full domain name.',
    trailing_dot: 'Inspect the hostname carefully; a trailing dot can be used to disguise the real domain.',
    hostname_underscore: 'Treat hostnames with underscores as suspicious and verify the organization independently.',
    many_subdomains: 'Check the registrable domain (the part just before the TLD) to confirm who actually operates the site.',
    hyphenated_domain: 'Look closely at hyphenated domains; attackers often add words like "secure" or "login" to imitate a brand.',
    digits_in_domain: 'Verify the exact spelling of the domain; digits are often used to create lookalike addresses.',
    long_hostname: 'Read the hostname from right to left and confirm the registrable domain before clicking.',
    long_label: 'Inspect the full hostname carefully; unusually long labels can hide the real domain.',
    suspicious_tld: 'Be cautious with high-risk top-level domains; verify the organization through an independent channel.',
    moderate_tld: 'Verify the operator of this domain independently before sharing sensitive information.',
    shortener: 'Expand the shortened link or navigate to the official site directly before clicking.',
    punycode: 'The domain uses internationalized characters that may imitate a trusted brand; verify the exact spelling.',
    brand_impersonation: 'Go to the official website by typing its address manually; do not trust brand names in subdomains or hyphenated domains.',
    brand_lookalike: 'Do not trust a domain just because it contains a brand name; confirm the official domain independently.',
    brand_in_subdomain: 'The real site is the registrable domain, not the brand name shown in the subdomain.',
    brand_in_path: 'A brand name in the path does not make the site official; check the hostname instead.',
    suspicious_keywords: 'Do not enter passwords, OTPs, or payment details unless you independently verified the site.',
    deep_path: 'Inspect the full URL and confirm the domain before clicking; long paths can hide the real destination.',
    many_query_params: 'Strip unnecessary query parameters or navigate to the official site directly.',
    suspicious_query_params: 'Be careful with links containing redirect, login, or payment parameters; verify the destination first.',
    open_redirect: 'The link may redirect elsewhere. Navigate to the official site directly instead of using this URL.',
    long_url: 'Inspect the full URL carefully; long URLs can hide the real destination.',
    encoded_characters: 'Decode or inspect the full URL before clicking; heavy encoding can hide malicious content.',
    null_byte: 'Do not open this link; null bytes are used to evade security filters.',
    double_slash_path: 'Inspect the path carefully; repeated slashes can confuse browsers and filters.',
    backslash: 'Do not trust this link; backslashes can be used to disguise the real destination.',
    executable_download: 'Do not download or open executable or macro-enabled files from unverified links.',
    archive_download: 'Do not open archives from unverified links; they can hide executable content.',
  };
  const recommendations = [levelAdvice[riskLevel]];
  for (const signal of signals) {
    const advice = signalAdvice[signal.id];
    if (advice && !recommendations.includes(advice)) recommendations.push(advice);
    if (recommendations.length >= 8) break;
  }
  if (recommendations.length === 1) {
    recommendations.push('Keep your browser and security software up to date, and enable multi-factor authentication on important accounts.');
  }

  return {
    url: parsed.href,
    submittedUrl: validation.submittedUrl,
    normalizedUrl: parsed.href,
    hostname,
    displayHostname: unicodeHostname,
    registrableDomain,
    protocol: parsed.protocol.replace(':', ''),
    riskScore,
    riskLevel,
    signals,
    recommendations,
    summary,
  };
}

function publicAnalysis(record) {
  return {
    id: record.id,
    url: record.url,
    submittedUrl: record.submittedUrl,
    normalizedUrl: record.normalizedUrl,
    hostname: record.hostname,
    displayHostname: record.displayHostname,
    registrableDomain: record.registrableDomain,
    protocol: record.protocol,
    riskScore: record.riskScore,
    riskLevel: record.riskLevel,
    status: record.status,
    signals: record.signals,
    recommendations: record.recommendations,
    summary: record.summary,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  };
}

// ---------- Seed data ----------
function seedDatabase() {
  const now = Date.now();
  const demoPassword = hashPassword(DEMO_PASSWORD);
  const demoUser = {
    id: createId('usr'),
    name: DEMO_NAME,
    email: DEMO_EMAIL,
    passwordSalt: demoPassword.salt,
    passwordHash: demoPassword.hash,
    createdAt: new Date(now - 14 * 24 * 60 * 60 * 1000).toISOString(),
  };
  db.users.push(demoUser);

  const samples = [
    { url: 'https://www.google.com', status: 'reviewed', minutesAgo: 60 * 24 * 6 },
    { url: 'https://github.com/login', status: 'new', minutesAgo: 60 * 24 * 5 },
    { url: 'https://bit.ly/3xYzAbC', status: 'reviewed', minutesAgo: 60 * 24 * 4 },
    { url: 'https://example.com/secure/login/verify-account/update-password/confirm?redirect=https://evil.example', status: 'new', minutesAgo: 60 * 24 * 3 },
    { url: 'http://192.168.1.1/admin/login', status: 'reviewed', minutesAgo: 60 * 24 * 2 },
    { url: 'http://paypal-secure-login.xyz/verify-account', status: 'new', minutesAgo: 60 * 24 },
    { url: 'https://microsoft-support-billing.top/unlock-account', status: 'dismissed', minutesAgo: 60 * 5 },
  ];

  samples.forEach((sample) => {
    const result = analyzeUrl(sample.url);
    if (result.error) return;
    const createdAt = new Date(now - sample.minutesAgo * 60 * 1000).toISOString();
    db.url_analysis.push({
      id: createId('scan'),
      userId: demoUser.id,
      ...result,
      status: sample.status,
      createdAt,
      updatedAt: createdAt,
    });
  });
}

// ---------- Auth routes ----------
app.post('/api/auth/register', authLimiter, (req, res) => {
  const body = isPlainObject(req.body) ? req.body : {};
  const name = typeof body.name === 'string' ? body.name.trim().replace(/\s+/g, ' ') : '';
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  const details = {};

  if (name.length < 2 || name.length > MAX_NAME_LENGTH) {
    details.name = 'Name must be between 2 and ' + MAX_NAME_LENGTH + ' characters.';
  }
  if (!validateEmail(email)) {
    details.email = 'Enter a valid email address.';
  }
  const passwordError = validatePassword(password);
  if (passwordError) details.password = passwordError;

  if (Object.keys(details).length > 0) {
    return res.status(400).json({ error: 'Please correct the highlighted fields.', details });
  }
  if (db.users.some((user) => user.email === email)) {
    return res.status(409).json({
      error: 'An account with this email already exists.',
      details: { email: 'This email is already registered. Try signing in instead.' },
    });
  }

  const { salt, hash } = hashPassword(password);
  const user = {
    id: createId('usr'),
    name,
    email,
    passwordSalt: salt,
    passwordHash: hash,
    createdAt: nowIso(),
  };
  db.users.push(user);
  const token = createSession(user.id);
  setSessionCookie(res, token);
  return res.status(201).json({ user: publicUser(user), message: 'Account created successfully.' });
});

app.post('/api/auth/login', authLimiter, (req, res) => {
  const body = isPlainObject(req.body) ? req.body : {};
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  const details = {};

  if (!email) details.email = 'Email is required.';
  else if (!validateEmail(email)) details.email = 'Enter a valid email address.';
  if (!password) details.password = 'Password is required.';

  if (Object.keys(details).length > 0) {
    return res.status(400).json({ error: 'Please enter your email and password.', details });
  }

  const user = db.users.find((item) => item.email === email);
  let valid = false;
  if (user) {
    valid = verifyPassword(password, user.passwordSalt, user.passwordHash);
  } else {
    verifyPassword(password, DUMMY_SALT, DUMMY_HASH);
  }
  if (!user || !valid) {
    return res.status(401).json({ error: 'Invalid email or password.' });
  }

  const token = createSession(user.id);
  setSessionCookie(res, token);
  return res.json({ user: publicUser(user), message: 'Signed in successfully.' });
});

app.post('/api/auth/logout', (req, res) => {
  const token = getSessionToken(req);
  if (token) {
    const tokenHash = hashToken(token);
    const before = db.sessions.length;
    db.sessions = db.sessions.filter((session) => session.tokenHash !== tokenHash);
    if (db.sessions.length !== before) saveData();
  }
  clearSessionCookie(res);
  return res.json({ message: 'Signed out successfully.' });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  return res.json({ user: publicUser(req.user) });
});

// ---------- Analysis routes ----------
app.post('/api/analyze', requireAuth, analyzeLimiter, (req, res) => {
  const body = isPlainObject(req.body) ? req.body : {};
  const result = analyzeUrl(body.url);
  if (result.error) {
    return res.status(400).json({ error: result.error, details: { url: result.error } });
  }
  const timestamp = nowIso();
  const record = {
    id: createId('scan'),
    userId: req.user.id,
    ...result,
    status: 'new',
    createdAt: timestamp,
    updatedAt: timestamp,
  };
  db.url_analysis.push(record);
  saveData();
  return res.status(201).json({ analysis: publicAnalysis(record), message: 'URL analyzed successfully.' });
});

function buildSummary(records) {
  const byRiskLevel = { Safe: 0, Low: 0, Medium: 0, High: 0, Critical: 0 };
  const byStatus = { new: 0, reviewed: 0, dismissed: 0 };
  let scoreTotal = 0;
  records.forEach((record) => {
    if (Object.prototype.hasOwnProperty.call(byRiskLevel, record.riskLevel)) byRiskLevel[record.riskLevel] += 1;
    if (Object.prototype.hasOwnProperty.call(byStatus, record.status)) byStatus[record.status] += 1;
    scoreTotal += Number(record.riskScore) || 0;
  });
  return {
    totalScans: records.length,
    highRiskScans: byRiskLevel.High + byRiskLevel.Critical,
    safeOrLowScans: byRiskLevel.Safe + byRiskLevel.Low,
    reviewedScans: byStatus.reviewed,
    averageRiskScore: records.length > 0 ? Math.round(scoreTotal / records.length) : 0,
    byRiskLevel,
    byStatus,
  };
}

app.get('/api/analyses', requireAuth, (req, res) => {
  const q = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 100) : '';
  const riskLevelRaw = typeof req.query.riskLevel === 'string' ? req.query.riskLevel.trim() : '';
  const statusRaw = typeof req.query.status === 'string' ? req.query.status.trim().toLowerCase() : '';
  const sortRaw = typeof req.query.sort === 'string' ? req.query.sort.trim().toLowerCase() : 'newest';
  const pageRaw = typeof req.query.page === 'string' ? req.query.page : '1';
  const limitRaw = typeof req.query.limit === 'string' ? req.query.limit : '10';

  let riskLevel = '';
  if (riskLevelRaw && riskLevelRaw.toLowerCase() !== 'all') {
    riskLevel = RISK_LEVELS.find((level) => level.toLowerCase() === riskLevelRaw.toLowerCase()) || '';
    if (!riskLevel) {
      return res.status(400).json({ error: 'Invalid riskLevel filter. Use Safe, Low, Medium, High, or Critical.' });
    }
  }
  let status = '';
  if (statusRaw && statusRaw !== 'all') {
    if (!ALLOWED_STATUSES.includes(statusRaw)) {
      return res.status(400).json({ error: 'Invalid status filter. Use new, reviewed, or dismissed.' });
    }
    status = statusRaw;
  }
  const sort = SORTS.includes(sortRaw) ? sortRaw : 'newest';
  const page = Number.parseInt(pageRaw, 10);
  const limit = Number.parseInt(limitRaw, 10);
  if (!Number.isInteger(page) || page < 1) {
    return res.status(400).json({ error: 'page must be a positive integer.' });
  }
  if (!Number.isInteger(limit) || limit < 1 || limit > 50) {
    return res.status(400).json({ error: 'limit must be an integer between 1 and 50.' });
  }

  const allUserRecords = db.url_analysis.filter((record) => record.userId === req.user.id);
  const summary = buildSummary(allUserRecords);

  let filtered = allUserRecords.slice();
  if (q) {
    const needle = q.toLowerCase();
    filtered = filtered.filter((record) => {
      const haystack = [record.url, record.hostname, record.displayHostname, record.registrableDomain, record.summary, record.riskLevel, record.status]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return haystack.includes(needle);
    });
  }
  if (riskLevel) filtered = filtered.filter((record) => record.riskLevel === riskLevel);
  if (status) filtered = filtered.filter((record) => record.status === status);

  filtered.sort((a, b) => {
    if (sort === 'oldest') return new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
    if (sort === 'risk_desc') return b.riskScore - a.riskScore || new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
    if (sort === 'risk_asc') return a.riskScore - b.riskScore || new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
    return new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
  });

  const total = filtered.length;
  const totalPages = Math.max(1, Math.ceil(total / limit));
  const safePage = Math.min(page, totalPages);
  const start = (safePage - 1) * limit;
  const items = filtered.slice(start, start + limit).map(publicAnalysis);

  return res.json({
    items,
    pagination: {
      page: safePage,
      limit,
      total,
      totalPages,
      hasNext: safePage < totalPages,
      hasPrev: safePage > 1,
    },
    summary,
    filters: { q, riskLevel: riskLevel || 'all', status: status || 'all', sort },
  });
});

app.get('/api/analyses/:id', requireAuth, (req, res) => {
  const record = db.url_analysis.find((item) => item.id === req.params.id && item.userId === req.user.id);
  if (!record) return res.status(404).json({ error: 'Scan not found.' });
  return res.json({ analysis: publicAnalysis(record) });
});

app.patch('/api/analyses/:id', requireAuth, (req, res) => {
  const body = isPlainObject(req.body) ? req.body : {};
  const status = typeof body.status === 'string' ? body.status.trim().toLowerCase() : '';
  if (!ALLOWED_STATUSES.includes(status)) {
    return res.status(400).json({ error: 'Invalid status. Use new, reviewed, or dismissed.' });
  }
  const record = db.url_analysis.find((item) => item.id === req.params.id && item.userId === req.user.id);
  if (!record) return res.status(404).json({ error: 'Scan not found.' });
  record.status = status;
  record.updatedAt = nowIso();
  saveData();
  return res.json({ analysis: publicAnalysis(record), message: 'Scan status updated.' });
});

app.delete('/api/analyses/:id', requireAuth, (req, res) => {
  const index = db.url_analysis.findIndex((item) => item.id === req.params.id && item.userId === req.user.id);
  if (index === -1) return res.status(404).json({ error: 'Scan not found.' });
  const [removed] = db.url_analysis.splice(index, 1);
  saveData();
  return res.json({ message: 'Scan deleted.', id: removed.id });
});

// ---------- Health & page routes ----------
app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

app.get('/dashboard', (req, res) => {
  const auth = getAuth(req);
  if (!auth) return res.redirect('/?auth=login');
  return res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
});

app.get('/login', (req, res) => {
  const auth = getAuth(req);
  if (auth) return res.redirect('/dashboard');
  return res.redirect('/?auth=login');
});

app.get('/register', (req, res) => {
  const auth = getAuth(req);
  if (auth) return res.redirect('/dashboard');
  return res.redirect('/?auth=register');
});

app.use('/api', (req, res) => {
  res.status(404).json({ error: 'API endpoint not found.' });
});

app.get('*', (req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
});

// ---------- Error handling ----------
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Request body must be valid JSON.' });
  }
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Request body is too large.' });
  }
  console.error('[error]', err && err.stack ? err.stack : err);
  return res.status(500).json({ error: 'Internal server error. Please try again.' });
});

// ---------- Startup ----------
loadData();

if (require.main === module) {
  app.listen(PORT, () => {
    console.log('PhishGuard URL Risk Analyzer running on http://localhost:' + PORT);
    console.log('Data file: ' + DATA_FILE);
  });
}

module.exports = { app, analyzeUrl, normalizeAndValidateUrl, getRiskLevel };
