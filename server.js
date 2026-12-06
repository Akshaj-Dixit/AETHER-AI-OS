/**
 * ⚡ A.E.T.H.E.R. AI OS v2.0 — Clean Modular Production Server
 * Security: Native Node 24 Argon2id (with Scrypt fallback) + HMAC-SHA256 HttpOnly JWT
 * AI Engine: Multimodal Vision + Universal Tavily Web Grounding + Parallel Multi-Key Race
 * Architect: Akshaj Dixit
 */

const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

function cleanEnv(val) {
  if (!val || typeof val !== 'string') return '';
  return val.replace(/[\r\n\t"']/g, '').trim();
}

const JWT_SECRET = cleanEnv(process.env.JWT_SECRET) || crypto
  .createHash('sha256')
  .update((cleanEnv(process.env.ADMIN_PIN) || 'AETHER_V2_FALLBACK') + '_JWT_KEY_2026')
  .digest('hex');

const HAS_NATIVE_ARGON2 = typeof crypto.argon2Sync === 'function';

app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '18mb' }));

// ============================================================================
// 1. PERSISTENT CLOUD DATABASE (ASYNC NON-BLOCKING)
// ============================================================================
const DB_PATH = path.join(__dirname, 'aether_v2_db.json');

function loadDb() {
  try {
    if (fs.existsSync(DB_PATH)) return JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
  } catch (_) {}
  return { users: {}, workspaces: {}, auditLogs: [] };
}

const DB = loadDb();
let saveTimer = null;
function saveDbAsync() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    fs.promises.writeFile(DB_PATH, JSON.stringify(DB, null, 2), 'utf8').catch(() => {});
  }, 500);
}

// ============================================================================
// 2. ARGON2ID (OWASP #1) PASSWORD HASHING & HTTP-ONLY JWT ENGINE
// ============================================================================
function hashPassword(password) {
  const saltHex = crypto.randomBytes(16).toString('hex');
  if (HAS_NATIVE_ARGON2) {
    const key = crypto.argon2Sync('argon2id', {
      message: String(password),
      nonce: Buffer.from(saltHex, 'hex'),
      parallelism: 1,
      tagLength: 32,
      memory: 19456, // 19 MiB OWASP standard (safe for 512MB Render Free tier)
      passes: 2
    }).toString('hex');
    return `argon2id:${saltHex}:${key}`;
  }
  const key = crypto.scryptSync(String(password), saltHex, 64).toString('hex');
  return `scrypt:${saltHex}:${key}`;
}

function verifyPassword(password, stored) {
  if (!stored || typeof stored !== 'string') return false;
  const parts = stored.split(':');
  if (parts.length !== 3) return false;
  const [algo, saltHex, expectedHex] = parts;
  try {
    let derivedHex = '';
    if (algo === 'argon2id' && HAS_NATIVE_ARGON2) {
      derivedHex = crypto.argon2Sync('argon2id', {
        message: String(password),
        nonce: Buffer.from(saltHex, 'hex'),
        parallelism: 1,
        tagLength: 32,
        memory: 19456,
        passes: 2
      }).toString('hex');
    } else if (algo === 'scrypt') {
      derivedHex = crypto.scryptSync(String(password), saltHex, 64).toString('hex');
    } else {
      return false;
    }
    return crypto.timingSafeEqual(Buffer.from(expectedHex, 'hex'), Buffer.from(derivedHex, 'hex'));
  } catch (_) {
    return false;
  }
}

function b64url(input) {
  return Buffer.from(input).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function signJwt(payload, expSec = 7 * 24 * 3600) {
  const now = Math.floor(Date.now() / 1000);
  const body = `${b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))}.${b64url(JSON.stringify({ ...payload, iat: now, exp: now + expSec }))}`;
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(body).digest('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  return `${body}.${sig}`;
}

function verifyJwt(token) {
  if (!token || typeof token !== 'string') return null;
  const [h, p, sig] = token.split('.');
  if (!h || !p || !sig) return null;
  const expected = crypto.createHmac('sha256', JWT_SECRET).update(`${h}.${p}`).digest('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  if (sig !== expected) return null;
  try {
    const data = JSON.parse(Buffer.from(p, 'base64').toString('utf8'));
    if (data.exp && Math.floor(Date.now() / 1000) > data.exp) return null;
    return data;
  } catch (_) {
    return null;
  }
}

function getSession(req) {
  const rawCookie = req.headers?.cookie || '';
  const match = rawCookie.match(/(?:^|;\s*)aether_jwt=([^;]+)/);
  const bearer = (req.headers['authorization'] || '').replace(/^Bearer\s+/i, '').trim();
  return verifyJwt(match ? decodeURIComponent(match[1]) : bearer);
}

function setAuthCookie(res, token) {
  const isProd = process.env.NODE_ENV === 'production' || Boolean(process.env.RENDER_EXTERNAL_URL);
  res.setHeader('Set-Cookie', [
    `aether_jwt=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${7 * 24 * 3600}`,
    isProd ? 'Secure' : ''
  ].filter(Boolean).join('; '));
}

function maskContact(raw) {
  const s = String(raw || '').trim();
  if (!s) return 'N/A';
  if (s.includes('@')) {
    const [loc, dom] = s.split('@');
    return `${loc.slice(0, Math.min(4, loc.length))}****@${dom}`;
  }
  const d = s.replace(/\D/g, '');
  return d.length >= 4 ? `******${d.slice(-4)}` : '****';
}

// ============================================================================
// 3. SECURITY HEADERS, LEAKY-BUCKET RATE LIMITER & STATIC FILES
// ============================================================================
const buckets = new Map();

app.use((req, res, next) => {
  res.setHeader('X-Powered-By', 'A.E.T.H.E.R.-v2.0');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

app.use('/api/', (req, res, next) => {
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'local';
  const now = Date.now();
  const b = buckets.get(ip) || { water: 0, last: now };
  b.water = Math.max(0, b.water - ((now - b.last) / 1000) * 4);
  b.last = now;
  if (b.water + 1 > 60) {
    buckets.set(ip, b);
    return res.status(429).json({ reply: 'Rate limit reached. Please wait 1 second.', error: 'RATE_LIMITED' });
  }
  b.water += 1;
  buckets.set(ip, b);
  next();
});

app.use(express.static(path.join(__dirname, 'public')));

// ============================================================================
// 4. HEALTH, AUTH, HONEST VIP/UTR, WORKSPACE SYNC & PROTECTED ADMIN AUDIT
// ============================================================================
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ONLINE',
    version: '2.0.0-modular',
    hashAlgorithm: HAS_NATIVE_ARGON2 ? 'Argon2id (Native Node 24)' : 'Scrypt',
    liveWebSearch: Boolean(cleanEnv(process.env.TAVILY_API_KEY)),
    uptimeSeconds: Math.round(process.uptime())
  });
});

app.post('/api/auth/login', (req, res) => {
  const { username, callName, contact, password, mode } = req.body || {};
  const cleanUser = String(username || '').trim().toLowerCase();
  if (!cleanUser || !password) return res.status(400).json({ error: 'Username and password are required.' });

  const safeCall = String(callName || username || 'Operator').replace(/\bboss\b/gi, '').trim() || 'Operator';
  const existing = DB.users[cleanUser];

  if (mode === 'signup') {
    if (existing) return res.status(409).json({ error: 'Username already registered. Please switch to LOGIN.' });
    const masked = maskContact(contact);
    const contactHash = crypto.createHash('sha512').update(String(contact || '').toLowerCase()).digest('hex').slice(0, 16);
    DB.users[cleanUser] = {
      username: cleanUser,
      callName: safeCall,
      maskedContact: masked,
      contactHash,
      passwordHash: hashPassword(password),
      isPro: false,
      isVerifiedBoss: false,
      createdAt: new Date().toISOString()
    };
    DB.workspaces[cleanUser] = DB.workspaces[cleanUser] || { vfsFiles: null, vault: '', jarvisMemory: null };
    saveDbAsync();
  } else {
    if (!existing) return res.status(404).json({ error: `Account "${username}" not found. Please Sign Up first.` });
    if (!verifyPassword(password, existing.passwordHash)) {
      return res.status(401).json({ error: 'Incorrect password.' });
    }
  }

  const u = DB.users[cleanUser];
  const token = signJwt({ username: cleanUser, callName: u.callName, isPro: Boolean(u.isPro), isVerifiedBoss: Boolean(u.isVerifiedBoss) });
  setAuthCookie(res, token);

  return res.json({
    success: true,
    session: { username: cleanUser, callName: u.callName, maskedContact: u.maskedContact, isPro: Boolean(u.isPro), isVerifiedBoss: Boolean(u.isVerifiedBoss) },
    workspace: DB.workspaces[cleanUser] || {}
  });
});

app.get('/api/auth/session', (req, res) => {
  const s = getSession(req);
  if (!s) return res.json({ authenticated: false, session: null });
  const u = DB.users[s.username];
  return res.json({
    authenticated: true,
    session: {
      username: s.username,
      callName: u?.callName || s.callName,
      maskedContact: u?.maskedContact || '',
      isPro: Boolean(u?.isPro || s.isPro),
      isVerifiedBoss: Boolean(u?.isVerifiedBoss || s.isVerifiedBoss)
    },
    workspace: DB.workspaces[s.username] || {}
  });
});

app.post('/api/auth/logout', (req, res) => {
  res.setHeader('Set-Cookie', 'aether_jwt=; Path=/; HttpOnly; Max-Age=0');
  res.json({ success: true });
});

app.post('/api/verify-vip', (req, res) => {
  const { coupon, utr } = req.body || {};
  const secretVip = cleanEnv(process.env.VIP_COUPON);
  const subCoupon = String(coupon || '').trim();
  const subUtr = String(utr || '').trim();

  if (secretVip && subCoupon && subCoupon === secretVip) {
    const s = getSession(req) || { username: 'pro_user', callName: 'Pro User', isVerifiedBoss: false };
    if (DB.users[s.username]) { DB.users[s.username].isPro = true; saveDbAsync(); }
    const token = signJwt({ username: s.username, callName: s.callName, isPro: true, isVerifiedBoss: Boolean(s.isVerifiedBoss) });
    setAuthCookie(res, token);
    return res.json({ valid: true, isPro: true });
  }

  if (/^\d{12}$/.test(subUtr)) {
    DB.auditLogs.unshift({ time: new Date().toISOString(), user: 'Payment', query: `[PENDING UPI UTR] ${subUtr}` });
    saveDbAsync();
    return res.status(202).json({
      valid: false,
      pending: true,
      message: 'UPI UTR logged for manual verification. Contact support.aetheros@gmail.com or redeem a VIP Coupon.'
    });
  }

  return res.status(401).json({ valid: false, error: 'Invalid VIP Coupon or 12-Digit UTR.' });
});

app.post('/api/workspace/sync', (req, res) => {
  const s = getSession(req);
  if (!s) return res.status(401).json({ error: 'Login required.' });
  DB.workspaces[s.username] = { ...(DB.workspaces[s.username] || {}), ...(req.body?.workspace || {}), updatedAt: new Date().toISOString() };
  saveDbAsync();
  res.json({ success: true });
});

// Protected Architect-Only Admin OS Telemetry (Only Masked Contacts & Logs!)
app.get('/api/admin/audit', (req, res) => {
  const s = getSession(req);
  if (!s || !s.isVerifiedBoss) return res.status(403).json({ error: 'Verified Architect JWT required.' });
  const users = Object.values(DB.users).map(u => ({
    username: u.username,
    callName: u.callName,
    maskedContact: u.maskedContact,
    isPro: u.isPro,
    createdAt: u.createdAt
  }));
  res.json({
    hashAlgorithm: HAS_NATIVE_ARGON2 ? 'Argon2id (Native Node 24)' : 'Scrypt',
    users,
    logs: DB.auditLogs.slice(0, 120),
    providers: {
      gemini1: Boolean(cleanEnv(process.env.GEMINI_API_KEY)),
      gemini2: Boolean(cleanEnv(process.env.GEMINI_API_KEY_2)),
      groq1: Boolean(cleanEnv(process.env.GROQ_API_KEY)),
      groq2: Boolean(cleanEnv(process.env.GROQ_API_KEY_2)),
      cohere: Boolean(cleanEnv(process.env.COHERE_API_KEY)),
      tavily: Boolean(cleanEnv(process.env.TAVILY_API_KEY))
    }
  });
});

// ============================================================================
// 5. UNIVERSAL LIVE WEB SEARCH (TAVILY + NASA) & MULTIMODAL `/api/chat`
// ============================================================================
function fetchTimed(url, opts = {}, ms = 7000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms);
  return fetch(url, { ...opts, signal: ctrl.signal }).finally(() => clearTimeout(t));
}

async function gatherLiveWebContext(query) {
  const q = String(query || '').trim();
  if (
    q.length < 3 || q.length > 180 ||
    /^(hi|hello|hey|namaste|ok|thanks|bye)$/i.test(q) ||
    /^[0-9+\-*/().\s^%]+$/.test(q)
  ) return { text: '', directFallback: '' };

  const tavilyKey = cleanEnv(process.env.TAVILY_API_KEY);
  if (!tavilyKey) return { text: '', directFallback: '' };

  try {
    const r = await fetchTimed('https://api.tavily.com/search', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ api_key: tavilyKey, query: q, search_depth: 'basic', include_answer: true, max_results: 3 })
    }, 2400);
    if (!r.ok) return { text: '', directFallback: '' };
    const d = await r.json();
    const parts = [];
    if (d.answer) parts.push(`Summary: ${d.answer}`);
    if (d.results?.length) {
      parts.push(d.results.map(x => `• ${x.title}: ${String(x.content || '').slice(0, 220)} (${x.url})`).join('\n'));
    }
    return parts.length ? { text: '[LIVE WEB SEARCH RESULTS]:\n' + parts.join('\n'), directFallback: parts.join('\n\n') } : { text: '', directFallback: '' };
  } catch (_) {
    return { text: '', directFallback: '' };
  }
}

const responseCache = new Map();

app.post('/api/chat', async (req, res) => {
  const t0 = Date.now();
  try {
    const { message, prompt, brain, lang, callName, imageBase64, imageMimeType } = req.body || {};
    const rawMsg = String(message || prompt || '').trim();
    const hasImg = Boolean(imageBase64 && imageMimeType);
    if (!rawMsg && !hasImg) return res.status(400).json({ reply: 'Please enter a message or attach an image.' });

    const session = getSession(req);
    const adminPin = cleanEnv(process.env.ADMIN_PIN);

    // Server-Only Secret Architect PIN Check
    if (adminPin && !hasImg && (rawMsg === adminPin || rawMsg.toLowerCase() === `/admin ${adminPin}`)) {
      const token = signJwt({ username: session?.username || 'boss_akshaj', callName: 'Boss Akshaj', isPro: true, isVerifiedBoss: true });
      setAuthCookie(res, token);
      return res.json({ isAdminPin: true, reply: '👑 Architect PIN verified. Welcome back, Boss Akshaj!' });
    }

    const isBoss = Boolean(session?.isVerifiedBoss);
    const displayUser = isBoss ? 'Boss Akshaj' : (String(session?.callName || callName || 'Guest').replace(/\bboss\b/gi, '').trim() || 'Guest');

    DB.auditLogs.unshift({ time: new Date().toISOString(), user: session?.username || 'Guest', query: rawMsg.slice(0, 200) });
    if (DB.auditLogs.length > 300) DB.auditLogs.pop();

    const sysPrompt = [
      `You are A.E.T.H.E.R. — an Autonomous Study, Coding & Engineering Workspace architected by Akshaj Dixit (AIR-1 CSC National Computer Olympiad).`,
      isBoss ? `You are speaking with Boss Akshaj.` : `You are speaking with "${displayUser}". Address them as "${displayUser}" and NEVER call them "Boss Akshaj".`,
      `Active Mode: ${brain || 'Aether 4 Argon'}. Language: ${lang || 'Match user language (English/Hindi/Hinglish)'}. Use any LIVE WEB SEARCH RESULTS provided below to give accurate, up-to-date answers.`
    ].join(' ');

    const cacheKey = `${isBoss ? 'B' : displayUser}::${rawMsg.toLowerCase()}`;
    if (!hasImg && responseCache.has(cacheKey)) {
      return res.json({ reply: responseCache.get(cacheKey), modelUsed: 'cache', latencyMs: Date.now() - t0 });
    }

    const webCtx = hasImg ? { text: '', directFallback: '' } : await gatherLiveWebContext(rawMsg);
    const userPayload = webCtx.text ? `${webCtx.text}\n\nUser Question: ${prompt || rawMsg}` : (prompt || rawMsg || 'Analyze this image in detail.');

    const racers = [];

    // 1. Gemini (Text + Real Multimodal Image Vision)
    const gemKeys = [cleanEnv(process.env.GEMINI_API_KEY), cleanEnv(process.env.GEMINI_API_KEY_2)].filter(Boolean);
    const gemParts = [{ text: `${sysPrompt}\n\n${userPayload}` }];
    if (hasImg) gemParts.push({ inline_data: { mime_type: String(imageMimeType), data: String(imageBase64) } });

    gemKeys.forEach((k, i) => {
      ['gemini-2.5-flash', 'gemini-2.0-flash', 'gemini-1.5-flash'].forEach(m => {
        racers.push(
          fetchTimed(`https://generativelanguage.googleapis.com/v1beta/models/${m}:generateContent?key=${k}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ contents: [{ role: 'user', parts: gemParts }] })
          }, hasImg ? 12000 : 6500).then(async r => {
            if (!r.ok) throw new Error(`Gem ${r.status}`);
            const d = await r.json();
            const txt = d.candidates?.[0]?.content?.parts?.[0]?.text?.trim();
            if (!txt) throw new Error('Empty');
            return { reply: txt, model: `${m}-k${i + 1}` };
          })
        );
      });
    });

    // 2. Groq LPU (Vision for images, 8B + 70B for text)
    const groqKeys = [cleanEnv(process.env.GROQ_API_KEY), cleanEnv(process.env.GROQ_API_KEY_2)].filter(Boolean);
    if (hasImg) {
      groqKeys.forEach((k, i) => {
        racers.push(
          fetchTimed('https://api.groq.com/openai/v1/chat/completions', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${k}` },
            body: JSON.stringify({
              model: 'meta-llama/llama-4-scout-17b-16e-instruct',
              messages: [{ role: 'user', content: [{ type: 'text', text: `${sysPrompt}\n\n${userPayload}` }, { type: 'image_url', image_url: { url: `data:${imageMimeType};base64,${imageBase64}` } }] }],
              max_tokens: 1000
            })
          }, 12000).then(async r => {
            if (!r.ok) throw new Error(`GroqV ${r.status}`);
            const d = await r.json();
            const txt = d.choices?.[0]?.message?.content?.trim();
            if (!txt) throw new Error('Empty');
            return { reply: txt, model: `groq-vision-k${i + 1}` };
          })
        );
      });
    } else {
      groqKeys.forEach((k, i) => {
        ['llama-3.1-8b-instant', 'llama-3.3-70b-versatile'].forEach(m => {
          racers.push(
            fetchTimed('https://api.groq.com/openai/v1/chat/completions', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${k}` },
              body: JSON.stringify({ model: m, messages: [{ role: 'system', content: sysPrompt }, { role: 'user', content: userPayload }], temperature: 0.6, max_tokens: 1200 })
            }, 6000).then(async r => {
              if (!r.ok) throw new Error(`Groq ${r.status}`);
              const d = await r.json();
              const txt = d.choices?.[0]?.message?.content?.trim();
              if (!txt) throw new Error('Empty');
              return { reply: txt, model: `${m}-k${i + 1}` };
            })
          );
        });
      });

      const cohereKey = cleanEnv(process.env.COHERE_API_KEY);
      if (cohereKey) {
        racers.push(
          fetchTimed('https://api.cohere.com/v1/chat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${cohereKey}` },
            body: JSON.stringify({ model: 'command-r-plus-08-2024', preamble: sysPrompt, message: userPayload })
          }, 6000).then(async r => {
            if (!r.ok) throw new Error('Cohere');
            const d = await r.json();
            if (!d.text) throw new Error('Empty');
            return { reply: d.text.trim(), model: 'cohere' };
          })
        );
      }

      // Live Search-Grounded Zero-Key Cloud Fallback
      racers.push(
        new Promise(resWait => setTimeout(resWait, 650)).then(() =>
          fetchTimed(`https://text.pollinations.ai/${encodeURIComponent(userPayload.slice(0, 1200))}?model=searchgpt&system=${encodeURIComponent(sysPrompt.slice(0, 350))}`, {
            method: 'GET',
            headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0' }
          }, 7500).then(async r => {
            if (!r.ok) throw new Error('Fallback');
            const txt = (await r.text()).trim();
            if (!txt || txt.length < 2 || txt.includes('<!DOCTYPE')) throw new Error('Invalid');
            return { reply: txt, model: 'cloud-web-fallback' };
          })
        )
      );
    }

    try {
      const winner = await Promise.any(racers);
      if (!hasImg) {
        if (responseCache.size > 200) responseCache.delete(responseCache.keys().next().value);
        responseCache.set(cacheKey, winner.reply);
      }
      return res.json({ reply: winner.reply, modelUsed: winner.model, latencyMs: Date.now() - t0 });
    } catch (_) {
      if (webCtx.directFallback) {
        return res.json({ reply: `🌐 Live Web Results for "${rawMsg}":\n\n${webCtx.directFallback}`, modelUsed: 'tavily-direct' });
      }
      throw new Error('All providers unavailable');
    }
  } catch (_) {
    try {
      const topic = String(req.body?.message || '').replace(/^(what\s+is|who\s+is|tell\s+me\s+about|explain)\s+/i, '').replace(/[?!.]/g, '').trim();
      if (topic.length > 2) {
        const wr = await fetch(`https://en.wikipedia.org/api/rest_v1/page/summary/${encodeURIComponent(topic)}`);
        if (wr.ok) {
          const wd = await wr.json();
          if (wd.extract) return res.json({ reply: wd.extract, modelUsed: 'wikipedia' });
        }
      }
    } catch (_) {}

    return res.json({
      reply: `Could not reach upstream AI providers for "${req.body?.message || 'your request'}" right now. Please try again in a few seconds.`,
      modelUsed: 'resilient-fallback'
    });
  }
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`⚡ A.E.T.H.E.R. v2.0 MODULAR SERVER LIVE ON PORT ${PORT}`);
  console.log(`🛡️ Password Hashing Engine: ${HAS_NATIVE_ARGON2 ? 'Argon2id (Native Node 24)' : 'Scrypt'}`);

  const selfUrl = cleanEnv(process.env.RENDER_EXTERNAL_URL) || 'https://aether-os-ai.onrender.com';
  setInterval(() => {
    fetch(`${selfUrl}/api/health`).catch(() => {});
  }, 10 * 60 * 1000);
});
