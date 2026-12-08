/**
 * ⚡ A.E.T.H.E.R. AI OS v2.0 — Core OS Controller (public/app.js)
 * Handles: Strict Auth (Argon2id/JWT), Anti-Fake Email/Phone, 5-Overall-Trial Gate,
 *          Chat, Vision Upload/Paste, Voice, EQ Morphing, Model Picker, Customizer, Admin & Legal
 */
window.AETHER_OS = (() => {
  'use strict';

  const ALLOWED_EMAIL_DOMAINS = new Set([
    'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com',
    'yahoo.com', 'yahoo.co.in', 'icloud.com', 'proton.me', 'protonmail.com', 'zoho.com'
  ]);

  const MODELS = [
    { id: 'aether-4-argon', title: 'Aether 4 Argon', cat: 'Aether', badge: 'Flagship', desc: 'Balanced flagship model powered by Gemini & Groq LPU with live web grounding.' },
    { id: 'aether-4-xenon-lpu', title: 'Aether 4 Xenon LPU', cat: 'Aether', badge: 'Fast', desc: 'Ultra-low-latency inference stream for instant answers and voice.' },
    { id: 'aether-4-carbon', title: 'Aether 4 Carbon', cat: 'Aether', badge: 'Pro', pro: true, desc: 'Deep frontier reasoning for long-horizon coding, proofs & architecture.' },
    { id: 'aether-4-krypton-math', title: 'Aether 4 Krypton Math', cat: 'Aether', badge: 'Olympiad', pro: true, desc: 'Step-by-step Olympiad mathematics and formal physics derivation specialist.' },
    { id: 'aether-4-vision-reader', title: 'Aether 4 Omni-Vision', cat: 'Vision', badge: 'Vision', desc: 'Reads uploaded homework photos, handwritten math, diagrams & screenshots.' },
    { id: 'aether-3.8-flash-tts', title: 'Aether Flash Voice', cat: 'Audio', badge: 'Audio', desc: 'Expressive dual-speaker screenplay & voice-oriented synthesis.' },
    { id: 'aether-3.5-live-translate', title: 'Aether Live Translate', cat: 'Live', badge: 'Bilingual', desc: 'Simultaneous English, Hindi/Hinglish & International translation mode.' },
    { id: 'deep-research-max', title: 'Deep Research Max', cat: 'Agents', badge: 'Research', pro: true, desc: 'Exhaustive multi-source web synthesis with structured citations.' }
  ];

  const EQ_THEMES = {
    calm:       { label: '🌿 Calm',       accent: '#38bdf8', bg: '#070a10', surface: '#0e131d', rate: 1.02, pitch: 1.0 },
    angry:      { label: '🔥 De-Escalate',accent: '#f43f5e', bg: '#120609', surface: '#1b0b10', rate: 0.95, pitch: 0.92 },
    sad:        { label: '💜 Empathy',    accent: '#c084fc', bg: '#0b0714', surface: '#140e24', rate: 0.92, pitch: 0.95 },
    excited:    { label: '⚡ Joyful',     accent: '#fde047', bg: '#0c0b05', surface: '#17150a', rate: 1.10, pitch: 1.06 },
    anxious:    { label: '🌊 Relax',      accent: '#34d399', bg: '#04100d', surface: '#091a15', rate: 0.94, pitch: 0.96 },
    analytical: { label: '🔮 Deep Flow',  accent: '#818cf8', bg: '#070814', surface: '#0e1024', rate: 1.04, pitch: 0.98 }
  };

  const state = {
    user: 'Guest',
    callName: 'Guest',
    isGuest: true,
    isVerifiedBoss: false,
    isPro: false,
    authMode: 'login',
    themeMode: localStorage.getItem('aether_v2_theme') || 'dark',
    selectedModel: MODELS[0],
    eqKey: 'calm',
    attachedImage: null,
    isSending: false,
    voiceRec: null,
    focusSec: 1500,
    focusTimer: null,
    pendingProCb: null
  };

  /* ---------------- 1. UTILITIES & CRYPTOGRAPHY ---------------- */
  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function getTimeGreeting() {
    const h = new Date().getHours();
    if (h >= 4 && h < 12) return 'Good morning';
    if (h >= 12 && h < 17) return 'Good afternoon';
    if (h >= 17 && h < 22) return 'Good evening';
    return 'Welcome to your late night session';
  }

  function getDisplayName() {
    if (state.isVerifiedBoss) return 'Boss Akshaj';
    if (state.isGuest) return 'Guest';
    return (state.callName || state.user || 'Operator').replace(/\bboss\b/gi, '').trim() || 'Operator';
  }

  function toast(msg, color = '#38bdf8') {
    const stack = $('toastStack');
    if (!stack) return;
    while (stack.children.length >= 3) stack.firstElementChild.remove();
    const el = document.createElement('div');
    el.className = 'toast-item';
    el.style.borderColor = color;
    el.style.borderLeftColor = color;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  // AES-256-GCM + PBKDF2-SHA512 (310,000 Iterations) for Personal Vault
  async function deriveAesKey(passphrase) {
    const enc = new TextEncoder();
    const mat = await crypto.subtle.importKey('raw', enc.encode(passphrase || 'AETHER_KEY'), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: enc.encode('AETHER_V2_GCM_SALT'), iterations: 310000, hash: 'SHA-512' },
      mat, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
  }

  async function aesEncrypt(plain, pass) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveAesKey(pass);
    const buf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plain));
    const hex = (b) => Array.from(new Uint8Array(b)).map(x => x.toString(16).padStart(2, '0')).join('');
    return `AES256GCM::${hex(iv)}::${hex(buf)}`;
  }

  async function aesDecrypt(cipherStr, pass) {
    if (!cipherStr.startsWith('AES256GCM::')) return cipherStr;
    const [, ivHex, dataHex] = cipherStr.split('::');
    const toBytes = (h) => new Uint8Array(h.match(/.{2}/g).map(b => parseInt(b, 16)));
    const key = await deriveAesKey(pass);
    const buf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: toBytes(ivHex) }, key, toBytes(dataHex));
    return new TextDecoder().decode(buf);
  }

  /* ---------------- 2. THEME & EQ MORPHING ---------------- */
  function setTheme(mode) {
    state.themeMode = mode === 'light' ? 'light' : 'dark';
    localStorage.setItem('aether_v2_theme', state.themeMode);
    document.body.classList.toggle('light-mode', state.themeMode === 'light');
    document.querySelectorAll('.seg-btn').forEach(b => b.classList.toggle('active', b.dataset.theme === state.themeMode));
    const ico = $('topThemeIcon');
    if (ico) ico.textContent = state.themeMode === 'light' ? '🌙' : '☀️';
    applyDynamicEqCss();
  }

  function toggleTheme() { setTheme(state.themeMode === 'light' ? 'dark' : 'light'); }

  function applyDynamicEqCss() {
    const styleEl = $('aetherDynamicTheme');
    if (!styleEl) return;
    const eqOn = $('rsEqMorph')?.checked !== false;
    const th = EQ_THEMES[state.eqKey] || EQ_THEMES.calm;
    const pill = $('eqStatusPill');
    if (pill) {
      pill.textContent = th.label;
      pill.style.borderColor = th.accent;
      pill.style.color = th.accent;
    }
    if (!eqOn || state.themeMode === 'light') {
      styleEl.textContent = '';
      return;
    }
    styleEl.textContent = `:root { --accent: ${th.accent}; --bg: ${th.bg}; --surface: ${th.surface}; }`;
  }

  function detectEmotion(text) {
    const t = String(text || '');
    const l = t.toLowerCase();
    let k = 'calm';
    if (/\b(angry|frustrated|mad|hate|broken|wtf|gussa|khrab)\b/i.test(l) || (t.length > 6 && t === t.toUpperCase() && /[A-Z]/.test(t))) k = 'angry';
    else if (/\b(sad|tired|lonely|udaas|thak)\b/i.test(l)) k = 'sad';
    else if (/\b(nervous|anxious|exam|stress|worried|tension)\b/i.test(l)) k = 'anxious';
    else if (/\b(awesome|happy|great|won|yay|shandaar|mast)\b/i.test(l) || (t.match(/!/g) || []).length >= 2) k = 'excited';
    else if (/\b(code|python|algorithm|calculus|circuit|quantum|integral|sql)\b/i.test(l)) k = 'analytical';
    state.eqKey = k;
    applyDynamicEqCss();
  }

  function cycleEqPreview() {
    const keys = Object.keys(EQ_THEMES);
    state.eqKey = keys[(keys.indexOf(state.eqKey) + 1) % keys.length];
    applyDynamicEqCss();
    toast(`EQ Theme Preview: ${EQ_THEMES[state.eqKey].label}`, EQ_THEMES[state.eqKey].accent);
  }

  /* ---------------- 3. STRICT AUTH & 5-OVERALL-TRIAL GATE ---------------- */
  function validateContact(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (!s) return { ok: false, msg: 'Please enter your details first.' };
    if (s.includes('@')) {
      const [loc, dom] = s.split('@');
      const edu = /\.(ac\.in|edu\.in|gov\.in|edu|org\.in)$/i.test(dom || '');
      if (!ALLOWED_EMAIL_DOMAINS.has(dom) && !edu) return { ok: false, msg: `Unrecognized email domain "@${dom}". Use Gmail, Outlook, Yahoo, iCloud, or .edu/.ac.in.` };
      if (!loc || loc.length < 3 || /^\d{5,}[a-z]+/.test(loc) || !/[aeiouy]/i.test(loc) || /[bcdfghjklmnpqrstvwxz]{5,}/i.test(loc)) {
        return { ok: false, msg: 'Please enter a genuine, readable email address.' };
      }
      return { ok: true };
    }
    const digits = s.replace(/[\s\-+]/g, '').replace(/^91(?=\d{10}$)/, '');
    if (!/^[6-9]\d{9}$/.test(digits)) return { ok: false, msg: 'Enter a valid 10-digit mobile number starting with 6–9 (or a valid email).' };
    if (['9876543210', '6789012345', '7890123456', '8901234567'].includes(digits) || /(\d)\1{4,}/.test(digits) || new Set(digits).size < 4) {
      return { ok: false, msg: 'Sequential or repeated fake mobile numbers are not allowed.' };
    }
    return { ok: true };
  }

  function switchAuthTab(mode) {
    state.authMode = mode === 'signup' ? 'signup' : 'login';
    const isSig = state.authMode === 'signup';
    $('tabLogin').classList.toggle('active', !isSig);
    $('tabSignup').classList.toggle('active', isSig);
    $('authContact').classList.toggle('hidden', !isSig);
    $('authCallName').classList.toggle('hidden', !isSig);
    $('authSubmitBtn').textContent = isSig ? 'CREATE ACCOUNT' : 'LOGIN TO WORKSPACE';
  }

  async function submitAuth() {
    const u = ($('authUser').value || '').trim();
    const p = ($('authPass').value || '').trim();
    const c = ($('authContact').value || '').trim();
    const n = ($('authCallName').value || '').trim();

    if (state.authMode === 'signup') {
      if (!u || !c || !n || !p) return toast('Please enter your details first.', '#f43f5e');
      const chk = validateContact(c);
      if (!chk.ok) return toast(chk.msg, '#f43f5e');
    } else {
      if (!u || !p) return toast('Please enter your username and password.', '#f43f5e');
    }

    try {
      const r = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ username: u, callName: n, contact: c, password: p, mode: state.authMode })
      });
      const d = await r.json();
      if (!r.ok || !d.success) return toast(d.error || 'Authentication failed.', '#f43f5e');

      state.user = d.session.username;
      state.callName = d.session.callName;
      state.isGuest = false;
      state.isPro = Boolean(d.session.isPro);
      state.isVerifiedBoss = Boolean(d.session.isVerifiedBoss);
      enterWorkspace();
      toast(`${getTimeGreeting()}, ${getDisplayName()}!`, '#10b981');
    } catch (e) {
      toast('Server connection error. Please wait a moment.', '#f43f5e');
    }
  }

  function enterGuest() {
    state.user = 'Guest';
    state.callName = 'Guest';
    state.isGuest = true;
    state.isPro = false;
    state.isVerifiedBoss = false;
    enterWorkspace();
  }

  function enterWorkspace() {
    $('authScreen').classList.add('hidden');
    $('osShell').classList.remove('hidden');
    updateStatusBadges();
    newChat();
    $('promptInput')?.focus();
  }

  function logoutToGate() {
    fetch('/api/auth/logout', { method: 'POST', credentials: 'include' }).catch(() => {});
    state.user = 'Guest'; state.callName = 'Guest'; state.isGuest = true; state.isPro = false; state.isVerifiedBoss = false;
    $('osShell').classList.add('hidden');
    $('authScreen').classList.remove('hidden');
    switchAuthTab('login');
  }

  // 5 Overall Verified Pro Trials (Zero Pro Access in Guest Mode)
  function getTrialsLeft() {
    if (state.isGuest) return 0;
    const ledger = JSON.parse(localStorage.getItem('aether_v2_trials') || '{}');
    const used = Math.max(ledger['u_' + state.user] || 0, ledger['device'] || 0);
    return Math.max(0, 5 - used);
  }

  function consumeOneTrial() {
    const ledger = JSON.parse(localStorage.getItem('aether_v2_trials') || '{}');
    const used = Math.max(ledger['u_' + state.user] || 0, ledger['device'] || 0) + 1;
    ledger['u_' + state.user] = used;
    ledger['device'] = used;
    localStorage.setItem('aether_v2_trials', JSON.stringify(ledger));
    updateStatusBadges();
    return Math.max(0, 5 - used);
  }

  function updateStatusBadges() {
    const pill = $('userStatusPill');
    const sb = $('sidebarUserLabel');
    if (state.isVerifiedBoss) {
      if (pill) pill.textContent = '👑 BOSS AKSHAJ';
      if (sb) sb.textContent = 'Verified Architect: Boss Akshaj';
    } else if (state.isPro) {
      if (pill) pill.textContent = '💎 PRO ACTIVE';
      if (sb) sb.textContent = `PRO: ${getDisplayName()}`;
    } else if (state.isGuest) {
      if (pill) pill.textContent = 'GUEST';
      if (sb) sb.textContent = 'Guest Mode (Standard Chat)';
    } else {
      const left = getTrialsLeft();
      if (pill) pill.textContent = `🎁 ${left}/5 TRIALS LEFT`;
      if (sb) sb.textContent = `${getDisplayName()} (${left}/5 Trials)`;
    }
  }

  function requirePro(cb) {
    if (state.isPro || state.isVerifiedBoss) return cb();
    if (state.isGuest) {
      state.pendingProCb = cb;
      openProModal('Guest Mode supports Standard Chat only. Please Sign Up with your Email or Phone to unlock your 5 Free PRO Trials.');
      return;
    }
    if (getTrialsLeft() > 0) {
      const rem = consumeOneTrial();
      toast(`🎁 Used 1 PRO Trial (${rem}/5 overall trials remaining).`, '#10b981');
      return cb();
    }
    state.pendingProCb = cb;
    openProModal('All 5 overall Free PRO Trials used. Upgrade to A.E.T.H.E.R. PRO or redeem a VIP Coupon to continue.');
  }

  /* ---------------- 4. CHAT, VISION, VOICE & STUDIO ROUTER ---------------- */
  function newChat() {
    const box = $('chatMessages');
    if (!box) return;
    box.innerHTML = '';
    appendMessage('A.E.T.H.E.R.', `${getTimeGreeting()}, ${getDisplayName()}! How can I help you today?`, false);
  }

  function appendMessage(sender, text, isUser, id = '', imgUrl = '') {
    const box = $('chatMessages');
    if (!box) return;
    const card = document.createElement('div');
    if (id) card.id = id;
    card.className = `msg ${isUser ? 'user' : 'ai'}`;
    const time = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    card.innerHTML = `
      <div class="msg-head"><b>${esc(sender)}</b><span>${time}</span></div>
      ${imgUrl ? `<img src="${imgUrl}" style="max-width:240px;max-height:170px;border-radius:8px;margin-bottom:8px;display:block;border:1px solid var(--accent);" />` : ''}
      <div class="msg-body"></div>
    `;
    card.querySelector('.msg-body').textContent = text;
    box.appendChild(card);
    box.scrollTop = box.scrollHeight;
  }

  function updateMessage(id, text) {
    const card = $(id);
    if (!card) return;
    const body = card.querySelector('.msg-body');
    let html = esc(text)
      .replace(/```([a-z0-9+-]*)\n([\s\S]*?)```/gi, (_, l, c) => `<pre>${c}</pre>`)
      .replace(/`([^`]+)`/g, '<code style="background:var(--surface-2);color:var(--accent);padding:1px 5px;border-radius:4px;">$1</code>')
      .replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>');
    body.innerHTML = html;

    if (!card.querySelector('.msg-actions')) {
      const bar = document.createElement('div');
      bar.className = 'msg-actions';
      bar.innerHTML = `
        <button class="pill-btn xs" onclick="navigator.clipboard.writeText(document.getElementById('${id}').querySelector('.msg-body').textContent); this.textContent='✓ Copied'">📋 Copy</button>
        <button class="pill-btn xs" onclick="AETHER_OS.speak(document.getElementById('${id}').querySelector('.msg-body').textContent)">🔊 Speak</button>
        <button class="pill-btn xs" onclick="AETHER_OS.sendMessage('Simplify this clearly: ' + document.getElementById('${id}').querySelector('.msg-body').textContent.slice(0,220))">🧠 Simplify</button>
      `;
      card.appendChild(bar);
    }
    const box = $('chatMessages');
    if (box) box.scrollTop = box.scrollHeight;
  }

  function handleFilePick(file) {
    if (!file) return;
    if (file.type.startsWith('image/')) {
      const r = new FileReader();
      r.onload = () => {
        state.attachedImage = { name: file.name || 'image.png', type: file.type, dataUrl: r.result };
        $('chatImgThumb').src = r.result;
        $('chatImgName').textContent = `🖼️ ${state.attachedImage.name}`;
        $('chatImgStrip').classList.remove('hidden');
      };
      r.readAsDataURL(file);
    } else {
      const r = new FileReader();
      r.onload = () => sendMessage(`Analyze this file (${file.name}):\n\n${String(r.result).slice(0, 2000)}`);
      r.readAsText(file);
    }
  }

  function clearAttachedImage() {
    state.attachedImage = null;
    $('chatImgStrip').classList.add('hidden');
  }

  async function sendMessage(customText) {
    if (state.isSending) return;
    const inp = $('promptInput');
    const raw = (customText !== undefined ? String(customText) : (inp ? inp.value : '')).trim();
    const img = state.attachedImage;
    if (!raw && !img) return;
    if (inp && customText === undefined) inp.value = '';
    clearAttachedImage();

    // Instant Arithmetic Evaluator
    if (!img) {
      const mClean = raw.toLowerCase().replace(/^(?:calculate|solve|what\s+is)\s+/i, '').replace(/[?!]+$/g, '').trim();
      if (/^[0-9+\-*/().\s^%]+$/.test(mClean) && /[+\-*/^%]/.test(mClean)) {
        try {
          const val = Function('"use strict"; return (' + mClean.replace(/\^/g, '**') + ')')();
          if (typeof val === 'number' && isFinite(val)) {
            appendMessage(`YOU (${getDisplayName().toUpperCase()})`, raw, true);
            const mid = 'm-' + Date.now();
            appendMessage('A.E.T.H.E.R.', `${mClean} = **${val.toLocaleString('en-IN')}**`, false, mid);
            updateMessage(mid, `${mClean} = **${val.toLocaleString('en-IN')}**`);
            return;
          }
        } catch (_) {}
      }
    }

    openStudio('chat');
    detectEmotion(raw);
    const question = raw || 'Analyze this attached image in detail.';
    const isPinCandidate = /^\d{8,14}$/.test(raw) && !img;

    if (!isPinCandidate) {
      appendMessage(`YOU (${getDisplayName().toUpperCase()})`, question, true, '', img ? img.dataUrl : '');
    }

    state.isSending = true;
    const msgId = 'm-' + Date.now();
    if (!isPinCandidate) appendMessage(state.selectedModel.title, '⏳ Synthesizing...', false, msgId);

    try {
      const sysExtra = ($('rsSysPrompt')?.value || '').trim();
      const langMode = $('rsLangMode')?.value || 'Auto (English, Hindi & Hinglish)';
      const payload = {
        message: question,
        prompt: `${sysExtra ? `[System: ${sysExtra}]\n` : ''}${EQ_THEMES[state.eqKey].label}: ${question}`,
        brain: state.selectedModel.title,
        lang: langMode,
        callName: getDisplayName(),
        imageBase64: img ? (img.dataUrl.split(',')[1] || '') : '',
        imageMimeType: img ? img.type : ''
      };

      const res = await fetch('/api/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify(payload)
      });
      const data = await res.json();

      if (data.isAdminPin) {
        $(msgId)?.remove();
        state.isVerifiedBoss = true;
        state.isPro = true;
        state.isGuest = false;
        updateStatusBadges();
        openAdminConsole();
        speak('Architect PIN verified. Welcome back, Boss Akshaj.');
        return;
      }

      const reply = data.reply || 'Unable to reach AI cluster right now.';
      updateMessage(msgId, reply);
      speak(reply);
    } catch (err) {
      updateMessage(msgId, '⚠️ Connection error. Please check your internet or try again.');
    } finally {
      state.isSending = false;
    }
  }

  function speak(txt) {
    if ($('rsVoiceTts')?.checked === false || !('speechSynthesis' in window) || !txt) return;
    window.speechSynthesis.cancel();
    const spoken = String(txt).replace(/A\.E\.T\.H\.E\.R\.?/gi, 'Aether').replace(/\bAETHER\b/g, 'Aether').replace(/[*#`<>]/g, ' ');
    const u = new SpeechSynthesisUtterance(spoken.slice(0, 600));
    const th = EQ_THEMES[state.eqKey] || EQ_THEMES.calm;
    u.lang = 'en-IN';
    u.rate = th.rate;
    u.pitch = th.pitch;
    window.speechSynthesis.speak(u);
  }

  function toggleVoice() {
    const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SR) return toast('Voice requires Chrome, Edge, or Safari.', '#f59e0b');
    if (state.voiceRec) { try { state.voiceRec.stop(); } catch (_) {} state.voiceRec = null; return; }
    state.voiceRec = new SR();
    state.voiceRec.lang = 'en-IN';
    $('voiceMicBtn').style.color = '#f43f5e';
    state.voiceRec.onresult = (e) => {
      const txt = e.results[0][0].transcript.trim();
      if (/\b(stop|quiet|ruk jao|bas)\b/i.test(txt)) { window.speechSynthesis.cancel(); return; }
      $('promptInput').value = txt;
      sendMessage(txt);
    };
    state.voiceRec.onend = () => { $('voiceMicBtn').style.color = ''; state.voiceRec = null; };
    state.voiceRec.start();
  }

  /* ---------------- 5. STUDIO SWITCHER, DRAWERS & MODALS ---------------- */
  function toggleLeftDrawer(force) {
    const el = $('leftDrawer');
    if (el) el.classList.toggle('closed', force === false ? true : undefined);
  }
  function toggleRightDrawer(force) {
    const el = $('rightDrawer');
    if (el) el.classList.toggle('closed', force === false ? true : undefined);
  }

  function openStudio(wsId) {
    if (window.STUDIO_ENGINE && typeof window.STUDIO_ENGINE.stopAllLoops === 'function') {
      window.STUDIO_ENGINE.stopAllLoops();
    }
    document.querySelectorAll('.nav-link').forEach(b => b.classList.toggle('active', b.dataset.ws === wsId));
    if (window.innerWidth <= 1024) toggleLeftDrawer(false);

    if (wsId === 'chat') {
      $('studioView').classList.add('hidden');
      $('chatView').classList.remove('hidden');
      $('activeTitleText').textContent = 'A.E.T.H.E.R. Workspace';
      return;
    }

    const proStudios = new Set(['ide', 'forge', 'circuit', 'dna', 'periodic', 'solar', 'piano', 'chess', 'arhand']);
    const mount = () => {
      $('chatView').classList.add('hidden');
      $('studioView').classList.remove('hidden');
      if (window.STUDIO_ENGINE) window.STUDIO_ENGINE.mount(wsId);
    };

    if (proStudios.has(wsId)) requirePro(mount);
    else mount();
  }

  function openModal(html) {
    $('universalModalBox').innerHTML = html;
    $('universalModal').classList.remove('hidden');
  }
  function closeModal() { $('universalModal').classList.add('hidden'); }

  function openModelPicker() {
    openModal(`
      <div class="row-between" style="margin-bottom:12px;">
        <h3 style="color:var(--accent);">🤖 Select A.E.T.H.E.R. Model</h3>
        <button class="icon-btn" onclick="AETHER_OS.closeModal()">✕</button>
      </div>
      <div style="display:grid; gap:10px;">
        ${MODELS.map(m => `
          <div class="settings-card clickable" style="${state.selectedModel.id===m.id?'border-color:var(--accent);':''}" onclick="AETHER_OS.selectModel('${m.id}')">
            <div class="row-between">
              <b>${m.title} <small class="mono-sub">(${m.id})</small></b>
              <span class="tag-pill">${m.badge}</span>
            </div>
            <p class="muted-xs">${m.desc}</p>
          </div>
        `).join('')}
      </div>
    `);
  }

  function selectModel(id) {
    const m = MODELS.find(x => x.id === id);
    if (!m) return;
    const apply = () => {
      state.selectedModel = m;
      $('rsModelTitle').textContent = m.title;
      $('rsModelId').textContent = m.id;
      $('rsModelDesc').textContent = m.desc;
      closeModal();
      toast(`Switched to ${m.title}`, '#38bdf8');
    };
    if (m.pro) requirePro(apply);
    else apply();
  }

  function openProModal(notice = '') {
    openModal(`
      <div class="row-between" style="margin-bottom:10px;">
        <h3 style="color:var(--accent);">💎 A.E.T.H.E.R. PRO Membership</h3>
        <button class="icon-btn" onclick="AETHER_OS.closeModal()">✕</button>
      </div>
      ${notice ? `<div style="padding:10px;border:1px solid var(--warn);background:rgba(245,158,11,0.1);border-radius:8px;color:var(--warn);font-size:12.5px;margin-bottom:14px;">${esc(notice)}</div>` : ''}
      <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:10px; margin-bottom:14px;">
        <div class="settings-card" style="text-align:center;"><b>Monthly</b><div style="font-size:22px;font-weight:900;color:var(--accent);">₹299 / mo</div><div class="muted-xs">$19 / month</div></div>
        <div class="settings-card" style="text-align:center; border-color:#a855f7;"><b>Quarterly (3 Mo)</b><div style="font-size:22px;font-weight:900;color:#c084fc;">₹1,100 / qtr</div><div class="muted-xs">$70 / quarter</div></div>
        <div class="settings-card" style="text-align:center; border-color:var(--accent-2);"><b>Annual (Best)</b><div style="font-size:22px;font-weight:900;color:var(--accent-2);">₹3,500 / yr</div><div class="muted-xs">$180 / year</div></div>
      </div>
      <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(240px, 1fr)); gap:10px;">
        <div class="settings-card">
          <b style="font-size:12px;">💳 Submit 12-Digit UPI UTR</b>
          <input id="proUtrInp" class="field sm" placeholder="12-Digit UTR..." />
          <button class="btn-primary sm" onclick="AETHER_OS.verifyVipOrUtr('utr')">SUBMIT FOR VERIFICATION</button>
        </div>
        <div class="settings-card">
          <b style="font-size:12px; color:var(--accent-2);">🎁 Redeem Architect VIP Coupon</b>
          <input id="proVipInp" type="password" class="field sm" placeholder="Enter VIP Coupon..." />
          <button class="btn-primary sm" style="background:var(--accent-2);" onclick="AETHER_OS.verifyVipOrUtr('coupon')">UNLOCK VIP ACCESS</button>
        </div>
      </div>
    `);
  }

  async function verifyVipOrUtr(type) {
    const body = type === 'coupon' ? { coupon: $('proVipInp')?.value } : { utr: $('proUtrInp')?.value };
    try {
      const r = await fetch('/api/verify-vip', { method: 'POST', headers: { 'Content-Type': 'application/json' }, credentials: 'include', body: JSON.stringify(body) });
      const d = await r.json();
      if (r.ok && d.valid) {
        state.isPro = true;
        updateStatusBadges();
        closeModal();
        toast('👑 PRO Access Unlocked!', '#10b981');
        if (state.pendingProCb) { const cb = state.pendingProCb; state.pendingProCb = null; cb(); }
      } else if (r.status === 202 || d.pending) {
        toast('⏳ ' + d.message, '#f59e0b');
      } else {
        toast('❌ ' + (d.error || 'Verification failed'), '#f43f5e');
      }
    } catch (_) { toast('Server error.', '#f43f5e'); }
  }

  function openCustomizer() {
    openModal(`
      <div class="row-between" style="margin-bottom:12px;">
        <h3 style="color:var(--accent);">🎨 UI &amp; Theme Customizer</h3>
        <button class="icon-btn" onclick="AETHER_OS.closeModal()">✕</button>
      </div>
      <div style="display:grid; gap:12px;">
        <div class="row-between"><span>Appearance Mode</span><div class="theme-seg"><button class="seg-btn ${state.themeMode==='dark'?'active':''}" onclick="AETHER_OS.setTheme('dark');AETHER_OS.openCustomizer()">🌙 Dark</button><button class="seg-btn ${state.themeMode==='light'?'active':''}" onclick="AETHER_OS.setTheme('light');AETHER_OS.openCustomizer()">☀️ Light</button></div></div>
        <div class="row-between"><span>Custom Accent Color</span><input type="color" value="#38bdf8" oninput="document.documentElement.style.setProperty('--accent', this.value)" /></div>
        <div class="row-between"><span>Corner Radius (0–24px)</span><input type="range" min="0" max="24" value="10" oninput="document.documentElement.style.setProperty('--radius', this.value+'px')" /></div>
      </div>
    `);
  }

  function openLegal(type) {
    const isTerms = type === 'terms';
    openModal(`
      <div class="row-between" style="margin-bottom:12px;">
        <h3 style="color:var(--accent);">${isTerms ? '📜 Terms & Conditions Charter' : '🔒 Global Privacy Policy'}</h3>
        <button class="icon-btn" onclick="AETHER_OS.closeModal()">✕</button>
      </div>
      <div style="font-size:13px; line-height:1.75; color:var(--muted); display:grid; gap:10px;">
        ${isTerms ? `
          <p><b>1. Scope &amp; As-Is Outputs:</b> A.E.T.H.E.R. AI OS is an autonomous study, coding &amp; 3D engineering workspace architected by Akshaj Dixit. AI outputs are probabilistic and should be verified independently for critical tasks.</p>
          <p><b>2. Guest vs. Verified Trials &amp; PRO Plans:</b> Guest Mode includes Standard AI Chat only (0 PRO features). Registered accounts verified with Email/Mobile receive 5 overall Free PRO Trials. Paid tiers are ₹299/mo ($19), ₹1,100/quarter ($70), and ₹3,500/yr ($180).</p>
          <p><b>3. Safe Use &amp; Simulators:</b> 3D Circuits, DNA/CRISPR, and IDE sandboxes are strictly educational simulations. Adult/NSFW/illicit site launches are blocked.</p>
        ` : `
          <p><b>1. Argon2id &amp; AES-256-GCM Security:</b> Passwords are hashed server-side via OWASP-standard Argon2id and stored behind HMAC-SHA256 HttpOnly JWT cookies. Personal Vault notes use client-side PBKDF2-SHA512 + AES-256-GCM encryption.</p>
          <p><b>2. PII Contact Masking:</b> Phone numbers and emails collected during Sign Up are masked in administrative views (showing only last 4 digits or first 4 characters) while trial tracking runs on one-way SHA-512 hashes.</p>
          <p><b>3. Contact &amp; Data Erasure:</b> Official support &amp; privacy dispatch: <b>support.aetheros@gmail.com</b>.</p>
        `}
      </div>
    `);
  }

  async function openAdminConsole() {
    const ov = $('adminModal');
    if (!ov) return;
    ov.classList.remove('hidden');
    ov.innerHTML = `<div style="padding:24px;max-width:960px;margin:0 auto;width:100%;overflow-y:auto;">
      <div class="row-between" style="margin-bottom:16px;border-bottom:1px solid var(--border);padding-bottom:12px;">
        <h2 style="color:var(--accent);">👑 Executive Admin OS (Server JWT Verified)</h2>
        <button class="pill-btn" onclick="document.getElementById('adminModal').classList.add('hidden')">✕ Exit Admin</button>
      </div>
      <div id="adminAuditBody">⏳ Loading encrypted server telemetry...</div>
    </div>`;
    try {
      const r = await fetch('/api/admin/audit', { credentials: 'include' });
      const d = await r.json();
      if (!r.ok) { $('adminAuditBody').textContent = d.error; return; }
      $('adminAuditBody').innerHTML = `
        <div class="metric-row" style="margin-bottom:16px;">
          <div class="metric-box">Hash Engine<b>${esc(d.hashAlgorithm)}</b></div>
          <div class="metric-box">Registered Users<b>${d.users.length}</b></div>
          <div class="metric-box">Web Search (Tavily)<b>${d.providers.tavily ? 'ACTIVE' : 'OFF'}</b></div>
        </div>
        <h4 style="margin-bottom:8px;">Registered Users (PII Masked)</h4>
        <div class="settings-card" style="margin-bottom:16px;">
          ${d.users.map(u => `<div class="mono-sub">• ${esc(u.username)} (${esc(u.callName)}) — ${esc(u.maskedContact)} — ${u.isPro ? 'PRO' : 'Standard'}</div>`).join('') || 'None yet'}
        </div>
        <h4 style="margin-bottom:8px;">Recent Audit Logs</h4>
        <div class="settings-card">
          ${d.logs.slice(0, 30).map(l => `<div class="muted-xs">[${esc(l.time)}] <b>${esc(l.user)}</b>: ${esc(l.query)}</div>`).join('') || 'No logs'}
        </div>
      `;
    } catch (_) {}
  }

  function toggleFocusTimer() {
    if (state.focusTimer) { clearInterval(state.focusTimer); state.focusTimer = null; return; }
    state.focusTimer = setInterval(() => {
      if (state.focusSec > 0) {
        state.focusSec--;
        $('focusBtn').textContent = `${String(Math.floor(state.focusSec / 60)).padStart(2, '0')}:${String(state.focusSec % 60).padStart(2, '0')}`;
      } else {
        clearInterval(state.focusTimer); state.focusTimer = null;
        toast('⏰ 25-Minute Focus Session Complete!', '#10b981');
      }
    }, 1000);
  }

  /* ---------------- 6. BOOT & EVENT BINDINGS ---------------- */
  window.addEventListener('DOMContentLoaded', () => {
    setTheme(state.themeMode);
    $('promptInput')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMessage(); }
    });
    window.addEventListener('paste', (e) => {
      const it = Array.from(e.clipboardData?.items || []).find(x => x.type.startsWith('image/'));
      if (it) handleFilePick(it.getAsFile());
    });
    window.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { closeModal(); $('jarvisOverlay')?.classList.add('hidden'); }
    });
    if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});
  });

  return {
    state, esc, toast, getTimeGreeting, getDisplayName,
    aesEncrypt, aesDecrypt, setTheme, toggleTheme, cycleEqPreview,
    switchAuthTab, submitAuth, enterGuest, logoutToGate, requirePro,
    toggleLeftDrawer, toggleRightDrawer, newChat, openStudio,
    sendMessage, speak, toggleVoice, handleFilePick, clearAttachedImage,
    openModal, closeModal, openModelPicker, selectModel, openProModal, verifyVipOrUtr,
    openCustomizer, openLegal, toggleFocusTimer
  };
})();
