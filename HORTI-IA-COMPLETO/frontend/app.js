(() => {
  'use strict';

  const C = Object.assign({
    BACKEND_URL: '',
    LAT: -5.0892,
    LON: -42.8019,
    TIMEZONE: 'America/Fortaleza',
    STALE_MS: 30000,
    SOIL_ON_PCT: 20,
    SOIL_OFF_PCT: 85,
    VALVE_FLOW_LPM: 4.5,
    BATCH: 125,
    MAX_BLOCKS: 5,
    POINTS: 30,
    PERIOD: 5000,
    WAKE_NOTICE_MS: 4000,
    WAKE_MAX_MS: 90000,
  }, window.HORTI_CONFIG || {});

  // Permite apontar ?backend=http://127.0.0.1:3000 apenas em testes locais (localhost)
  if (location.hostname === '127.0.0.1' || location.hostname === 'localhost') {
    const localOverride = new URLSearchParams(location.search).get('backend');
    if (localOverride && /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(localOverride)) {
      C.BACKEND_URL = localOverride.replace(/\/+$/, '');
    }
  }

  const AUTH_STORAGE_KEY = 'horti.s4';
  const GUARD_STORAGE_KEY = 'horti.g4';
  const DEVICE_STORAGE_KEY = 'horti.d4';
  const AUTH_SALT = 'hortia::v4::';
  const AUTH_DIGEST = 'd6c0b0be3e9677fa83c827bc8e7858be3242d7f95c9d6cdeb909bfc9d0c2ab79';
  const ENVELOPE_KEY = 'H0rt1A#Sec2026!v4';
  const MAX_LOGIN_ATTEMPTS = 8;
  const LOCKOUT_MS = 40 * 60 * 1000;
  const RAIN_REF = { p0: 70, u0: 75, t0: 26, minP: 60, threshold: 100 };

  const $ = (id) => document.getElementById(id);
  const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const fmtTime = (ms) => new Date(ms).toLocaleTimeString('pt-BR');

  /* ---- Animacao suave de numeros e valores na dashboard ---- */
  const animVals = new Map();
  const animRafs = new Map();
  const reducedMotion = () => window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function pulseEl(el) {
    if (!el || reducedMotion()) return;
    el.classList.remove('val-pop');
    void el.offsetWidth;
    el.classList.add('val-pop');
  }

  function animateNum(id, target, render, duration = 480) {
    const el = $(id);
    if (!el) return;
    if (animRafs.has(id)) {
      cancelAnimationFrame(animRafs.get(id));
      animRafs.delete(id);
    }
    if (typeof target !== 'number' || !Number.isFinite(target)) {
      animVals.delete(id);
      render(el, target);
      return;
    }
    const prev = animVals.has(id) ? animVals.get(id) : null;
    if (prev === null || reducedMotion() || Math.abs(target - prev) < 1e-6) {
      animVals.set(id, target);
      render(el, target);
      return;
    }
    pulseEl(el);
    const start = performance.now();
    const delta = target - prev;
    const step = (now) => {
      const p = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      const cur = p >= 1 ? target : prev + delta * eased;
      animVals.set(id, cur);
      render(el, cur);
      if (p < 1) {
        animRafs.set(id, requestAnimationFrame(step));
      } else {
        animRafs.delete(id);
      }
    };
    animRafs.set(id, requestAnimationFrame(step));
  }

  /* ---- Criptografia leve (envelope + armazenamento protegido + SHA-256) ---- */
  const cipher = {
    pack(obj) {
      const bytes = new TextEncoder().encode(JSON.stringify(obj));
      const out = new Uint8Array(bytes.length);
      for (let i = 0; i < bytes.length; i++) {
        out[i] = bytes[i] ^ ENVELOPE_KEY.charCodeAt(i % ENVELOPE_KEY.length);
      }
      let bin = '';
      for (let i = 0; i < out.length; i++) bin += String.fromCharCode(out[i]);
      return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    },
    unpack(str) {
      if (typeof str !== 'string' || !str) return null;
      try {
        const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
        const bin = atob(b64);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) {
          out[i] = bin.charCodeAt(i) ^ ENVELOPE_KEY.charCodeAt(i % ENVELOPE_KEY.length);
        }
        return JSON.parse(new TextDecoder().decode(out));
      } catch {
        return null;
      }
    },
  };

  function sha256Fallback(ascii) {
    const rightRotate = (v, a) => (v >>> a) | (v << (32 - a));
    const maxWord = Math.pow(2, 32);
    const bytes = new TextEncoder().encode(ascii);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    const words = [];
    const bitLen = bin.length * 8;
    const hash = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const k = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    bin += '\x80';
    while ((bin.length % 64) - 56) bin += '\x00';
    for (let i = 0; i < bin.length; i++) words[i >> 2] |= bin.charCodeAt(i) << (((3 - i) % 4) * 8);
    words[words.length] = (bitLen / maxWord) | 0;
    words[words.length] = bitLen | 0;
    for (let j = 0; j < words.length;) {
      const w = words.slice(j, j += 16);
      const old = hash.slice(0);
      for (let i = 0; i < 64; i++) {
        const w15 = w[i - 15], w2 = w[i - 2];
        const a = hash[0], e = hash[4];
        const t1 = hash[7] + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) + ((e & hash[5]) ^ (~e & hash[6])) + k[i] +
          (w[i] = i < 16 ? w[i] : (w[i - 16] + (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) + w[i - 7] + (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) | 0);
        const t2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
        hash.unshift((t1 + t2) | 0);
        hash[4] = (hash[4] + t1) | 0;
        hash.pop();
      }
      for (let i = 0; i < 8; i++) hash[i] = (hash[i] + old[i]) | 0;
    }
    return hash.map((v) => (v >>> 0).toString(16).padStart(8, '0')).join('');
  }

  async function sha256Hex(text) {
    try {
      if (window.crypto && crypto.subtle && typeof crypto.subtle.digest === 'function') {
        const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
        return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
      }
    } catch { /* fallback puro JS */ }
    return sha256Fallback(text);
  }

  const cookieStore = {
    get(name) {
      const m = document.cookie.match(new RegExp('(?:^|; )' + name + '=([^;]*)'));
      return m ? decodeURIComponent(m[1]) : null;
    },
    set(name, val, maxAgeSec) {
      try {
        document.cookie = `${name}=${encodeURIComponent(val)}; max-age=${maxAgeSec}; path=/; SameSite=Lax`;
      } catch { /* sem cookie */ }
    },
    clear(name) {
      try { document.cookie = `${name}=; max-age=0; path=/; SameSite=Lax`; } catch { /* sem cookie */ }
    },
  };

  const store = {
    get(k, d) { try { const v = JSON.parse(localStorage.getItem(k)); return v == null ? d : v; } catch { return d; } },
    set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* sem storage */ } },
  };
  const sess = {
    get() {
      try { return cipher.unpack(sessionStorage.getItem(AUTH_STORAGE_KEY)); } catch { return null; }
    },
    set(v) {
      try { sessionStorage.setItem(AUTH_STORAGE_KEY, cipher.pack(v)); } catch { /* sem storage */ }
    },
    clear() {
      try { sessionStorage.removeItem(AUTH_STORAGE_KEY); } catch { /* sem storage */ }
    },
  };

  function getDeviceId() {
    let id = null;
    try { id = localStorage.getItem(DEVICE_STORAGE_KEY); } catch { /* noop */ }
    if (!id) id = cookieStore.get('horti_d4');
    if (!id || !/^[A-Za-z0-9_-]{8,64}$/.test(id)) {
      const arr = new Uint8Array(12);
      if (window.crypto && crypto.getRandomValues) crypto.getRandomValues(arr);
      else for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 256);
      id = 'dev_' + Array.from(arr).map((b) => b.toString(16).padStart(2, '0')).join('');
    }
    try { localStorage.setItem(DEVICE_STORAGE_KEY, id); } catch { /* noop */ }
    cookieStore.set('horti_d4', id, 365 * 24 * 3600);
    return id;
  }
  const DEVICE_ID = getDeviceId();

  let isDemo = !C.BACKEND_URL || typeof io !== 'function' || new URLSearchParams(location.search).has('demo');
  let session = null;
  let running = false;
  let sock = null;
  let timers = [];

  let raw = [];
  let blocks = [];
  let seq = 0;
  const ENERGY_DISTRIBUTORS = {
    equatorial_pi: { name: 'Equatorial PI', baseKwh: 0.85, taxRate: 0.265 },
    equatorial_ma: { name: 'Equatorial MA', baseKwh: 0.82, taxRate: 0.260 },
    equatorial_pa: { name: 'Equatorial PA', baseKwh: 0.94, taxRate: 0.240 },
    enel_ce: { name: 'Enel CE', baseKwh: 0.81, taxRate: 0.250 },
    enel_sp: { name: 'Enel SP', baseKwh: 0.68, taxRate: 0.230 },
    enel_rj: { name: 'Enel RJ', baseKwh: 0.89, taxRate: 0.270 },
    coelba_ba: { name: 'Neoenergia Coelba', baseKwh: 0.83, taxRate: 0.250 },
    cemig_mg: { name: 'Cemig MG', baseKwh: 0.79, taxRate: 0.230 },
  };
  const TARIFF_FLAGS = {
    red2: { label: 'VERMELHA P2', addKwh: 0.07877, pillClass: 'pill bad' },
    red1: { label: 'VERMELHA P1', addKwh: 0.04463, pillClass: 'pill bad' },
    yellow: { label: 'AMARELA', addKwh: 0.01885, pillClass: 'pill warn' },
    green: { label: 'VERDE', addKwh: 0.0, pillClass: 'pill ok' },
  };

  const WATER_COMPANIES = {
    aguas_teresina: { name: 'Águas de Teresina', pill: 'ÁGUAS DE TERESINA', m3Rate: 6.15, sewageRate: 0.80, interestRate: 0.03 },
    cagece_ce: { name: 'Cagece (CE)', pill: 'CAGECE CE', m3Rate: 5.85, sewageRate: 0.80, interestRate: 0.03 },
    caema_ma: { name: 'Caema (MA)', pill: 'CAEMA MA', m3Rate: 5.60, sewageRate: 0.75, interestRate: 0.03 },
    sabesp_sp: { name: 'Sabesp (SP)', pill: 'SABESP SP', m3Rate: 5.40, sewageRate: 0.80, interestRate: 0.03 },
    embasa_ba: { name: 'Embasa (BA)', pill: 'EMBASA BA', m3Rate: 6.05, sewageRate: 0.80, interestRate: 0.03 },
    copasa_mg: { name: 'Copasa (MG)', pill: 'COPASA MG', m3Rate: 5.90, sewageRate: 0.74, interestRate: 0.03 },
    compesa_pe: { name: 'Compesa (PE)', pill: 'COMPESA PE', m3Rate: 6.25, sewageRate: 0.80, interestRate: 0.03 },
    cosanpa_pa: { name: 'Cosanpa (PA)', pill: 'COSANPA PA', m3Rate: 5.70, sewageRate: 0.70, interestRate: 0.03 },
  };

  let energyDays = {};
  let waterDays = {};
  let lastUsedKwhSample = null;
  let lastWaterMlSample = null;
  let lastMonthlyKwh = 0;
  let lastMonthlyWaterL = 0;
  let selectedDist = 'equatorial_pi';
  let selectedFlag = 'red2';
  let selectedWaterComp = 'aguas_teresina';
  let selectedWaterTaxMode = 'full';

  let rainProb = null;
  let rainAt = 0;
  let openMeteo = { temp: null, hum: null, rain: null, rainMm: null, rainNowMm: null, intensity: null, wind: null, at: 0 };
  let air = { temp: null, hum: null, fault: false };
  let mode = 'AI';
  let pumpOn = false;
  let solarMode = 'AI';
  let solarAngle = 90;
  let soilOn = C.SOIL_ON_PCT;
  let soilOff = C.SOIL_OFF_PCT;
  let lastSoilPct = null;
  let lastStatusCtx = null;
  let draggingTick = null;
  let lastRx = 0;
  let lastSnapshotAt = 0;
  let hasConnectedOnce = false;
  let isFrozen = false;
  let soilBad = 0;

  let activeTab = 'overview';
  let activeDeviceId = 'esp32-001';
  let deviceConfigs = {
    'esp32-001': { name: 'Canteiro 01 · Principal', crop: 'Alface / Folhosas', soilOn: 20, soilOff: 85 },
    'esp32-002': { name: 'Canteiro 02', crop: 'Tomate / Pimentão', soilOn: 30, soilOff: 75 },
    'esp32-003': { name: 'Canteiro 03', crop: 'Coentro / Cheiro-verde', soilOn: 35, soilOff: 80 },
  };
  let devicesMap = {};
  let regionalSummary = null;
  let deletedDevices = [];

  const sim = {
    soil: 44,
    airTemp: 28.5,
    airHum: 64,
    rain: 25,
    on: false,
    ml: 0,
    cycleMl: 0,
    angle: 90,
    sunDir: 1,
    rainBurst: false,
    producedKwh: 0.048,
    pumpKwh: 0.011,
    storedKwh: 0.054,
    usedKwh: 0.024,
  };

  function prefixKey(name) {
    return (isDemo ? 'horti.demo.' : 'horti.') + name;
  }

  function loadHistory() {
    raw = store.get(prefixKey('raw'), []);
    blocks = store.get(prefixKey('blocks'), []);
    seq = store.get(prefixKey('seq'), 0);
    energyDays = store.get(prefixKey('energyDays'), {});
    waterDays = store.get(prefixKey('waterDays'), {});
    const savedDeleted = store.get(prefixKey('deletedDevices'), []);
    deletedDevices = Array.isArray(savedDeleted) ? savedDeleted.filter((x) => x && x !== 'esp32-001') : [];
    deletedDevices.forEach((id) => {
      delete deviceConfigs[id];
      delete devicesMap[id];
    });
    lastUsedKwhSample = null;
    lastWaterMlSample = null;
    const savedTariff = store.get(prefixKey('tariff'), null);
    if (savedTariff && ENERGY_DISTRIBUTORS[savedTariff.dist]) selectedDist = savedTariff.dist;
    if (savedTariff && TARIFF_FLAGS[savedTariff.flag]) selectedFlag = savedTariff.flag;
    if (savedTariff && WATER_COMPANIES[savedTariff.waterComp]) selectedWaterComp = savedTariff.waterComp;
    if (savedTariff && (savedTariff.waterTaxMode === 'full' || savedTariff.waterTaxMode === 'water_only')) {
      selectedWaterTaxMode = savedTariff.waterTaxMode;
    }
    if ($('energyDist')) $('energyDist').value = selectedDist;
    if ($('energyFlag')) $('energyFlag').value = selectedFlag;
    if ($('waterComp')) $('waterComp').value = selectedWaterComp;
    if ($('waterTaxMode')) $('waterTaxMode').value = selectedWaterTaxMode;
    const savedLim = store.get(prefixKey('limits'), null);
    if (savedLim && Number.isFinite(savedLim.on) && Number.isFinite(savedLim.off) && savedLim.off - savedLim.on >= 10) {
      soilOn = Math.max(5, Math.min(85, Math.round(savedLim.on)));
      soilOff = Math.max(soilOn + 10, Math.min(95, Math.round(savedLim.off)));
    } else {
      soilOn = C.SOIL_ON_PCT;
      soilOff = C.SOIL_OFF_PCT;
    }
  }

  function paintSoilLimits() {
    $('tickOn').style.left = `${soilOn}%`;
    $('tickOff').style.left = `${soilOff}%`;
    $('tickOn').setAttribute('aria-valuenow', String(soilOn));
    $('tickOff').setAttribute('aria-valuenow', String(soilOff));
    $('tickOn').title = `Arraste para ajustar quando liga (${soilOn}%)`;
    $('tickOff').title = `Arraste para ajustar quando desliga (${soilOff}%)`;

    $('soilBand').style.left = `${soilOn}%`;
    $('soilBand').style.width = `${Math.max(0, soilOff - soilOn)}%`;

    $('lblOn').style.left = `${Math.max(7, Math.min(93, soilOn))}%`;
    $('lblOn').textContent = `${soilOn}%`;
    $('lblOff').style.left = `${Math.max(7, Math.min(93, soilOff))}%`;
    $('lblOff').textContent = `${soilOff}%`;

    const sel = $('cropPreset');
    const key = `${soilOn},${soilOff}`;
    const hasPreset = Array.from(sel.options).some((o) => o.value === key);
    sel.value = hasPreset ? key : 'custom';

    if (lastSoilPct !== null) {
      $('soilMeter').dataset.level = lastSoilPct < soilOn ? 'dry' : 'ok';
    }
    if (lastStatusCtx) {
      setStatus(lastStatusCtx.soil, lastStatusCtx.relay, lastStatusCtx.rainBlocked, lastStatusCtx.rainIndex);
    }
  }

  function commitSoilLimits(sendCmd = true) {
    store.set(prefixKey('limits'), { on: soilOn, off: soilOff });
    paintSoilLimits();
    if (sendCmd) {
      cmd('soil_limits', { on: soilOn, off: soilOff });
      pushSettingsToDb({ soilLimits: { on: soilOn, off: soilOff } });
    }
  }

  /* ---- Regra de 3 Composta (Clima) ---- */
  function evaluateRainRule(rain, airTemp, airHum) {
    if (rain == null || airTemp == null || airHum == null) {
      return { ready: false, blocked: false, index: null };
    }
    const p = Math.max(0, Math.min(100, rain));
    const u = Math.max(0, Math.min(100, airHum));
    const t = Math.max(10, airTemp);
    const index = Math.round(100 * (p / RAIN_REF.p0) * (u / RAIN_REF.u0) * (RAIN_REF.t0 / t) * 10) / 10;
    const blocked = p >= RAIN_REF.minP && index >= RAIN_REF.threshold;
    return { ready: true, blocked, index };
  }

  /* ---- UI Helpers ---- */
  function log(msg, level = 'info') {
    const list = $('log');
    if (!list) return;
    const li = document.createElement('li');
    li.dataset.level = level;
    const time = document.createElement('time');
    time.textContent = fmtTime(Date.now());
    li.append(time, document.createTextNode(msg));
    list.prepend(li);
    while (list.children.length > 30) list.lastChild.remove();
  }

  function setBanner(text) {
    const el = $('banner');
    el.hidden = !text;
    el.textContent = text || '';
  }

  function setControlsEnabled(enabled) {
    document.querySelectorAll('[data-needs-conn]').forEach((el) => { el.disabled = !enabled; });
  }

  /* ---- Modo Bomba / Solenoide 12V ---- */
  function setMode(m, send) {
    mode = m;
    $('btnAi').className = 'btn' + (m === 'AI' ? ' on-ai' : '');
    $('btnMan').className = 'btn' + (m === 'MANUAL' ? ' on-man' : '');
    $('btnAi').textContent = m === 'AI' ? 'Modo IA (Ativo)' : 'Modo IA';
    $('btnMan').textContent = m === 'MANUAL' ? 'Modo Manual (Ativo)' : 'Modo Manual';
    $('manualPumpBox').hidden = m !== 'MANUAL';
    if (send) {
      cmd(m === 'AI' ? 'relay_auto' : 'relay_off');
    }
  }

  function paintPump() {
    $('btnPump').className = 'btn' + (pumpOn ? ' pump-on' : '');
    $('btnPump').textContent = 'Válvula: ' + (pumpOn ? 'ABERTA' : 'FECHADA');
    $('valvePill').textContent = pumpOn ? 'VÁLVULA ABERTA' : 'VÁLVULA FECHADA';
    $('valvePill').className = 'pill ' + (pumpOn ? 'ok' : '');
  }

  /* ---- Energia eletrica da placa solar (kWh) + Gasto diario/semanal/mensal ---- */
  function dayKey(offsetDays = 0) {
    const d = new Date(Date.now() - offsetDays * 86400000);
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  }

  function setKwhText(id, val) {
    const safe = typeof val === 'number' && Number.isFinite(val) ? Math.max(0, val) : 0;
    animateNum(id, safe, (el, cur) => {
      el.textContent = '';
      el.append(Math.max(0, cur).toFixed(3).replace('.', ',') + ' ');
      const s = document.createElement('small');
      s.textContent = 'kWh';
      el.append(s);
    }, 460);
  }

  function sumEnergyWindow(daysCount) {
    let total = 0;
    for (let i = 0; i < daysCount; i++) {
      const v = Number(energyDays[dayKey(i)]);
      if (Number.isFinite(v) && v > 0) total += v;
    }
    return total;
  }

  function pruneOldEnergyDays() {
    const keep = new Set();
    for (let i = 0; i < 31; i++) keep.add(dayKey(i));
    for (const k of Object.keys(energyDays)) {
      if (!keep.has(k)) delete energyDays[k];
    }
  }

  function seedDemoEnergyHistory() {
    const today = dayKey(0);
    if (Object.keys(energyDays).length < 7) {
      for (let i = 1; i < 30; i++) {
        const k = dayKey(i);
        if (energyDays[k] == null) {
          energyDays[k] = Number((0.036 + ((i * 7) % 11) * 0.0014).toFixed(4));
        }
      }
      if (energyDays[today] == null) energyDays[today] = sim.usedKwh;
      pruneOldEnergyDays();
      store.set(prefixKey('energyDays'), energyDays);
    }
    if (Object.keys(waterDays).length < 7) {
      for (let i = 1; i < 30; i++) {
        const k = dayKey(i);
        if (waterDays[k] == null) {
          waterDays[k] = Number((42 + ((i * 5) % 9) * 3.5).toFixed(2)); // ~42-70 L/dia de horta
        }
      }
      if (waterDays[today] == null) waterDays[today] = sim.ml / 1000;
      pruneOldWaterDays();
      store.set(prefixKey('waterDays'), waterDays);
    }
  }

  function sumWaterWindow(daysCount) {
    let total = 0;
    for (let i = 0; i < daysCount; i++) {
      const v = Number(waterDays[dayKey(i)]);
      if (Number.isFinite(v) && v > 0) total += v;
    }
    return total;
  }

  function pruneOldWaterDays() {
    const keep = new Set();
    for (let i = 0; i < 31; i++) keep.add(dayKey(i));
    for (const k of Object.keys(waterDays)) {
      if (!keep.has(k)) delete waterDays[k];
    }
  }

  function calcMonthlyWaterCost(liters, compKey = selectedWaterComp, taxMode = selectedWaterTaxMode) {
    const comp = WATER_COMPANIES[compKey] || WATER_COMPANIES.aguas_teresina;
    const safeL = typeof liters === 'number' && Number.isFinite(liters) ? Math.max(0, liters) : 0;
    const m3 = safeL / 1000;
    const perLiter = comp.m3Rate / 1000;
    const waterBase = safeL * perLiter;
    const charges = taxMode === 'full' ? waterBase * comp.sewageRate : 0;
    const total = waterBase + charges;
    const lateInterest = total * comp.interestRate; // multa 2% + juros 1% a.m.
    return { comp, liters: safeL, m3, perLiter, waterBase, charges, total, lateInterest };
  }

  function paintTotalCosts() {
    const eCost = calcMonthlyTariff(lastMonthlyKwh).total;
    const wCost = calcMonthlyWaterCost(lastMonthlyWaterL).total;
    animateNum('costTotalPill', eCost + wCost, (el, cur) => {
      el.textContent = `Total Mensal: ${fmtBrl(cur)}`;
    }, 420);
  }

  function paintMonthlyWaterCost(liters = lastMonthlyWaterL) {
    const w = calcMonthlyWaterCost(liters);
    animateNum('wMonthlyCost', w.total, (el, cur) => { el.textContent = fmtBrl(cur); }, 420);
    $('wCompPill').textContent = w.comp.pill;
    $('wCostVol').textContent = `${w.liters.toFixed(1).replace('.', ',')} L/mês (${w.m3.toFixed(3).replace('.', ',')} m³)`;
    $('wUnitMeta').textContent = `Valor/litro: R$ ${w.perLiter.toFixed(5).replace('.', ',')}/L · Tarifa: ${fmtBrl(w.comp.m3Rate)}/m³`;
    const encPct = selectedWaterTaxMode === 'full' ? `${Math.round(w.comp.sewageRate * 100)}%` : '0%';
    $('wTaxMeta').textContent = `Encargos (${encPct}): ${fmtBrl(w.charges)} · Juros atraso (2%+1% a.m.): ${fmtBrl(w.lateInterest)}`;
    paintTotalCosts();
  }

  function updateMonthlyWaterLedger(totalMl, recordLedger = true) {
    const safeMl = typeof totalMl === 'number' && Number.isFinite(totalMl) ? Math.max(0, totalMl) : 0;
    if (recordLedger) {
      const today = dayKey(0);
      let deltaMl = 0;
      if (lastWaterMlSample === null) {
        if ((Number(waterDays[today]) || 0) === 0 && safeMl > 0) deltaMl = safeMl;
      } else if (safeMl >= lastWaterMlSample) {
        deltaMl = safeMl - lastWaterMlSample;
      } else {
        deltaMl = safeMl; // ESP32 reiniciou
      }
      lastWaterMlSample = safeMl;
      if (deltaMl > 0) {
        waterDays[today] = Number(((Number(waterDays[today]) || 0) + deltaMl / 1000).toFixed(4));
        pruneOldWaterDays();
        store.set(prefixKey('waterDays'), waterDays);
      }
    }
    lastMonthlyWaterL = Math.max(sumWaterWindow(30), safeMl / 1000);
    paintMonthlyWaterCost(lastMonthlyWaterL);
  }

  function fmtBrl(val) {
    const n = typeof val === 'number' && Number.isFinite(val) ? Math.max(0, val) : 0;
    return 'R$ ' + n.toFixed(2).replace('.', ',');
  }

  function calcMonthlyTariff(kwh, distKey = selectedDist, flagKey = selectedFlag) {
    const dist = ENERGY_DISTRIBUTORS[distKey] || ENERGY_DISTRIBUTORS.equatorial_pi;
    const flag = TARIFF_FLAGS[flagKey] || TARIFF_FLAGS.red2;
    const safeKwh = typeof kwh === 'number' && Number.isFinite(kwh) ? Math.max(0, kwh) : 0;
    const factor = 1 / (1 - dist.taxRate); // tributos por dentro (ICMS + PIS/COFINS)
    const rateFor = (fKey) => (dist.baseKwh + TARIFF_FLAGS[fKey].addKwh) * factor;

    const effRate = rateFor(flagKey);
    const subtotal = safeKwh * (dist.baseKwh + flag.addKwh);
    const total = safeKwh * effRate;
    const taxes = Math.max(0, total - subtotal);
    const red1Total = safeKwh * rateFor('red1');
    const red2Total = safeKwh * rateFor('red2');
    return { dist, flag, effRate, subtotal, total, taxes, red1Total, red2Total };
  }

  function paintMonthlyTariff(kwh = lastMonthlyKwh) {
    const t = calcMonthlyTariff(kwh);
    animateNum('eMonthlyCost', t.total, (el, cur) => { el.textContent = fmtBrl(cur); }, 420);
    $('eCostKwh').textContent = `${(typeof kwh === 'number' && Number.isFinite(kwh) ? Math.max(0, kwh) : 0).toFixed(3).replace('.', ',')} kWh/mês`;
    $('eFlagPill').textContent = t.flag.label;
    $('eFlagPill').className = t.flag.pillClass;
    $('eRedCompare').textContent = `Verm. P1: ${fmtBrl(t.red1Total)} · Verm. P2: ${fmtBrl(t.red2Total)}`;
    $('eTaxMeta').textContent = `${t.dist.name}: ${fmtBrl(t.effRate)}/kWh · Taxas (${(t.dist.taxRate * 100).toFixed(1).replace('.', ',')}%): ${fmtBrl(t.taxes)}`;
    paintTotalCosts();
  }

  function paintSolarEnergy(energy, recordLedger = true) {
    const e = energy && typeof energy === 'object' ? energy : null;
    if (!e) {
      lastMonthlyKwh = 0;
      setKwhText('eProduced', 0);
      setKwhText('ePump', 0);
      setKwhText('eStored', 0);
      setKwhText('eDaily', 0);
      setKwhText('eWeekly', 0);
      setKwhText('eMonthly', 0);
      paintMonthlyTariff(0);
      $('eGenW').textContent = 'Potência atual: 0,0 W';
      $('ePumpW').textContent = 'Consumo atual: 0,0 W';
      $('eBattPct').textContent = 'Reserva bateria: 0%';
      return;
    }

    const produced = num(Number(e.producedKwh)) || 0;
    const pump = num(Number(e.pumpKwh)) || 0;
    const stored = num(Number(e.storedKwh)) || 0;
    const used = num(Number(e.usedKwh)) || 0;
    const genW = num(Number(e.genW)) || 0;
    const pumpW = num(Number(e.pumpW)) || 0;
    const battPct = Math.max(0, Math.min(100, Math.round(num(Number(e.batteryPct)) || 0)));

    if (recordLedger) {
      const today = dayKey(0);
      let delta = 0;
      if (lastUsedKwhSample === null) {
        if ((Number(energyDays[today]) || 0) === 0 && used > 0) delta = used;
      } else if (used >= lastUsedKwhSample) {
        delta = used - lastUsedKwhSample;
      } else {
        delta = used; // ESP32 reiniciou o acumulador
      }
      lastUsedKwhSample = used;
      if (delta > 0) {
        energyDays[today] = Number(((Number(energyDays[today]) || 0) + delta).toFixed(5));
        pruneOldEnergyDays();
        store.set(prefixKey('energyDays'), energyDays);
      }
    }

    const daily = Math.max(sumEnergyWindow(1), used);
    const weekly = Math.max(sumEnergyWindow(7), daily);
    const monthly = Math.max(sumEnergyWindow(30), weekly);
    lastMonthlyKwh = Number(monthly.toFixed(4));

    setKwhText('eProduced', produced);
    setKwhText('ePump', pump);
    setKwhText('eStored', stored);
    setKwhText('eDaily', daily);
    setKwhText('eWeekly', weekly);
    setKwhText('eMonthly', monthly);
    paintMonthlyTariff(monthly);

    $('eGenW').textContent = `Potência atual: ${genW.toFixed(1).replace('.', ',')} W`;
    $('ePumpW').textContent = `Consumo atual: ${pumpW.toFixed(1).replace('.', ',')} W`;
    $('eBattPct').textContent = `Reserva bateria: ${battPct}%`;
  }

  /* ---- Modo Placa Solar ---- */
  function setSolarMode(m, send) {
    solarMode = m;
    $('btnSolarAi').className = 'btn' + (m === 'AI' ? ' on-ai' : '');
    $('btnSolarMan').className = 'btn' + (m === 'MANUAL' ? ' on-man' : '');
    $('btnSolarAi').textContent = m === 'AI' ? 'Placa: Modo IA (Ativo)' : 'Placa: Modo IA';
    $('btnSolarMan').textContent = m === 'MANUAL' ? 'Placa: Modo Manual (Ativo)' : 'Placa: Modo Manual';
    $('solarModePill').textContent = m === 'AI' ? 'MODO IA' : 'MODO MANUAL';
    $('solarModePill').className = 'pill ' + (m === 'AI' ? 'ok' : 'warn');
    $('manualSolarBox').hidden = m !== 'MANUAL';
    solarStopped = false;
    if ($('solarStopInfo')) $('solarStopInfo').hidden = true;
    if (send) {
      if (m === 'AI') cmd('solar_auto');
      else cmd('solar_set', solarAngle);
    }
  }

  let solarStopped = false;
  function paintSolarStopped() {
    solarStopped = true;
    $('solarModePill').textContent = `PARADA EM ${solarAngle}°`;
    $('solarModePill').className = 'pill bad';
    $('btnSolarAi').className = 'btn';
    $('btnSolarMan').className = 'btn';
    $('btnSolarAi').textContent = 'Placa: Modo IA';
    $('btnSolarMan').textContent = 'Placa: Modo Manual';
    $('manualSolarBox').hidden = true;
    if ($('solarStopInfo')) {
      $('solarStopInfo').textContent = `Placa parada em ${solarAngle}° — toque em Modo IA ou Modo Manual para retomar.`;
      $('solarStopInfo').hidden = false;
    }
  }

  function paintSolar(angle, left, right) {
    const deg = Math.max(20, Math.min(160, Math.round(angle)));
    solarAngle = deg;
    if (solarStopped) paintSolarStopped();
    animateNum('solarAngle', deg, (el, cur) => { el.textContent = String(Math.round(cur)); }, 520);
    const tilt = deg - 90; // 90 deg = horizontal (0 deg rotacao em torno da origem local 0,0)
    $('solarPanelGroup').style.transform = `rotate(${tilt}deg)`;
    if ($('solarSunGroup')) $('solarSunGroup').style.transform = `rotate(${tilt}deg)`;
    if (solarMode === 'AI') {
      $('solarRange').value = String(deg);
      $('solarOut').textContent = String(deg);
    }
    if (left != null) {
      animateNum('ldrL', Math.round(left), (el, cur) => { el.textContent = String(Math.round(cur)); }, 380);
    }
    if (right != null) {
      animateNum('ldrR', Math.round(right), (el, cur) => { el.textContent = String(Math.round(cur)); }, 380);
    }
    if (left != null && right != null && $('ldrDiffMeta')) {
      const diff = Math.abs(Math.round(left) - Math.round(right));
      const statusTxt = diff > 300 ? 'Alinhando (> 300)' : 'Estável (≤ 300)';
      $('ldrDiffMeta').textContent = `Diferença: ${diff} · Zona morta: 300 (${statusTxt}) · Servo MG995 360°`;
    }
  }

  /* ---- Comandos ---- */
  function cmd(action, value) {
    if (isDemo) {
      if (action === 'relay_on') { sim.on = true; pumpOn = true; paintPump(); }
      else if (action === 'relay_off') { sim.on = false; pumpOn = false; paintPump(); }
      else if (action === 'relay_auto') { mode = 'AI'; }
      else if (action === 'solar_set' && value != null) {
        solarMode = 'MANUAL';
        sim.angle = Math.max(20, Math.min(160, Math.round(value)));
        paintSolar(sim.angle, null, null);
      } else if (action === 'solar_auto') {
        solarMode = 'AI';
      } else if (action === 'solar_stop') {
        solarMode = 'MANUAL';
        paintSolarStopped();
      } else if (action === 'soil_limits' && value) {
        log(`[DEMO] Limites de umidade ajustados: liga ≤ ${value.on}% · desliga ≥ ${value.off}%.`);
        return;
      }
      log(`[DEMO] Comando aplicado: ${action}${value !== undefined ? ' ' + value : ''}.`);
      return;
    }
    if (!sock || !sock.connected) {
      log('Sem conexão com o servidor para enviar comando.', 'warn');
      return;
    }
    const payload = action === 'soil_limits' && value
      ? { action, on: value.on, off: value.off }
      : (value === undefined ? { action } : { action, value });
    sock.emit('send_command', payload);
    const detail = action === 'soil_limits' && value ? ` ${value.on}%–${value.off}%` : (value !== undefined ? ` ${value}` : '');
    log(`Comando enviado: ${action}${detail}.`);
  }

  function cmdForDevice(deviceId, action, value) {
    if (isDemo) {
      cmd(action, value);
      return;
    }
    if (!sock || !sock.connected) {
      log('Sem conexão com o servidor para enviar comando.', 'warn');
      return;
    }
    const payload = action === 'soil_limits' && value
      ? { action, on: value.on, off: value.off, deviceId }
      : (value === undefined ? { action, deviceId } : { action, value, deviceId });
    sock.emit('send_command', payload);
    const detail = action === 'soil_limits' && value ? ` ${value.on}%–${value.off}%` : (value !== undefined ? ` ${value}` : '');
    log(`Comando enviado [${deviceId}]: ${action}${detail}.`);
  }

  /* ---- Abas Principais, Consenso Regional & Multi-ESP32 ---- */
  const TAB_ORDER = ['overview', 'devices', 'solar', 'costs', 'all'];
  function switchTab(tabName) {
    const nextTab = tabName || 'overview';
    const prevIdx = TAB_ORDER.indexOf(activeTab);
    const nextIdx = TAB_ORDER.indexOf(nextTab);
    const animCls = nextIdx >= prevIdx ? 'tab-anim-next' : 'tab-anim-prev';
    activeTab = nextTab;

    document.querySelectorAll('.tab-btn[data-tab]').forEach((btn) => {
      const on = btn.dataset.tab === activeTab;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    document.querySelectorAll('[data-tab-section]').forEach((sec) => {
      const show = activeTab === 'all' || sec.dataset.tabSection === activeTab;
      sec.classList.remove('tab-anim-next', 'tab-anim-prev');
      sec.hidden = !show;
      if (show && !reducedMotion()) {
        void sec.offsetWidth;
        sec.classList.add(animCls);
      }
    });
    if (activeTab === 'costs' || activeTab === 'all') {
      requestAnimationFrame(() => draw());
    }
  }

  function computeLocalRegional() {
    const now = Date.now();
    const ids = Object.keys({ ...deviceConfigs, ...devicesMap });
    const online = [];
    const soils = [];
    const temps = [];
    const hums = [];
    let totalWaterMl = 0;
    let activeValves = 0;

    for (const id of ids) {
      const d = devicesMap[id];
      if (!d || !d.payload) continue;
      if (now - (d.at || 0) <= C.STALE_MS * 2) online.push(id);
      const p = d.payload;
      if (p.soil && typeof p.soil.pct === 'number') soils.push(p.soil.pct);
      if (p.air && p.air.fault !== true && typeof p.air.temp === 'number' && typeof p.air.hum === 'number') {
        temps.push(p.air.temp);
        hums.push(p.air.hum);
      }
      if (p.relay) {
        if (p.relay.on) activeValves += 1;
        if (typeof p.relay.totalMl === 'number') totalWaterMl += p.relay.totalMl;
      }
    }
    const avg = (a) => (a.length ? Math.round((a.reduce((x, y) => x + y, 0) / a.length) * 10) / 10 : null);
    const dhtTemp = avg(temps);
    const dhtHum = avg(hums);
    const effTemp = dhtTemp !== null ? dhtTemp : openMeteo.temp;
    const effHum = dhtHum !== null ? dhtHum : openMeteo.hum;
    const airSource = dhtTemp !== null ? (temps.length > 1 ? `consenso-${temps.length}-dht11` : 'dht11') : (openMeteo.temp != null ? 'open-meteo' : null);
    const rainRule = evaluateRainRule(rainProb, effTemp, effHum);
    return {
      onlineCount: online.length,
      totalDevices: ids.length,
      dhtCount: temps.length,
      avgSoil: avg(soils),
      avgTemp: effTemp,
      avgHum: effHum,
      totalWaterMl: Math.round(totalWaterMl),
      activeValves,
      airSource,
      rainRule,
    };
  }

  function paintRegional() {
    const r = regionalSummary || computeLocalRegional();
    const allIds = Object.keys({ ...deviceConfigs, ...devicesMap });
    if ($('regOnlinePill')) {
      $('regOnlinePill').textContent = `${r.onlineCount || 0} / ${Math.max(allIds.length, r.totalDevices || 0)} ONLINE`;
      $('regOnlinePill').className = 'pill ' + ((r.onlineCount || 0) > 0 ? 'ok' : 'warn');
    }
    if ($('regSourcePill')) {
      const src = r.airSource || 'aguardando';
      $('regSourcePill').textContent = String(src).toUpperCase();
      $('regSourcePill').className = 'pill ' + (String(src).includes('dht11') ? 'ok' : String(src).includes('open') ? 'warn' : '');
    }
    if ($('regSoil')) $('regSoil').textContent = r.avgSoil == null ? '--%' : `${r.avgSoil.toFixed(1)}%`;
    if ($('regTemp')) $('regTemp').textContent = r.avgTemp == null ? '--°C' : `${r.avgTemp.toFixed(1)}°C`;
    if ($('regHum')) $('regHum').textContent = r.avgHum == null ? '--%' : `${r.avgHum.toFixed(1)}%`;
    if ($('regDhtSub')) $('regDhtSub').textContent = `${r.dhtCount || 0} sensor(es) DHT11 ativo(s)`;
    if ($('regWater')) {
      $('regWater').innerHTML = '';
      $('regWater').append(`${r.totalWaterMl || 0} `);
      const sm = document.createElement('small'); sm.textContent = 'mL'; $('regWater').append(sm);
    }
    if ($('regValves')) $('regValves').textContent = `${r.activeValves || 0} válvula(s) aberta(s)`;
    if ($('regDecision')) {
      const blocked = r.rainRule && r.rainRule.blocked;
      $('regDecision').textContent = blocked
        ? 'Decisão coletiva (Regra de 3 Composta): chuva forte compatível com a média regional — irrigação automática pausada para economizar água.'
        : 'Decisão coletiva: média atmosférica regional favorável; cada ESP32 irriga somente dentro da faixa da sua planta.';
    }

    const grid = $('regDeviceGrid');
    if (grid) {
      grid.textContent = '';
      allIds.forEach((id) => {
        const cfg = deviceConfigs[id] || { name: id, crop: 'Padrão HORTI.A' };
        const snap = devicesMap[id];
        const online = snap && (Date.now() - (snap.at || 0) <= C.STALE_MS * 2);
        const p = snap && snap.payload ? snap.payload : null;
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'reg-item';
        const top = document.createElement('div');
        top.className = 'card-top';
        const nm = document.createElement('strong'); nm.textContent = id;
        const st = document.createElement('span');
        st.className = 'pill ' + (online ? 'ok' : '');
        st.textContent = online ? 'ONLINE' : 'OFFLINE';
        top.append(nm, st);

        const cropEl = document.createElement('span');
        cropEl.className = 'e-sub';
        cropEl.textContent = `${cfg.name} · ${(p && p.crop) || cfg.crop}`;

        const statsEl = document.createElement('span');
        statsEl.className = 'sub';
        const sPct = p && p.soil && p.soil.pct != null ? `${Number(p.soil.pct).toFixed(1)}%` : '--%';
        const tC = p && p.air && !p.air.fault && p.air.temp != null ? `${Number(p.air.temp).toFixed(1)}°C` : '--°C';
        statsEl.textContent = `Solo: ${sPct} · DHT11: ${tC}`;
        btn.append(top, cropEl, statsEl);
        btn.addEventListener('click', () => {
          activeDeviceId = id;
          renderDevicesUI();
          switchTab('devices');
        });
        grid.append(btn);
      });
    }
  }

  function renderDevicesUI() {
    const sub = $('espSubTabs');
    if (!sub) return;
    const allIds = Object.keys({ ...deviceConfigs, ...devicesMap });
    if (!allIds.includes(activeDeviceId) && allIds.length) activeDeviceId = allIds[0];

    sub.textContent = '';
    allIds.forEach((id) => {
      const snap = devicesMap[id];
      const online = snap && (Date.now() - (snap.at || 0) <= C.STALE_MS * 2);
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'subtab-btn' + (id === activeDeviceId ? ' active' : '');
      const dot = document.createElement('span');
      dot.className = online ? 'dot-on' : 'dot-off';
      b.append(dot, document.createTextNode(id));
      b.addEventListener('click', () => {
        activeDeviceId = id;
        renderDevicesUI();
      });
      sub.append(b);
    });

    const cfg = deviceConfigs[activeDeviceId] || { name: activeDeviceId, crop: 'Padrão HORTI.A', soilOn: 20, soilOff: 85 };
    const snap = devicesMap[activeDeviceId];
    const p = snap && snap.payload ? snap.payload : null;
    const online = snap && (Date.now() - (snap.at || 0) <= C.STALE_MS * 2);

    if ($('devTitle')) $('devTitle').textContent = `${activeDeviceId} · ${cfg.name}`;
    if ($('devStatusPill')) {
      $('devStatusPill').textContent = online ? 'ONLINE' : snap ? 'OFFLINE' : 'AGUARDANDO';
      $('devStatusPill').className = 'pill ' + (online ? 'ok' : snap ? 'warn' : '');
    }
    if ($('devNameInput') && document.activeElement !== $('devNameInput')) $('devNameInput').value = cfg.name || activeDeviceId;
    if ($('devCropSelect') && document.activeElement !== $('devCropSelect')) {
      const optExists = Array.from($('devCropSelect').options).some((o) => o.value === cfg.crop);
      if (optExists) $('devCropSelect').value = cfg.crop;
    }
    if ($('devSoilOnInput') && document.activeElement !== $('devSoilOnInput')) $('devSoilOnInput').value = String(cfg.soilOn ?? 20);
    if ($('devSoilOffInput') && document.activeElement !== $('devSoilOffInput')) $('devSoilOffInput').value = String(cfg.soilOff ?? 85);

    if ($('devSoilVal')) $('devSoilVal').textContent = p && p.soil && p.soil.pct != null ? `${Number(p.soil.pct).toFixed(1)}%` : '--%';
    if ($('devTempVal')) $('devTempVal').textContent = p && p.air && !p.air.fault && p.air.temp != null ? `${Number(p.air.temp).toFixed(1)}°C` : '--°C';
    if ($('devHumVal')) $('devHumVal').textContent = p && p.air && !p.air.fault && p.air.hum != null ? `${Number(p.air.hum).toFixed(1)}%` : '--%';
    if ($('devWaterVal')) $('devWaterVal').textContent = p && p.relay && p.relay.totalMl != null ? `${Math.round(p.relay.totalMl)} mL` : '0 mL';
    if ($('devValvePill')) {
      const vOn = Boolean(p && p.relay && p.relay.on);
      $('devValvePill').textContent = vOn ? 'VÁLVULA ABERTA' : 'VÁLVULA FECHADA';
      $('devValvePill').className = 'pill ' + (vOn ? 'ok' : '');
    }
    if ($('devRssiMeta')) {
      const rssi = p && p.rssi != null ? `${p.rssi} dBm` : '-- dBm';
      const up = p && p.uptimeS != null ? `${Math.floor(p.uptimeS / 60)} min` : '--';
      $('devRssiMeta').textContent = `Wi-Fi RSSI: ${rssi} · Uptime: ${up}`;
    }
    if ($('btnRemoveEsp')) {
      const canRemove = activeDeviceId !== 'esp32-001' && allIds.length > 1;
      $('btnRemoveEsp').disabled = !canRemove;
      $('btnRemoveEsp').title = canRemove
        ? `Remover ${activeDeviceId}`
        : 'A unidade principal (esp32-001) não pode ser removida.';
    }
  }

  /* ---- Classificacao meteorologica (chuva e vento) ---- */
  function classifyRainIntensity(rainMm, rainNowMm, prob) {
    const now = typeof rainNowMm === 'number' && Number.isFinite(rainNowMm) ? rainNowMm : 0;
    const day = typeof rainMm === 'number' && Number.isFinite(rainMm) ? rainMm : 0;
    if (now >= 10 || day >= 25) return 'Muito forte';
    if (now >= 4 || day >= 10) return 'Forte';
    if (now >= 1 || day >= 2.5) return 'Moderada';
    if (now >= 0.1 || day >= 0.2) return 'Fraca';
    if (prob != null && prob >= 50) return 'Pancadas isoladas';
    return 'Sem precipitação';
  }

  function classifyWind(kmh) {
    if (kmh == null) return 'Aguardando clima';
    if (kmh < 6) return 'Calmo';
    if (kmh < 20) return 'Brisa leve';
    if (kmh < 39) return 'Vento moderado';
    if (kmh < 62) return 'Vento forte';
    return 'Ventania';
  }

  /* ---- Pintura Hibrida (DHT11 prioritario + fallback real Open-Meteo) ---- */
  function getEffectiveAtmosphere() {
    const dhtOk = air.fault !== true && air.temp != null && air.hum != null;
    if (dhtOk) return { temp: air.temp, hum: air.hum, source: 'dht11' };
    if (openMeteo.temp != null || openMeteo.hum != null) {
      return { temp: openMeteo.temp, hum: openMeteo.hum, source: 'open-meteo' };
    }
    return { temp: null, hum: null, source: 'none' };
  }

  function paintClimate(overrideRule) {
    const eff = getEffectiveAtmosphere();
    const waitingFirst = !isDemo && !hasConnectedOnce && eff.source === 'none';

    if (eff.temp == null) {
      animateNum('temp', null, (el) => { el.textContent = waitingFirst ? '0.0°C' : '--°C'; });
    } else {
      animateNum('temp', eff.temp, (el, cur) => { el.textContent = cur.toFixed(1) + '°C'; }, 480);
    }
    if (eff.hum == null) {
      animateNum('hum', null, (el) => { el.textContent = 'Umidade do ar: ' + (waitingFirst ? '0.0' : '--') + '%'; });
    } else {
      animateNum('hum', eff.hum, (el, cur) => { el.textContent = 'Umidade do ar: ' + cur.toFixed(1) + '%'; }, 480);
    }

    const pill = $('dhtSourcePill');
    if (eff.source === 'dht11') {
      pill.textContent = 'DHT11';
      pill.className = 'pill ok';
      $('dhtTitle').textContent = 'Atmosfera local (DHT11 · GPIO27)';
      $('dhtMeta').textContent = 'Sensor físico DHT11 conectado (prioritário)';
    } else if (eff.source === 'open-meteo') {
      pill.textContent = 'OPEN-METEO';
      pill.className = 'pill warn';
      $('dhtTitle').textContent = 'Atmosfera local (Open-Meteo)';
      $('dhtMeta').textContent = air.fault
        ? 'DHT11 em falha — usando dados reais Open-Meteo (Teresina-PI)'
        : 'DHT11 desconectado — usando dados reais Open-Meteo (Teresina-PI)';
    } else {
      pill.textContent = 'AGUARDANDO';
      pill.className = 'pill';
      $('dhtTitle').textContent = 'Atmosfera local (Híbrido)';
      $('dhtMeta').textContent = 'Aguardando DHT11 ou fallback Open-Meteo';
    }

    const rainEl = $('rain');
    rainEl.textContent = '';
    if (rainProb == null) {
      rainEl.append('--');
      const s = document.createElement('small'); s.textContent = '%'; rainEl.append(s);
    } else {
      const level = rainProb < 20 ? 'Baixa' : rainProb < 60 ? 'Média' : 'Alta';
      rainEl.append(`${Math.round(rainProb)}% `);
      const s = document.createElement('small'); s.textContent = level; rainEl.append(s);
    }

    const mm = openMeteo.rainMm;
    const nowMm = openMeteo.rainNowMm;
    $('rainMm').textContent = mm == null
      ? '-- mm'
      : (nowMm != null && nowMm >= 0.1
        ? `${mm.toFixed(1).replace('.', ',')} mm (${nowMm.toFixed(1).replace('.', ',')} mm/h)`
        : `${mm.toFixed(1).replace('.', ',')} mm`);

    const intensity = openMeteo.intensity || (mm != null || rainProb != null ? classifyRainIntensity(mm, nowMm, rainProb) : '--');
    $('rainIntensity').textContent = intensity;

    const wind = openMeteo.wind;
    $('windSpeed').textContent = wind == null ? '-- km/h' : `${Math.round(wind)} km/h`;
    $('windDesc').textContent = classifyWind(wind);

    const rule = overrideRule && overrideRule.ready
      ? overrideRule
      : evaluateRainRule(rainProb, eff.temp, eff.hum);

    const badge = $('rainBadge');
    if (!rule.ready) {
      badge.textContent = 'AGUARDANDO';
      badge.className = 'pill';
    } else if (rule.blocked) {
      badge.textContent = 'PAUSADA (CHUVA)';
      badge.className = 'pill warn';
    } else {
      badge.textContent = 'LIBERADA';
      badge.className = 'pill ok';
    }
    return rule;
  }

  /* ---- Estado zerado (antes da 1a conexao da ESP32 no modo normal) ---- */
  function paintZeroState() {
    lastSoilPct = 0;
    air = { temp: null, hum: null, fault: false };
    pumpOn = false;
    paintPump();
    setMode('AI', false);
    setSolarMode('AI', false);

    $('soil').textContent = '0.0%';
    $('soilMeter').setAttribute('aria-valuenow', '0');
    $('soilMeter').dataset.level = 'ok';
    $('soilFill').style.width = '0%';
    $('soilMeta').textContent = 'Aguardando conexão com a ESP32 (zerado)';

    paintClimate();

    $('water').innerHTML = '';
    $('water').append('0 ');
    const u = document.createElement('small'); u.textContent = 'mL'; $('water').append(u);
    $('waterLiters').textContent = '0,00 L acumulados · Ciclo: 0 mL';
    const flowMlS = (C.VALVE_FLOW_LPM * 1000) / 60;
    $('flowMeta').textContent = `Vazão nominal: ${C.VALVE_FLOW_LPM.toFixed(1).replace('.', ',')} L/min (${flowMlS.toFixed(0)} mL/s)`;

    $('solarAngle').textContent = '0';
    $('solarPanelGroup').style.transform = 'rotate(0deg)';
    if ($('solarSunGroup')) $('solarSunGroup').style.transform = 'rotate(0deg)';
    $('ldrL').textContent = '0';
    $('ldrR').textContent = '0';
    lastMonthlyWaterL = 0;
    paintSolarEnergy(null, false);
    paintMonthlyWaterCost(0);

    $('rainBadge').textContent = 'AGUARDANDO';
    $('rainBadge').className = 'pill';
    $('status').textContent = `ESP32 desconectada — leituras zeradas aguardando primeira conexão (IA: liga ≤ ${soilOn}% · desliga ≥ ${soilOff}%).`;
    $('alert').hidden = true;
    $('vignette').classList.remove('err');
    paintSoilLimits();
    draw();
  }

  /* ---- Telemetria ---- */
  function ingest(p, serverRainRule, opts = {}) {
    const soil = p.soil || {};
    const relay = p.relay || {};
    const airObj = p.air || {};
    const solar = p.solar || {};

    const pct = num(Number(soil.pct));
    if (pct === null) return;

    const fromFrozenRestore = opts.frozenRestore === true;
    const rxTime = opts.at || Date.now();
    const devId = String(p.deviceId || 'esp32-001');
    devicesMap[devId] = { payload: p, rainRule: serverRainRule || null, at: rxTime };
    if (!deviceConfigs[devId]) {
      deviceConfigs[devId] = { name: devId, crop: p.crop || 'Padrão HORTI.A', soilOn: soilOn, soilOff: soilOff };
    }
    lastSnapshotAt = rxTime;
    hasConnectedOnce = true;

    if (!fromFrozenRestore) {
      lastRx = rxTime;
      if (isFrozen) {
        isFrozen = false;
        setBanner('');
        log('ESP32 reconectada — atualização ao vivo retomada.');
      }
      if (!isDemo) {
        store.set('horti.lastSnapshot', { payload: p, rainRule: serverRainRule || null, at: rxTime });
      }
    }

    // Solo
    lastSoilPct = pct;
    if (!draggingTick && soil.onPct != null && soil.offPct != null) {
      const sOn = Math.round(Number(soil.onPct));
      const sOff = Math.round(Number(soil.offPct));
      if (Number.isFinite(sOn) && Number.isFinite(sOff) && sOff - sOn >= 10 && (sOn !== soilOn || sOff !== soilOff)) {
        soilOn = sOn;
        soilOff = sOff;
        paintSoilLimits();
      }
    }
    animateNum('soil', pct, (el, cur) => { el.textContent = cur.toFixed(1) + '%'; }, 480);
    const meter = $('soilMeter');
    meter.setAttribute('aria-valuenow', String(Math.round(pct)));
    meter.dataset.level = pct < soilOn ? 'dry' : 'ok';
    $('soilFill').style.width = `${Math.max(0, Math.min(100, pct))}%`;
    const metaParts = [fromFrozenRestore ? `Congelado (${fmtTime(rxTime)})` : `Atualizado às ${fmtTime(rxTime)}`];
    if (soil.raw != null) metaParts.push(`ADC: ${soil.raw}`);
    if (p.deviceId) metaParts.push(String(p.deviceId));
    $('soilMeta').textContent = metaParts.join(' · ');

    // DHT11 (Temperatura e Umidade do Ar)
    air = {
      temp: airObj.temp == null ? null : num(Number(airObj.temp)),
      hum: airObj.hum == null ? null : num(Number(airObj.hum)),
      fault: airObj.fault === true,
    };
    if (relay.rainProb != null && rainProb == null) {
      rainProb = num(Number(relay.rainProb));
    }

    // Agua / Solenoide 12V
    const totalMl = Math.round(Number(relay.totalMl) || 0);
    const cycleMl = Math.round(Number(relay.cycleMl) || 0);
    const flowLpm = num(Number(relay.flowLpm)) || C.VALVE_FLOW_LPM;
    const flowMlS = num(Number(relay.flowMlS)) || (flowLpm * 1000) / 60;
    animateNum('water', totalMl, (el, cur) => {
      el.innerHTML = '';
      el.append(Math.round(cur) + ' ');
      const u = document.createElement('small');
      u.textContent = 'mL';
      el.append(u);
    }, 480);
    $('waterLiters').textContent = `${(totalMl / 1000).toFixed(2).replace('.', ',')} L acumulados · Ciclo: ${cycleMl} mL`;
    $('flowMeta').textContent = `Vazão nominal: ${flowLpm.toFixed(1).replace('.', ',')} L/min (${flowMlS.toFixed(0)} mL/s)`;
    updateMonthlyWaterLedger(totalMl, !fromFrozenRestore);

    // Modo & Bomba
    if (relay.mode === 'manual' && mode !== 'MANUAL') setMode('MANUAL', false);
    if (relay.mode === 'auto' && mode !== 'AI') setMode('AI', false);
    if (typeof relay.on === 'boolean') {
      pumpOn = relay.on;
      paintPump();
    }

    // Placa Solar + Energia (kWh)
    if (solar.mode === 'manual' && (solarMode !== 'MANUAL' || solarStopped)) setSolarMode('MANUAL', false);
    if (solar.mode === 'auto' && (solarMode !== 'AI' || solarStopped)) setSolarMode('AI', false);
    if (solar.mode === 'stopped') {
      if (solarMode !== 'MANUAL') setSolarMode('MANUAL', false);
      paintSolarStopped();
    }
    if (solar.angle != null) {
      paintSolar(Number(solar.angle), solar.left, solar.right);
    }
    if (solar.energy && typeof solar.energy === 'object') {
      paintSolarEnergy(solar.energy, !fromFrozenRestore);
    }

    // Regra de 3 Composta
    const localRule = paintClimate(serverRainRule);
    const rainBlocked = relay.rainBlocked === true || localRule.blocked;
    setStatus(soil, relay, rainBlocked, relay.rainIndex != null ? Number(relay.rainIndex) : localRule.index);

    // Historico / Blocos Unificados (nao duplica amostra ao restaurar snapshot congelado)
    if (!fromFrozenRestore) {
      const eff = getEffectiveAtmosphere();
      const monthlySample = lastMonthlyKwh > 0 || (solar.energy && typeof solar.energy === 'object') ? lastMonthlyKwh : null;
      raw.push({ t: rxTime, soil: pct, temp: eff.temp, hum: eff.hum, energyMonth: monthlySample });
      if (raw.length >= C.BATCH) {
        const n = raw.length;
        const avg = (k) => {
          const vals = raw.map((r) => r[k]).filter((x) => x != null);
          return vals.length ? vals.reduce((a, b) => a + b, 0) / vals.length : null;
        };
        const eVals = raw.map((r) => r.energyMonth).filter((x) => x != null);
        const energyStart = eVals.length ? eVals[0] : null;
        const energyEnd = eVals.length ? eVals[eVals.length - 1] : null;
        blocks.push({
          id: ++seq,
          at: new Date().toLocaleString('pt-BR'),
          n,
          soil: avg('soil'),
          temp: avg('temp'),
          hum: avg('hum'),
          energyMonth: avg('energyMonth'),
          energyDelta: energyStart != null && energyEnd != null ? Math.max(0, energyEnd - energyStart) : null,
        });
        if (blocks.length > C.MAX_BLOCKS) blocks.shift();
        raw = [];
        store.set(prefixKey('blocks'), blocks);
        store.set(prefixKey('seq'), seq);
      }
      store.set(prefixKey('raw'), raw);
    }
    counters();
    draw();
    anomaly(pct, soil.fault === true);
    linkState();
    paintRegional();
    renderDevicesUI();
  }

  function setStatus(soil, relay, rainBlocked, rainIndex) {
    lastStatusCtx = { soil, relay, rainBlocked, rainIndex };
    let t;
    if (soil.faultReason === 'no_response') {
      t = 'Automático SUSPENSO: umidade não subiu após 5 min de válvula aberta. Verifique tubulação e clique em "Modo IA".';
    } else if (soil.faultReason === 'range' || soil.fault === true) {
      t = 'Sensor de solo com leitura inválida (curto ou desconectado). Modo IA bloqueado.';
    } else if (relay.on) {
      t = 'Válvula solenoide 12V ABERTA' + (relay.remainingS ? ` (limite em ${relay.remainingS}s)` : '') + '.';
    } else if (relay.mode === 'manual') {
      t = 'Válvula fechada (Modo Manual ativo).';
    } else if (rainBlocked) {
      t = 'Irrigação automática pausada: previsão de chuva compatível com a temperatura e umidade locais.';
    } else if (relay.restS > 0) {
      t = `Válvula fechada. Descanso de segurança: nova irrigação automática em ${relay.restS}s.`;
    } else {
      t = `Válvula fechada (Modo IA). Abre quando o solo atingir ≤ ${soilOn}% e fecha em ≥ ${soilOff}%.`;
    }
    $('status').textContent = t;
  }

  function counters() {
    $('prog').textContent = `Progresso: ${raw.length}/${C.BATCH}`;
    $('blocks').textContent = `Blocos Unificados: ${blocks.length} / ${C.MAX_BLOCKS}`;
  }

  function anomaly(pct, fault) {
    soilBad = (pct <= 0.5 || pct >= 99.5) ? soilBad + 1 : 0;
    const bad = fault || soilBad >= 3;
    $('alert').hidden = !bad;
    $('vignette').classList.toggle('err', bad);
  }

  function linkState() {
    const el = $('link');
    let t = 'AGUARDANDO ESP32';
    let c = 'pill warn';
    if (isDemo) {
      t = 'DEMO';
      c = 'pill';
    } else {
      const socketUp = Boolean(sock && sock.connected);
      const stale = lastRx > 0 && Date.now() - lastRx > C.STALE_MS;
      const disconnectedAfterData = hasConnectedOnce && (!socketUp || !lastRx || stale);

      if (disconnectedAfterData) {
        t = 'CONGELADO · ESP32 OFF';
        c = 'pill warn';
        if (!isFrozen) {
          isFrozen = true;
          const when = lastSnapshotAt ? fmtTime(lastSnapshotAt) : '--:--:--';
          setBanner(`ESP32 desconectada — dados congelados na última atualização (${when}). Aguardando reconexão...`);
          log(`ESP32 desconectada: leitura congelada na última atualização (${when}).`, 'warn');
        }
      } else if (socketUp && lastRx > 0 && !stale) {
        t = 'AO VIVO';
        c = 'pill ok';
        isFrozen = false;
      } else if (socketUp) {
        t = 'AGUARDANDO ESP32';
        c = 'pill warn';
      } else {
        t = 'SEM CONEXÃO';
        c = 'pill bad';
      }
    }
    el.textContent = t;
    el.className = c;
  }

  /* ---- Open-Meteo (chuva, mm, intensidade, vento + fallback hibrido) ---- */
  async function loadRainFallback() {
    if (isDemo) {
      rainProb = sim.rain;
      rainAt = Date.now();
      const simMm = sim.rainBurst ? 18.5 : 0.4;
      const simNow = sim.rainBurst ? 5.2 : 0;
      const simWind = sim.rainBurst ? 28 : 14;
      openMeteo = {
        temp: sim.airTemp,
        hum: sim.airHum,
        rain: sim.rain,
        rainMm: simMm,
        rainNowMm: simNow,
        intensity: classifyRainIntensity(simMm, simNow, sim.rain),
        wind: simWind,
        at: rainAt,
      };
      paintClimate();
      return;
    }
    const controller = new AbortController();
    const abort = setTimeout(() => controller.abort(), 10000);
    try {
      const url = 'https://api.open-meteo.com/v1/forecast?latitude=' + encodeURIComponent(C.LAT) +
        '&longitude=' + encodeURIComponent(C.LON) +
        '&current=temperature_2m,relative_humidity_2m,wind_speed_10m,precipitation&daily=precipitation_probability_max,precipitation_sum&forecast_days=1&timezone=' + encodeURIComponent(C.TIMEZONE);
      const res = await fetch(url, { signal: controller.signal });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const d = await res.json();
      const val = d && d.daily && Array.isArray(d.daily.precipitation_probability_max)
        ? d.daily.precipitation_probability_max[0]
        : null;
      const sumVal = d && d.daily && Array.isArray(d.daily.precipitation_sum)
        ? d.daily.precipitation_sum[0]
        : null;
      const cur = d && d.current && typeof d.current === 'object' ? d.current : null;
      const oTemp = cur && typeof cur.temperature_2m === 'number' && Number.isFinite(cur.temperature_2m) ? cur.temperature_2m : null;
      const oHum = cur && typeof cur.relative_humidity_2m === 'number' && Number.isFinite(cur.relative_humidity_2m) ? cur.relative_humidity_2m : null;
      const oWind = cur && typeof cur.wind_speed_10m === 'number' && Number.isFinite(cur.wind_speed_10m) ? cur.wind_speed_10m : null;
      const oNowMm = cur && typeof cur.precipitation === 'number' && Number.isFinite(cur.precipitation) ? cur.precipitation : null;
      const oDayMm = typeof sumVal === 'number' && Number.isFinite(sumVal) ? sumVal : null;

      if (typeof val === 'number' && Number.isFinite(val)) {
        rainProb = val;
        rainAt = Date.now();
      }
      openMeteo = {
        temp: oTemp !== null ? oTemp : openMeteo.temp,
        hum: oHum !== null ? oHum : openMeteo.hum,
        rain: rainProb,
        rainMm: oDayMm !== null ? oDayMm : openMeteo.rainMm,
        rainNowMm: oNowMm !== null ? oNowMm : openMeteo.rainNowMm,
        intensity: classifyRainIntensity(oDayMm, oNowMm, rainProb),
        wind: oWind !== null ? oWind : openMeteo.wind,
        at: Date.now(),
      };
      paintClimate();
    } catch (err) {
      log(`Falha ao consultar Open-Meteo (${err.message}).`, 'warn');
    } finally {
      clearTimeout(abort);
    }
  }

  /* ---- Grafico SVG (sem biblioteca) ---- */
  const NS = 'http://www.w3.org/2000/svg';
  const E = (n, a, p) => { const e = document.createElementNS(NS, n); for (const k in a) e.setAttribute(k, a[k]); if (p) p.appendChild(e); return e; };
  const curve = (P) => P.reduce((d, p, i) => {
    if (!i) return `M${p[0]},${p[1]}`;
    const a = P[i - 2] || P[i - 1], b = P[i - 1], e = P[i + 1] || p;
    return d + `C${b[0] + (p[0] - a[0]) / 6},${b[1] + (p[1] - a[1]) / 6} ${p[0] - (e[0] - b[0]) / 6},${p[1] - (e[1] - b[1]) / 6} ${p[0]},${p[1]}`;
  }, '');

  function draw() {
    const svg = $('chart');
    if (!svg) return;
    const W = Math.max(300, svg.clientWidth || 900);
    const compact = W < 680;
    const H = 310, L = 44, R = 56, T = compact ? 52 : 38, B = 28;
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);

    const pts = raw.slice(-C.POINTS);
    if (!pts.length) {
      E('text', { x: W / 2, y: H / 2, 'text-anchor': 'middle', fill: '#64748b', 'font-size': 13 }, svg)
        .textContent = 'Aguardando amostras de telemetria...';
      return;
    }

    const vals = pts.flatMap((p) => [p.soil, p.temp, p.hum]).filter((v) => v != null);
    const lo = Math.max(0, Math.floor(Math.min(...vals) / 2) * 2 - 2);
    const hi = Math.min(100, Math.ceil(Math.max(...vals) / 2) * 2 + 2);
    const span = Math.max(4, hi - lo);
    const X = (i) => L + (pts.length < 2 ? 0 : (i * (W - L - R)) / (pts.length - 1));
    const Y = (v) => T + ((hi - v) * (H - T - B)) / span;

    // Eixo Y direito dedicado para Consumo Mensal (kWh)
    const eVals = pts.map((p) => p.energyMonth).filter((v) => typeof v === 'number' && Number.isFinite(v));
    const hasEnergy = eVals.length > 0;
    const eMinRaw = hasEnergy ? Math.min(...eVals) : 0;
    const eMaxRaw = hasEnergy ? Math.max(...eVals) : 1;
    const ePad = Math.max(0.002, (eMaxRaw - eMinRaw) * 0.25);
    const eLo = Math.max(0, eMinRaw - ePad);
    const eHi = eMaxRaw + ePad;
    const eSpan = Math.max(0.004, eHi - eLo);
    const YE = (v) => T + ((eHi - v) * (H - T - B)) / eSpan;

    const step = span > 44 ? 10 : span > 24 ? 4 : 2;
    for (let v = lo; v <= hi; v += step) {
      E('line', { x1: L, x2: W - R, y1: Y(v), y2: Y(v), stroke: '#1e293b' }, svg);
      E('text', { x: L - 8, y: Y(v) + 4, 'text-anchor': 'end', fill: '#64748b', 'font-size': 11 }, svg).textContent = v;
    }

    if (hasEnergy) {
      for (let k = 0; k <= 3; k++) {
        const ev = eLo + (eSpan * k) / 3;
        E('text', { x: W - R + 8, y: YE(ev) + 4, 'text-anchor': 'start', fill: '#818cf8', 'font-size': 10 }, svg)
          .textContent = ev.toFixed(3).replace('.', ',');
      }
      E('text', { x: W - 4, y: T - 6, 'text-anchor': 'end', fill: '#818cf8', 'font-size': 9 }, svg).textContent = 'kWh/mês';
    }

    const n = Math.min(4, pts.length);
    for (let k = 0; k < n; k++) {
      const i = n === 1 ? 0 : Math.round((k * (pts.length - 1)) / (n - 1));
      E('text', {
        x: X(i), y: H - 8,
        'text-anchor': k === 0 ? 'start' : k === n - 1 ? 'end' : 'middle',
        fill: '#64748b', 'font-size': 11,
      }, svg).textContent = fmtTime(pts[i].t);
    }

    const series = [
      ['soil', '#10b981', 'Umidade do Solo (%)', true, Y],
      ['temp', '#f59e0b', 'Temperatura (°C)', false, Y],
      ['hum', '#22d3ee', 'Umidade Ar (%)', false, Y],
      ['energyMonth', '#818cf8', 'Consumo Mensal (kWh)', false, YE],
    ];
    series.forEach(([k, col, , fill, yFn]) => {
      const P = pts.map((p, i) => (p[k] == null ? null : [X(i), yFn(p[k])])).filter(Boolean);
      if (!P.length) return;
      if (fill && P.length > 1) {
        E('path', { d: curve(P) + `L${P[P.length - 1][0]},${H - B}L${P[0][0]},${H - B}Z`, fill: 'rgba(16,185,129,.12)' }, svg);
      }
      if (P.length > 1) E('path', { d: curve(P), fill: 'none', stroke: col, 'stroke-width': 2 }, svg);
      P.forEach((p) => E('circle', { cx: p[0], cy: p[1], r: 3, fill: col, stroke: '#0f172a' }, svg));
    });

    if (compact) {
      const colW = W / 2;
      series.forEach(([, col, txt], i) => {
        const x = 10 + (i % 2) * colW;
        const y = 8 + Math.floor(i / 2) * 18;
        E('rect', { x, y, width: 14, height: 10, fill: col + '33', stroke: col, 'stroke-width': 2 }, svg);
        E('text', { x: x + 20, y: y + 9, fill: '#94a3b8', 'font-size': 10 }, svg).textContent = txt;
      });
    } else {
      const itemW = Math.min(185, (W - 24) / 4);
      const startX = Math.max(12, (W - itemW * 4) / 2);
      series.forEach(([, col, txt], i) => {
        const x = startX + i * itemW;
        E('rect', { x, y: 10, width: 24, height: 12, fill: col + '33', stroke: col, 'stroke-width': 2 }, svg);
        E('text', { x: x + 30, y: 20, fill: '#94a3b8', 'font-size': 11.5 }, svg).textContent = txt;
      });
    }
  }

  /* ---- Relatorio consolidado a partir dos Blocos Unificados ---- */
  function buildReportSummary() {
    const src = blocks.length
      ? blocks
      : (raw.length
        ? [{
          id: 0,
          at: 'Lote em andamento',
          n: raw.length,
          soil: raw.reduce((a, r) => a + (r.soil || 0), 0) / raw.length,
          temp: (() => { const v = raw.map((r) => r.temp).filter((x) => x != null); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; })(),
          hum: (() => { const v = raw.map((r) => r.hum).filter((x) => x != null); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; })(),
          energyMonth: (() => { const v = raw.map((r) => r.energyMonth).filter((x) => x != null); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : lastMonthlyKwh; })(),
          energyDelta: null,
        }]
        : []);

    const avgOf = (k) => {
      const v = src.map((b) => b[k]).filter((x) => typeof x === 'number' && Number.isFinite(x));
      return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null;
    };
    const totalSamples = src.reduce((a, b) => a + (b.n || 0), 0);
    const avgSoil = avgOf('soil');
    const avgTemp = avgOf('temp');
    const avgHum = avgOf('hum');
    const eVals = src.map((b) => b.energyMonth).filter((x) => typeof x === 'number' && Number.isFinite(x));
    const avgEnergyMonth = avgOf('energyMonth');
    const latestEnergyMonth = eVals.length ? eVals[eVals.length - 1] : (lastMonthlyKwh || null);
    const energyTrend = eVals.length >= 2 ? eVals[eVals.length - 1] - eVals[0] : 0;

    let note = 'Aguardando acúmulo de amostras para análise consolidada.';
    if (src.length) {
      const soilDesc = avgSoil == null ? 'sem leitura de solo' : avgSoil < soilOn ? 'solo predominantemente seco' : avgSoil > soilOff ? 'solo com alta retenção hídrica' : 'solo dentro da faixa ideal configurada';
      const tariff = calcMonthlyTariff(latestEnergyMonth || 0);
      const wTariff = calcMonthlyWaterCost(lastMonthlyWaterL || 0);
      const eDesc = latestEnergyMonth == null
        ? 'sem medição mensal de energia'
        : `energia mensal em ${latestEnergyMonth.toFixed(3).replace('.', ',')} kWh (${fmtBrl(tariff.total)} · ${tariff.dist.name} ${tariff.flag.label}) e água mensal de ${wTariff.liters.toFixed(1).replace('.', ',')} L (${fmtBrl(wTariff.total)} · ${wTariff.comp.name}), somando ${fmtBrl(tariff.total + wTariff.total)}`;
      note = `Análise de ${blocks.length ? `${blocks.length} bloco(s) unificado(s)` : 'lote parcial em andamento'} (${totalSamples} amostras): ${soilDesc}, com ${eDesc}${energyTrend > 0.0005 ? ` (acréscimo de +${energyTrend.toFixed(4).replace('.', ',')} kWh entre os blocos)` : ''}.`;
    }

    return { isPreview: !blocks.length, count: blocks.length, totalSamples, avgSoil, avgTemp, avgHum, avgEnergyMonth, latestEnergyMonth, energyTrend, note };
  }

  function downloadFile(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function exportReportCsv() {
    const header = 'Bloco;DataHora;Amostras;MediaSoloPct;MediaTempC;MediaArPct;ConsumoMensalKwh';
    const rows = blocks.map((b) => [
      b.id,
      b.at,
      b.n,
      b.soil == null ? '' : b.soil.toFixed(1),
      b.temp == null ? '' : b.temp.toFixed(1),
      b.hum == null ? '' : b.hum.toFixed(1),
      b.energyMonth == null ? '' : b.energyMonth.toFixed(4),
    ].join(';'));
    const csv = '\uFEFF' + [header, ...rows].join('\n');
    downloadFile(`hortia-relatorio-blocos-${dayKey(0)}.csv`, csv, 'text/csv;charset=utf-8');
    log('Relatório CSV dos blocos unificados exportado.');
  }

  function exportReportTxt() {
    const rep = buildReportSummary();
    const tariff = calcMonthlyTariff(rep.latestEnergyMonth || 0);
    const wTariff = calcMonthlyWaterCost(lastMonthlyWaterL || 0);
    const lines = [
      '====================================================',
      '  HORTI.A (RAIZ TECH) - RELATÓRIO DE BLOCOS UNIFICADOS',
      '====================================================',
      `Gerado em: ${new Date().toLocaleString('pt-BR')}`,
      `Blocos consolidados: ${rep.count} / ${C.MAX_BLOCKS} (${rep.totalSamples} amostras)`,
      `Média Umidade do Solo: ${rep.avgSoil == null ? '--' : rep.avgSoil.toFixed(1) + '%'}`,
      `Média Temperatura do Ar: ${rep.avgTemp == null ? '--' : rep.avgTemp.toFixed(1) + ' °C'}`,
      `Média Umidade do Ar: ${rep.avgHum == null ? '--' : rep.avgHum.toFixed(1) + '%'}`,
      `Consumo Mensal de Energia: ${rep.latestEnergyMonth == null ? '--' : rep.latestEnergyMonth.toFixed(3).replace('.', ',') + ' kWh'}`,
      `Custo Energia (${tariff.dist.name} · ${tariff.flag.label}): ${fmtBrl(tariff.total)} (Verm. P1: ${fmtBrl(tariff.red1Total)} | Verm. P2: ${fmtBrl(tariff.red2Total)} | Taxas: ${fmtBrl(tariff.taxes)})`,
      `Custo Água (${wTariff.comp.name} · ${wTariff.liters.toFixed(1).replace('.', ',')} L): ${fmtBrl(wTariff.total)} (R$ ${wTariff.perLiter.toFixed(5).replace('.', ',')}/L | Encargos: ${fmtBrl(wTariff.charges)})`,
      `Custo Mensal Total (Energia + Água): ${fmtBrl(tariff.total + wTariff.total)}`,
      '',
      'PARECER:',
      rep.note,
      '',
      'DETALHAMENTO POR BLOCO:',
    ];
    if (!blocks.length) {
      lines.push(`Nenhum bloco fechado ainda (progresso atual: ${raw.length}/${C.BATCH} amostras).`);
    } else {
      blocks.forEach((b) => {
        lines.push(
          `[Bloco ${b.id} - ${b.at}] ${b.n} amostras | Solo: ${b.soil == null ? '--' : b.soil.toFixed(1)}% | Temp: ${b.temp == null ? '--' : b.temp.toFixed(1)}°C | Ar: ${b.hum == null ? '--' : b.hum.toFixed(1)}% | Consumo Mensal: ${b.energyMonth == null ? '--' : b.energyMonth.toFixed(3).replace('.', ',') + ' kWh'}`,
        );
      });
    }
    downloadFile(`hortia-relatorio-${dayKey(0)}.txt`, lines.join('\n'), 'text/plain;charset=utf-8');
    log('Relatório TXT dos blocos unificados baixado.');
  }

  /* ---- Historico & Relatorio ---- */
  function openHist() {
    const body = $('modalBody');
    body.textContent = '';

    const rep = buildReportSummary();
    const repBox = document.createElement('div');
    repBox.className = 'rep-box';

    const repHead = document.createElement('div');
    repHead.className = 'row';
    const repTitle = document.createElement('strong');
    repTitle.textContent = rep.isPreview ? 'Relatório Parcial (lote atual em andamento)' : 'Relatório Consolidado dos Blocos Unificados';
    const repTag = document.createElement('span');
    repTag.className = 'pill ' + (rep.isPreview ? 'warn' : 'ok');
    repTag.textContent = `${rep.totalSamples} AMOSTRAS`;
    repHead.append(repTitle, repTag);

    const repGrid = document.createElement('div');
    repGrid.className = 'rep-grid';
    [
      ['Média Solo', rep.avgSoil == null ? '--' : `${rep.avgSoil.toFixed(1)}%`, 'g'],
      ['Média Temp / Ar', `${rep.avgTemp == null ? '--' : rep.avgTemp.toFixed(1) + '°C'} · ${rep.avgHum == null ? '--' : rep.avgHum.toFixed(0) + '%'}`, 'a'],
      ['Consumo Mensal', rep.latestEnergyMonth == null ? '--' : `${rep.latestEnergyMonth.toFixed(3).replace('.', ',')} kWh`, 'i'],
      ['Blocos Ativos', `${rep.count} / ${C.MAX_BLOCKS}`, 'c'],
    ].forEach(([lbl, val, cls]) => {
      const k = document.createElement('div');
      k.className = 'rep-kpi';
      const s = document.createElement('span'); s.className = 'e-lbl'; s.textContent = lbl;
      const v = document.createElement('strong'); v.className = cls; v.textContent = val;
      k.append(s, v);
      repGrid.append(k);
    });

    const note = document.createElement('p');
    note.className = 'rep-note';
    note.textContent = rep.note;

    repBox.append(repHead, repGrid, note);
    body.append(repBox);

    if (!blocks.length) {
      const p = document.createElement('p');
      p.className = 'sub';
      p.style.marginTop = '12px';
      p.textContent = `Nenhum registro unificado fechado ainda (acumule ${C.BATCH} amostras; progresso atual: ${raw.length}/${C.BATCH}).`;
      body.append(p);
    }
    blocks.forEach((b) => {
      const d = document.createElement('div'); d.className = 'blk';
      const h = document.createElement('div'); h.className = 'row';
      const t = document.createElement('b'); t.textContent = 'Registro Unificado ' + b.id;
      const s = document.createElement('span'); s.className = 'sub'; s.textContent = b.at;
      h.append(t, s);
      const p = document.createElement('p'); p.className = 'sub';
      const eTxt = b.energyMonth == null ? '--' : `${b.energyMonth.toFixed(3).replace('.', ',')} kWh`;
      p.textContent = `${b.n} amostras | Solo: ${b.soil == null ? '--' : b.soil.toFixed(1)}% | Temp: ${b.temp == null ? '--' : b.temp.toFixed(1)}°C | Ar: ${b.hum == null ? '--' : b.hum.toFixed(1)}% | Consumo Mensal: ${eTxt}`;
      d.append(h, p);
      body.append(d);
    });
    $('modal').hidden = false;
  }

  /* ---- Cold Start Probe ---- */
  async function wakeBackend() {
    const startedAt = Date.now();
    let attempt = 0;
    while (running && (!sock || !sock.connected) && Date.now() - startedAt < C.WAKE_MAX_MS) {
      attempt += 1;
      const ctrl = new AbortController();
      const abort = setTimeout(() => ctrl.abort(), 15000);
      try {
        const res = await fetch(`${C.BACKEND_URL}/health`, { signal: ctrl.signal, cache: 'no-store' });
        if (res.ok) {
          const health = await res.json();
          if (!health.mqttConnected && (!sock || !sock.connected)) {
            setBanner('Servidor ativo. Aguardando conexão com o broker MQTT.');
          }
          return;
        }
      } catch { /* servidor acordando */ } finally { clearTimeout(abort); }
      await sleep(Math.min(2000 * attempt, 8000));
    }
  }

  /* ---- Conexao / Simulacao ---- */
  function stopRuntime() {
    running = false;
    timers.forEach((id) => { clearTimeout(id); clearInterval(id); });
    timers = [];
    if (sock) {
      sock.removeAllListeners();
      sock.close();
      sock = null;
    }
  }

  function startRuntime() {
    if (running) return;
    running = true;
    lastRx = 0;
    lastSnapshotAt = 0;
    hasConnectedOnce = false;
    isFrozen = false;

    loadHistory();
    $('btnSimRain').hidden = !isDemo;
    paintSoilLimits();
    counters();
    timers.push(setInterval(linkState, 2000));

    if (isDemo) {
      seedDemoEnergyHistory();
      paintPump();
      setSolarMode('AI', false);
      paintSolar(solarAngle, null, null);
      paintClimate();
      draw();
      linkState();
      setControlsEnabled(true);
      loadRainFallback();
      const tick = () => {
        const flowMlS = (C.VALVE_FLOW_LPM * 1000) / 60;
        sim.rain = sim.rainBurst ? 85 : 25;
        sim.airTemp = sim.rainBurst ? 24.5 + Math.random() * 0.8 : 29.0 + Math.random() * 1.4;
        sim.airHum = sim.rainBurst ? 82 + Math.random() * 3 : 60 + Math.random() * 4;
        rainProb = sim.rain;
        const simMm = sim.rainBurst ? 18.5 : 0.4;
        const simNow = sim.rainBurst ? 5.2 : 0;
        const simWind = sim.rainBurst ? 28 + Math.round(Math.random() * 4) : 13 + Math.round(Math.random() * 3);
        openMeteo = {
          temp: sim.airTemp,
          hum: sim.airHum,
          rain: sim.rain,
          rainMm: simMm,
          rainNowMm: simNow,
          intensity: classifyRainIntensity(simMm, simNow, sim.rain),
          wind: simWind,
          at: Date.now(),
        };

        const rule = evaluateRainRule(sim.rain, sim.airTemp, sim.airHum);
        sim.soil = Math.max(12, Math.min(92, sim.soil + (sim.on ? 2.4 : -0.7) + (Math.random() - 0.5) * 0.6));
        if (sim.on) {
          const added = flowMlS * (C.PERIOD / 1000);
          sim.ml += added;
          sim.cycleMl += added;
        } else {
          sim.cycleMl = 0;
        }

        if (mode === 'AI') {
          if (rule.blocked) sim.on = false;
          else if (sim.soil <= soilOn) sim.on = true;
          else if (sim.soil >= soilOff) sim.on = false;
        }

        if (solarMode === 'AI') {
          sim.angle += sim.sunDir * 3;
          if (sim.angle >= 145) sim.sunDir = -1;
          if (sim.angle <= 35) sim.sunDir = 1;
        }

        const dtHours = C.PERIOD / 3600000;
        const alignEff = Math.max(0.45, 1 - Math.abs(sim.angle - 95) / 140);
        const genW = (sim.rainBurst ? 5.2 : 16.8) * alignEff;
        const pumpW = sim.on ? 12.0 : 0.0;
        const totalLoadW = pumpW + 1.5;
        const dProd = (genW * dtHours) / 1000;
        const dPump = (pumpW * dtHours) / 1000;
        const dUsed = (totalLoadW * dtHours) / 1000;
        sim.producedKwh += dProd;
        sim.pumpKwh += dPump;
        sim.usedKwh += dUsed;
        sim.storedKwh = Math.max(0, Math.min(0.084, sim.storedKwh + (dProd - dUsed)));

        ingest({
          deviceId: 'esp32-demo',
          soil: { type: 'resistive_yl69', raw: Math.round(4095 - sim.soil * 27), pct: sim.soil, fault: false, faultReason: null },
          air: { temp: sim.airTemp, hum: sim.airHum, fault: false },
          relay: {
            on: sim.on,
            mode: mode === 'AI' ? 'auto' : 'manual',
            remainingS: sim.on ? 60 : 0,
            restS: 0,
            totalMl: sim.ml,
            cycleMl: sim.cycleMl,
            flowLpm: C.VALVE_FLOW_LPM,
            flowMlS,
            rainBlocked: rule.blocked,
            rainIndex: rule.index,
            rainProb: sim.rain,
          },
          solar: {
            angle: sim.angle,
            mode: solarMode === 'AI' ? 'auto' : 'manual',
            left: 1900 + Math.round((sim.angle - 90) * 6),
            right: 1900 - Math.round((sim.angle - 90) * 6),
            energy: {
              genW: Number(genW.toFixed(1)),
              pumpW: Number(pumpW.toFixed(1)),
              producedKwh: Number(sim.producedKwh.toFixed(4)),
              pumpKwh: Number(sim.pumpKwh.toFixed(4)),
              storedKwh: Number(sim.storedKwh.toFixed(4)),
              usedKwh: Number(sim.usedKwh.toFixed(4)),
              batteryPct: Math.round((sim.storedKwh / 0.084) * 100),
            },
          },
        }, rule);
      };
      tick();
      timers.push(setInterval(tick, C.PERIOD));
      return;
    }

    // Modo Plataforma Normal (sem ser Demo):
    // - Se ja recebeu dados da ESP32 antes, restaura e CONGELA na ultima atualizacao ate reconectar.
    // - Se nunca conectou a ESP32, abre com leituras ZERADAS aguardando conexao.
    setControlsEnabled(false);
    const savedSnap = store.get('horti.lastSnapshot', null);
    if (savedSnap && savedSnap.payload && typeof savedSnap.payload === 'object') {
      isFrozen = false;
      ingest(savedSnap.payload, savedSnap.rainRule, { frozenRestore: true, at: savedSnap.at || Date.now() });
      linkState();
    } else {
      paintZeroState();
      linkState();
      setBanner('Plataforma pronta e aguardando conexão da ESP32 (leituras mantidas zeradas até receber telemetria).');
    }

    // Busca probabilidade de chuva na Open-Meteo imediatamente (funciona mesmo sem ESP32 conectada)
    loadRainFallback();
    timers.push(setInterval(() => { if (Date.now() - rainAt > 20 * 60000) loadRainFallback(); }, 60000));

    if (!C.BACKEND_URL || typeof io !== 'function') {
      log('Backend não configurado: painel mantido em espera.', 'warn');
      return;
    }

    sock = io(C.BACKEND_URL, {
      auth: { token: session ? session.token : '' },
      reconnection: true,
      reconnectionDelay: 1000,
      reconnectionDelayMax: 10000,
      timeout: 20000,
    });

    sock.on('connect', () => {
      setControlsEnabled(true);
      if (!hasConnectedOnce) {
        setBanner('Conectado ao servidor. Aguardando primeira telemetria da ESP32 (leituras zeradas).');
      }
      linkState();
      log('Conectado ao servidor HORTI.A.');
      syncFromDatabase();
    });
    sock.on('disconnect', (reason) => {
      setControlsEnabled(false);
      linkState();
      log(`Conexão encerrada (${reason}).`, 'warn');
    });
    sock.on('connect_error', (err) => {
      if (err && /unauthorized/i.test(err.message) && !(session && session.localAuth)) {
        log('Sessão expirada. Faça login novamente.', 'error');
        logout('Sessão expirada. Entre novamente.');
        return;
      }
      linkState();
    });
    sock.on('weather_update', (w) => {
      if (!w || typeof w.rain !== 'number') return;
      rainProb = w.rain;
      rainAt = Date.now();
      openMeteo = {
        temp: typeof w.temp === 'number' && Number.isFinite(w.temp) ? w.temp : openMeteo.temp,
        hum: typeof w.hum === 'number' && Number.isFinite(w.hum) ? w.hum : openMeteo.hum,
        rain: w.rain,
        rainMm: typeof w.rainMm === 'number' && Number.isFinite(w.rainMm) ? w.rainMm : openMeteo.rainMm,
        rainNowMm: typeof w.rainNowMm === 'number' && Number.isFinite(w.rainNowMm) ? w.rainNowMm : openMeteo.rainNowMm,
        intensity: typeof w.intensity === 'string' ? w.intensity : classifyRainIntensity(w.rainMm, w.rainNowMm, w.rain),
        wind: typeof w.wind === 'number' && Number.isFinite(w.wind) ? w.wind : openMeteo.wind,
        at: rainAt,
      };
      paintClimate();
    });
    sock.on('telemetry_update', (ev) => {
      if (ev && ev.payload && typeof ev.payload === 'object') {
        if (ev.regional) regionalSummary = ev.regional;
        ingest(ev.payload, ev.rainRule);
      }
    });
    sock.on('block_created', (blk) => {
      if (!blk || typeof blk !== 'object' || !Number.isFinite(blk.id)) return;
      if (!blocks.some((b) => b.id === blk.id)) {
        blocks.push(blk);
        if (blocks.length > C.MAX_BLOCKS) blocks.shift();
        seq = Math.max(seq, blk.id);
        store.set(prefixKey('blocks'), blocks);
        store.set(prefixKey('seq'), seq);
        counters();
      }
    });
    sock.on('settings_update', (st) => {
      applyRemoteSettings(st);
    });
    sock.on('command_ack', (ack) => {
      if (ack && ack.ok) log(`Comando confirmado: ${ack.action}.`);
      else log(`Comando rejeitado${ack && ack.error ? `: ${ack.error}` : ''}.`, 'error');
    });

    syncFromDatabase();
    wakeBackend();
  }

  /* ---- Sincronizacao com o Banco de Dados (Backend REST API) ---- */
  function applyRemoteSettings(st) {
    if (!st || typeof st !== 'object') return;
    if (st.soilLimits && !draggingTick) {
      const sOn = Math.round(Number(st.soilLimits.on));
      const sOff = Math.round(Number(st.soilLimits.off));
      if (Number.isFinite(sOn) && Number.isFinite(sOff) && sOff - sOn >= 10) {
        soilOn = Math.max(5, Math.min(85, sOn));
        soilOff = Math.max(soilOn + 10, Math.min(95, sOff));
        store.set(prefixKey('limits'), { on: soilOn, off: soilOff });
        paintSoilLimits();
      }
    }
    if (st.tariff && typeof st.tariff === 'object') {
      if (ENERGY_DISTRIBUTORS[st.tariff.dist]) selectedDist = st.tariff.dist;
      if (TARIFF_FLAGS[st.tariff.flag]) selectedFlag = st.tariff.flag;
      if (WATER_COMPANIES[st.tariff.waterComp]) selectedWaterComp = st.tariff.waterComp;
      if (st.tariff.waterTaxMode === 'full' || st.tariff.waterTaxMode === 'water_only') {
        selectedWaterTaxMode = st.tariff.waterTaxMode;
      }
      if ($('energyDist')) $('energyDist').value = selectedDist;
      if ($('energyFlag')) $('energyFlag').value = selectedFlag;
      if ($('waterComp')) $('waterComp').value = selectedWaterComp;
      if ($('waterTaxMode')) $('waterTaxMode').value = selectedWaterTaxMode;
      store.set(prefixKey('tariff'), {
        dist: selectedDist,
        flag: selectedFlag,
        waterComp: selectedWaterComp,
        waterTaxMode: selectedWaterTaxMode,
      });
      paintMonthlyTariff(lastMonthlyKwh);
      paintMonthlyWaterCost(lastMonthlyWaterL);
    }
    if (st.devices && typeof st.devices === 'object') {
      const nextDevices = {};
      for (const [id, cfg] of Object.entries(st.devices)) {
        if (!deletedDevices.includes(id) && cfg && typeof cfg === 'object') {
          nextDevices[id] = cfg;
        }
      }
      if (!nextDevices['esp32-001']) {
        nextDevices['esp32-001'] = deviceConfigs['esp32-001'] || { name: 'Canteiro 01 · Principal', crop: 'Alface / Folhosas', soilOn: 20, soilOff: 85 };
      }
      deviceConfigs = nextDevices;
      renderDevicesUI();
      paintRegional();
    }
  }

  let dbSyncInFlight = false;
  async function syncFromDatabase() {
    if (isDemo || !C.BACKEND_URL || !session || !session.token || session.localAuth || dbSyncInFlight) return;
    dbSyncInFlight = true;
    const ctrl = new AbortController();
    const abort = setTimeout(() => ctrl.abort(), 10000);
    try {
      const res = await fetch(`${C.BACKEND_URL}/api/bootstrap`, {
        headers: { Authorization: `Bearer ${session.token}` },
        signal: ctrl.signal,
        cache: 'no-store',
      });
      if (!res.ok) return;
      const data = await res.json();
      if (!data || !data.ok) return;

      if (data.settings) applyRemoteSettings(data.settings);
      if (data.devices && typeof data.devices === 'object') {
        for (const [id, snap] of Object.entries(data.devices)) {
          if (deletedDevices.includes(id)) continue;
          if (snap && snap.payload) {
            devicesMap[id] = {
              payload: snap.payload,
              rainRule: snap.rainRule || null,
              at: Date.parse(snap.receivedAt) || Date.now(),
            };
          }
        }
      }
      if (data.regional) regionalSummary = data.regional;
      paintRegional();
      renderDevicesUI();

      if (data.energyDays && typeof data.energyDays === 'object') {
        for (const [k, v] of Object.entries(data.energyDays)) {
          const n = Number(v);
          if (Number.isFinite(n) && n > (Number(energyDays[k]) || 0)) energyDays[k] = n;
        }
        pruneOldEnergyDays();
        store.set(prefixKey('energyDays'), energyDays);
        lastMonthlyKwh = Math.max(lastMonthlyKwh, sumEnergyWindow(30));
        paintMonthlyTariff(lastMonthlyKwh);
      }

      if (data.waterDays && typeof data.waterDays === 'object') {
        for (const [k, v] of Object.entries(data.waterDays)) {
          const n = Number(v);
          if (Number.isFinite(n) && n > (Number(waterDays[k]) || 0)) waterDays[k] = n;
        }
        pruneOldWaterDays();
        store.set(prefixKey('waterDays'), waterDays);
        lastMonthlyWaterL = Math.max(lastMonthlyWaterL, sumWaterWindow(30));
        paintMonthlyWaterCost(lastMonthlyWaterL);
      }

      if (Array.isArray(data.blocks) && data.blocks.length) {
        blocks = data.blocks.slice(-C.MAX_BLOCKS);
        seq = Math.max(seq, Number(data.seq) || blocks[blocks.length - 1].id || 0);
        store.set(prefixKey('blocks'), blocks);
        store.set(prefixKey('seq'), seq);
      }

      if (Array.isArray(data.raw) && data.raw.length && (raw.length === 0 || data.raw.length > raw.length)) {
        raw = data.raw.slice(-C.BATCH);
        store.set(prefixKey('raw'), raw);
      }

      if (data.weather && typeof data.weather.rain === 'number') {
        rainProb = data.weather.rain;
        rainAt = Date.parse(data.weather.at) || Date.now();
        openMeteo = {
          temp: typeof data.weather.temp === 'number' ? data.weather.temp : openMeteo.temp,
          hum: typeof data.weather.hum === 'number' ? data.weather.hum : openMeteo.hum,
          rain: data.weather.rain,
          rainMm: typeof data.weather.rainMm === 'number' ? data.weather.rainMm : openMeteo.rainMm,
          rainNowMm: typeof data.weather.rainNowMm === 'number' ? data.weather.rainNowMm : openMeteo.rainNowMm,
          intensity: typeof data.weather.intensity === 'string' ? data.weather.intensity : openMeteo.intensity,
          wind: typeof data.weather.wind === 'number' ? data.weather.wind : openMeteo.wind,
          at: rainAt,
        };
        paintClimate();
      }

      if (!lastRx && data.lastTelemetry && data.lastTelemetry.payload) {
        isFrozen = false;
        ingest(data.lastTelemetry.payload, data.lastTelemetry.rainRule, {
          frozenRestore: true,
          at: Date.parse(data.lastTelemetry.receivedAt) || Date.now(),
        });
      }

      counters();
      draw();
      linkState();

      if (data.db && data.db.connected) {
        const drv = data.db.driver === 'postgres' ? 'PostgreSQL' : 'Local';
        log(`Banco de dados sincronizado (${drv} · ${data.db.telemetryCount || 0} amostras · ${data.db.blocksCount || 0} blocos).`);
      }
    } catch { /* backend pode estar acordando; sincroniza novamente ao conectar Socket.io */ }
    finally {
      clearTimeout(abort);
      dbSyncInFlight = false;
    }
  }

  async function pushSettingsToDb(patch) {
    if (isDemo || !C.BACKEND_URL || !session || !session.token || session.localAuth) return;
    try {
      await fetch(`${C.BACKEND_URL}/api/settings`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${session.token}`,
        },
        body: JSON.stringify(patch),
      });
    } catch { /* salva localmente e sincroniza na proxima conexao */ }
  }

  /* ---- Controle de tentativas (8 tentativas / bloqueio 40 min) ---- */
  let lockTimer = null;

  function readGuardState() {
    let fromLs = null;
    try { fromLs = cipher.unpack(localStorage.getItem(GUARD_STORAGE_KEY)); } catch { /* noop */ }
    const fromCk = cipher.unpack(cookieStore.get('horti_g4'));
    const now = Date.now();
    const valid = [fromLs, fromCk].filter((s) => s && typeof s === 'object');
    let count = 0;
    let lockedUntil = 0;
    let lastAt = 0;
    for (const s of valid) {
      if (s.lockedUntil && now >= s.lockedUntil) continue;
      if (!s.lockedUntil && s.lastAt && now - s.lastAt >= LOCKOUT_MS) continue;
      if (Number.isFinite(s.count) && s.count > count) count = s.count;
      if (Number.isFinite(s.lockedUntil) && s.lockedUntil > lockedUntil) lockedUntil = s.lockedUntil;
      if (Number.isFinite(s.lastAt) && s.lastAt > lastAt) lastAt = s.lastAt;
    }
    if (lockedUntil > 0 && now >= lockedUntil) return { count: 0, lockedUntil: 0, lastAt: 0 };
    return { count, lockedUntil, lastAt };
  }

  function writeGuardState(st) {
    const packed = cipher.pack(st);
    try { localStorage.setItem(GUARD_STORAGE_KEY, packed); } catch { /* noop */ }
    cookieStore.set('horti_g4', packed, Math.ceil(LOCKOUT_MS / 1000) + 60);
  }

  function clearGuardState() {
    try { localStorage.removeItem(GUARD_STORAGE_KEY); } catch { /* noop */ }
    cookieStore.clear('horti_g4');
    clearInterval(lockTimer);
    lockTimer = null;
  }

  function fmtCountdown(ms) {
    const totalSec = Math.max(0, Math.ceil(ms / 1000));
    const min = Math.floor(totalSec / 60);
    const sec = totalSec % 60;
    return `${String(min).padStart(2, '0')}:${String(sec).padStart(2, '0')}`;
  }

  function setLoginInputsLocked(locked) {
    $('loginUser').disabled = locked;
    $('loginPass').disabled = locked;
    $('btnTogglePass').disabled = locked;
    $('btnLogin').disabled = locked;
    $('btnLoginDemo').disabled = locked;
  }

  function applyLockoutUI() {
    clearInterval(lockTimer);
    lockTimer = null;
    const st = readGuardState();
    const now = Date.now();
    if (st.lockedUntil > now) {
      setLoginInputsLocked(true);
      const paintTick = () => {
        const left = st.lockedUntil - Date.now();
        if (left <= 0) {
          clearGuardState();
          setLoginInputsLocked(false);
          $('loginErr').hidden = true;
          return;
        }
        showLoginError(`Limite de ${MAX_LOGIN_ATTEMPTS} tentativas atingido. Aguarde ${fmtCountdown(left)} para tentar novamente.`);
      };
      paintTick();
      lockTimer = setInterval(paintTick, 1000);
      return true;
    }
    setLoginInputsLocked(false);
    return false;
  }

  function recordLocalFailure() {
    const now = Date.now();
    const prev = readGuardState();
    const count = prev.count + 1;
    const lockedUntil = count >= MAX_LOGIN_ATTEMPTS ? now + LOCKOUT_MS : 0;
    writeGuardState({ count, lockedUntil, lastAt: now });
    if (lockedUntil > now) {
      applyLockoutUI();
      return { locked: true, remaining: 0 };
    }
    return { locked: false, remaining: Math.max(0, MAX_LOGIN_ATTEMPTS - count) };
  }

  function syncRemoteGuard(data) {
    if (!data || typeof data !== 'object') return;
    const now = Date.now();
    if (data.locked && Number.isFinite(data.retryAfterMs) && data.retryAfterMs > 0) {
      writeGuardState({ count: MAX_LOGIN_ATTEMPTS, lockedUntil: now + data.retryAfterMs, lastAt: now });
      applyLockoutUI();
    } else if (Number.isFinite(data.attempts) && data.attempts > 0) {
      const cur = readGuardState();
      if (data.attempts > cur.count) {
        writeGuardState({ count: data.attempts, lockedUntil: cur.lockedUntil, lastAt: now });
      }
    }
  }

  async function probeRemoteLockStatus() {
    if (!C.BACKEND_URL) return;
    const ctrl = new AbortController();
    const abort = setTimeout(() => ctrl.abort(), 4000);
    try {
      const res = await fetch(`${C.BACKEND_URL}/api/login-status`, {
        headers: { 'X-Device-Id': DEVICE_ID },
        signal: ctrl.signal,
      });
      if (res.ok) syncRemoteGuard(await res.json());
    } catch { /* offline */ } finally { clearTimeout(abort); }
  }

  /* ---- Autenticacao (Login / Logout) ---- */
  function showLogin(errorMsg = '') {
    stopRuntime();
    $('appView').hidden = true;
    $('loginView').hidden = false;
    $('loginErr').hidden = !errorMsg;
    $('loginErr').textContent = errorMsg;
    if (!applyLockoutUI()) probeRemoteLockStatus();
  }

  function enterApp(sessData, demoMode) {
    clearInterval(lockTimer);
    lockTimer = null;
    session = sessData;
    isDemo = Boolean(demoMode);
    sess.set({ ...sessData, demo: isDemo });
    $('userBadge').textContent = sessData.user || 'OPERADOR';
    $('loginView').hidden = true;
    $('appView').hidden = false;
    startRuntime();
  }

  function logout(msg = '') {
    sess.clear();
    session = null;
    $('loginPass').value = '';
    $('loginPass').type = 'password';
    $('btnTogglePass').textContent = 'Ver';
    showLogin(msg);
  }

  async function checkLocalCredentials(user, password) {
    const normUser = String(user || '').trim().replace(/\s+/g, ' ').toUpperCase();
    const normPass = String(password || '').trim().toUpperCase();
    const digest = await sha256Hex(AUTH_SALT + normUser + '::' + normPass);
    return digest === AUTH_DIGEST;
  }

  function showLoginError(msg) {
    $('loginErr').textContent = msg;
    $('loginErr').hidden = false;
  }

  async function handleLogin(forceDemo) {
    if (applyLockoutUI()) return;

    const user = ($('loginUser').value || '').trim();
    const password = ($('loginPass').value || '').trim();
    $('loginErr').hidden = true;

    if (!user || !password) {
      showLoginError('Preencha o acesso e a senha para continuar.');
      return;
    }

    const displayUser = user.replace(/\s+/g, ' ').toUpperCase();

    if (forceDemo) {
      const ok = await checkLocalCredentials(user, password);
      if (!ok) {
        const res = recordLocalFailure();
        if (!res.locked) showLoginError(`Acesso ou senha inválidos. Restam ${res.remaining} tentativa(s).`);
        return;
      }
      clearGuardState();
      setBanner('');
      enterApp({ token: 'demo-local', user: displayUser, localAuth: true }, true);
      return;
    }

    // Modo Plataforma Normal (nunca redireciona para o simulador Demo)
    if (new URLSearchParams(location.search).has('demo') && window.history && history.replaceState) {
      const cleanUrl = new URL(location.href);
      cleanUrl.searchParams.delete('demo');
      history.replaceState(null, '', cleanUrl.pathname + cleanUrl.search + cleanUrl.hash);
    }

    if (!C.BACKEND_URL || typeof io !== 'function') {
      const ok = await checkLocalCredentials(user, password);
      if (!ok) {
        const res = recordLocalFailure();
        if (!res.locked) showLoginError(`Acesso ou senha inválidos. Restam ${res.remaining} tentativa(s).`);
        return;
      }
      clearGuardState();
      enterApp({ token: 'local-normal', user: displayUser, localAuth: true }, false);
      return;
    }

    $('btnLogin').disabled = true;
    $('btnLoginDemo').disabled = true;
    $('btnLogin').textContent = 'Autenticando...';
    const wakeNotice = setTimeout(() => {
      if ($('btnLogin').disabled) $('btnLogin').textContent = 'Acordando servidor...';
    }, 3000);
    const ctrl = new AbortController();
    const abort = setTimeout(() => ctrl.abort(), 15000);
    try {
      const res = await fetch(`${C.BACKEND_URL}/api/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Device-Id': DEVICE_ID },
        body: JSON.stringify({ enc: cipher.pack({ user, password }) }),
        signal: ctrl.signal,
      });
      const data = await res.json().catch(() => ({}));

      if (res.ok && data.ok && data.token) {
        clearGuardState();
        setBanner('');
        enterApp({ token: data.token, user: data.user || displayUser, expiresAt: data.expiresAt }, false);
        return;
      }

      if (res.status === 429) {
        syncRemoteGuard(data);
        if (!applyLockoutUI()) showLoginError(data.error || 'Limite de tentativas atingido. Aguarde 40 minutos.');
        return;
      }

      if (res.status === 401) {
        syncRemoteGuard(data);
        const local = recordLocalFailure();
        if (!local.locked) {
          const rem = Number.isFinite(data.remaining) ? Math.min(data.remaining, local.remaining) : local.remaining;
          showLoginError(`Acesso ou senha inválidos. Restam ${rem} tentativa(s).`);
        }
        return;
      }

      // Backend remoto ainda sem /api/login (404/5xx): valida localmente via SHA-256
      const ok = await checkLocalCredentials(user, password);
      if (!ok) {
        const local = recordLocalFailure();
        if (!local.locked) showLoginError(`Acesso ou senha inválidos. Restam ${local.remaining} tentativa(s).`);
        return;
      }
      clearGuardState();
      enterApp({ token: 'local-normal', user: displayUser, localAuth: true }, false);
    } catch {
      const ok = await checkLocalCredentials(user, password);
      if (!ok) {
        const local = recordLocalFailure();
        if (!local.locked) showLoginError(`Acesso ou senha inválidos. Restam ${local.remaining} tentativa(s).`);
        return;
      }
      clearGuardState();
      enterApp({ token: 'local-normal', user: displayUser, localAuth: true }, false);
    } finally {
      clearTimeout(wakeNotice);
      clearTimeout(abort);
      if (!applyLockoutUI()) {
        $('btnLogin').disabled = false;
        $('btnLoginDemo').disabled = false;
      }
      $('btnLogin').textContent = 'Entrar na plataforma';
    }
  }

  async function restoreSession() {
    const saved = sess.get();
    if (!saved || !saved.token) {
      showLogin();
      return;
    }
    if (saved.demo) {
      enterApp(saved, true);
      return;
    }
    if (saved.localAuth) {
      enterApp(saved, false);
      return;
    }
    try {
      const res = await fetch(`${C.BACKEND_URL}/api/me`, {
        headers: { Authorization: `Bearer ${saved.token}` },
      });
      if (res.ok) {
        enterApp(saved, false);
        return;
      }
    } catch { /* se rede cair, ainda mantém plataforma aberta congelada/zerada */
      enterApp(saved, false);
      return;
    }
    logout();
  }

  /* ---- Bind de eventos ---- */
  $('loginForm').addEventListener('submit', (e) => { e.preventDefault(); handleLogin(false); });
  $('btnLoginDemo').addEventListener('click', () => handleLogin(true));
  $('btnTogglePass').addEventListener('click', () => {
    const inp = $('loginPass');
    const showing = inp.type === 'text';
    inp.type = showing ? 'password' : 'text';
    $('btnTogglePass').textContent = showing ? 'Ver' : 'Ocultar';
  });
  $('btnLogout').addEventListener('click', () => logout());

  $('btnAi').addEventListener('click', () => setMode('AI', true));
  $('btnMan').addEventListener('click', () => setMode('MANUAL', true));
  $('btnPump').addEventListener('click', () => {
    if (pumpOn) {
      cmd('relay_off');
    } else {
      const rawSec = Number($('relaySeconds').value);
      const sec = Number.isFinite(rawSec) ? Math.max(5, Math.min(300, Math.round(rawSec))) : 60;
      $('relaySeconds').value = String(sec);
      cmd('relay_on', sec);
    }
  });

  document.querySelectorAll('.tab-btn[data-tab]').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });
  if ($('btnGoDevices')) $('btnGoDevices').addEventListener('click', () => switchTab('devices'));
  if ($('btnAddEsp')) {
    $('btnAddEsp').addEventListener('click', () => {
      const existing = Object.keys(deviceConfigs);
      let idx = 1;
      while (existing.includes(`esp32-${String(idx).padStart(3, '0')}`)) idx += 1;
      const newId = `esp32-${String(idx).padStart(3, '0')}`;
      deletedDevices = deletedDevices.filter((x) => x !== newId);
      store.set(prefixKey('deletedDevices'), deletedDevices);
      deviceConfigs[newId] = { name: `Canteiro ${String(idx).padStart(2, '0')}`, crop: 'Padrão HORTI.A', soilOn: 20, soilOff: 85 };
      activeDeviceId = newId;
      pushSettingsToDb({ devices: { [newId]: deviceConfigs[newId] } });
      renderDevicesUI();
      paintRegional();
      log(`Unidade ${newId} adicionada.`);
    });
  }
  if ($('btnRemoveEsp')) {
    $('btnRemoveEsp').addEventListener('click', () => {
      const allIds = Object.keys({ ...deviceConfigs, ...devicesMap });
      if (activeDeviceId === 'esp32-001' || allIds.length <= 1) return;
      const removedId = activeDeviceId;
      if (!deletedDevices.includes(removedId)) deletedDevices.push(removedId);
      store.set(prefixKey('deletedDevices'), deletedDevices);
      delete deviceConfigs[removedId];
      delete devicesMap[removedId];
      activeDeviceId = Object.keys(deviceConfigs)[0] || 'esp32-001';
      pushSettingsToDb({ devices: { [removedId]: null } });
      renderDevicesUI();
      paintRegional();
      log(`Unidade ${removedId} removida.`);
    });
  }
  if ($('btnSaveDevice')) {
    $('btnSaveDevice').addEventListener('click', () => {
      const name = ($('devNameInput').value || activeDeviceId).trim();
      const crop = $('devCropSelect').value;
      const sOn = Math.max(5, Math.min(85, Math.round(Number($('devSoilOnInput').value) || 20)));
      const sOff = Math.max(sOn + 10, Math.min(95, Math.round(Number($('devSoilOffInput').value) || 85)));
      deviceConfigs[activeDeviceId] = { name, crop, soilOn: sOn, soilOff: sOff };
      pushSettingsToDb({ devices: { [activeDeviceId]: deviceConfigs[activeDeviceId] } });
      cmdForDevice(activeDeviceId, 'soil_limits', { on: sOn, off: sOff });
      renderDevicesUI();
      paintRegional();
      log(`Cultura de ${activeDeviceId} salva: ${crop} (${sOn}%–${sOff}%).`);
    });
  }
  if ($('btnDevAi')) $('btnDevAi').addEventListener('click', () => cmdForDevice(activeDeviceId, 'relay_auto'));
  if ($('btnDevOpen')) $('btnDevOpen').addEventListener('click', () => cmdForDevice(activeDeviceId, 'relay_on', 60));
  if ($('btnDevClose')) $('btnDevClose').addEventListener('click', () => cmdForDevice(activeDeviceId, 'relay_off'));

  $('btnSolarAi').addEventListener('click', () => setSolarMode('AI', true));
  $('btnSolarMan').addEventListener('click', () => setSolarMode('MANUAL', true));
  $('btnSolarStop').addEventListener('click', () => {
    cmd('solar_stop');
    if (solarMode !== 'MANUAL') setSolarMode('MANUAL', false);
    paintSolarStopped();
  });
  $('solarRange').addEventListener('input', (e) => {
    $('solarOut').textContent = e.target.value;
    paintSolar(Number(e.target.value), null, null);
  });
  $('btnSolarSet').addEventListener('click', () => cmd('solar_set', Number($('solarRange').value)));

  /* ---- Arraste dos limites de umidade do solo (mouse, toque e teclado) ---- */
  function pctFromPointer(clientX) {
    const rect = $('soilMeter').getBoundingClientRect();
    if (!rect.width) return 50;
    return Math.round(((clientX - rect.left) / rect.width) * 100);
  }

  function applyDragValue(which, pct) {
    if (which === 'on') soilOn = Math.max(5, Math.min(soilOff - 10, pct));
    else soilOff = Math.min(95, Math.max(soilOn + 10, pct));
    paintSoilLimits();
  }

  function bindTickDrag(el, which) {
    el.addEventListener('pointerdown', (e) => {
      e.preventDefault();
      e.stopPropagation();
      draggingTick = which;
      el.classList.add('dragging');
      if (el.setPointerCapture) el.setPointerCapture(e.pointerId);
    });
    el.addEventListener('pointermove', (e) => {
      if (draggingTick !== which) return;
      applyDragValue(which, pctFromPointer(e.clientX));
    });
    const finish = (e) => {
      if (draggingTick !== which) return;
      draggingTick = null;
      el.classList.remove('dragging');
      if (el.releasePointerCapture && el.hasPointerCapture && el.hasPointerCapture(e.pointerId)) {
        el.releasePointerCapture(e.pointerId);
      }
      commitSoilLimits(true);
    };
    el.addEventListener('pointerup', finish);
    el.addEventListener('pointercancel', finish);
    el.addEventListener('keydown', (e) => {
      const step = e.shiftKey ? 5 : 1;
      if (e.key === 'ArrowLeft' || e.key === 'ArrowDown') {
        e.preventDefault();
        applyDragValue(which, (which === 'on' ? soilOn : soilOff) - step);
        commitSoilLimits(true);
      } else if (e.key === 'ArrowRight' || e.key === 'ArrowUp') {
        e.preventDefault();
        applyDragValue(which, (which === 'on' ? soilOn : soilOff) + step);
        commitSoilLimits(true);
      }
    });
  }

  bindTickDrag($('tickOn'), 'on');
  bindTickDrag($('tickOff'), 'off');

  $('soilMeter').addEventListener('pointerdown', (e) => {
    if (e.target === $('tickOn') || e.target === $('tickOff')) return;
    const pct = pctFromPointer(e.clientX);
    const which = Math.abs(pct - soilOn) <= Math.abs(pct - soilOff) ? 'on' : 'off';
    applyDragValue(which, pct);
    commitSoilLimits(true);
  });

  $('cropPreset').addEventListener('change', (e) => {
    const val = e.target.value;
    if (val === 'custom') return;
    const [onStr, offStr] = val.split(',');
    const onN = Number(onStr), offN = Number(offStr);
    if (Number.isFinite(onN) && Number.isFinite(offN) && offN - onN >= 10) {
      soilOn = onN;
      soilOff = offN;
      commitSoilLimits(true);
    }
  });

  $('btnSimRain').addEventListener('click', () => {
    sim.rainBurst = !sim.rainBurst;
    $('btnSimRain').textContent = sim.rainBurst ? 'Voltar para tempo seco (25%)' : 'Simular chuva forte (85%)';
    log(sim.rainBurst ? '[DEMO] Simulando chuva forte (85%) + clima úmido/ameno.' : '[DEMO] Voltando para clima seco (25%).');
  });

  function saveTariffPrefs() {
    const tariff = {
      dist: selectedDist,
      flag: selectedFlag,
      waterComp: selectedWaterComp,
      waterTaxMode: selectedWaterTaxMode,
    };
    store.set(prefixKey('tariff'), tariff);
    pushSettingsToDb({ tariff });
  }

  $('energyDist').addEventListener('change', (e) => {
    selectedDist = e.target.value;
    saveTariffPrefs();
    paintMonthlyTariff(lastMonthlyKwh);
  });
  $('energyFlag').addEventListener('change', (e) => {
    selectedFlag = e.target.value;
    saveTariffPrefs();
    paintMonthlyTariff(lastMonthlyKwh);
  });
  $('waterComp').addEventListener('change', (e) => {
    selectedWaterComp = e.target.value;
    saveTariffPrefs();
    paintMonthlyWaterCost(lastMonthlyWaterL);
  });
  $('waterTaxMode').addEventListener('change', (e) => {
    selectedWaterTaxMode = e.target.value;
    saveTariffPrefs();
    paintMonthlyWaterCost(lastMonthlyWaterL);
  });

  $('btnHist').addEventListener('click', openHist);
  $('btnExportCsv').addEventListener('click', exportReportCsv);
  $('btnExportTxt').addEventListener('click', exportReportTxt);
  $('btnClose').addEventListener('click', () => { $('modal').hidden = true; });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') $('modal').hidden = true; });
  window.addEventListener('resize', draw);

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && running && sock && !sock.connected) sock.connect();
  });
  window.addEventListener('online', () => {
    if (running && sock && !sock.connected) sock.connect();
  });
  window.addEventListener('pagehide', () => { if (sock) sock.close(); });
  window.addEventListener('pageshow', (e) => {
    if (e.persisted && session && !running) startRuntime();
  });

  /* ---- Instalacao PWA (Aplicativo no PC e Celular) ---- */
  let deferredInstallPrompt = null;
  const isStandaloneApp = () => (
    (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) ||
    window.navigator.standalone === true
  );
  const isIosDevice = () => /iphone|ipad|ipod/i.test(navigator.userAgent || '');
  const isSecureInstallCtx = location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1';

  function updateInstallButtons() {
    const canShow = !isStandaloneApp() && (Boolean(deferredInstallPrompt) || isSecureInstallCtx);
    if ($('btnInstallLogin')) $('btnInstallLogin').hidden = !canShow;
    if ($('btnInstallApp')) $('btnInstallApp').hidden = !canShow;
  }

  function showInstallHelp(msg) {
    if ($('installHint')) {
      $('installHint').textContent = msg;
      $('installHint').hidden = false;
    }
    if (running) {
      setBanner(msg);
      log(msg);
    }
  }

  async function triggerInstallApp() {
    if (deferredInstallPrompt) {
      const promptEv = deferredInstallPrompt;
      deferredInstallPrompt = null;
      try {
        await promptEv.prompt();
        const choice = await promptEv.userChoice;
        if (choice && choice.outcome === 'accepted') {
          showInstallHelp('Instalação do aplicativo HORTI.A iniciada!');
          updateInstallButtons();
        }
      } catch { /* cancelado pelo navegador */ }
      return;
    }
    if (isIosDevice()) {
      showInstallHelp('No iPhone/iPad (Safari): toque em Compartilhar e escolha "Adicionar à Tela de Início".');
    } else if (location.protocol === 'file:') {
      showInstallHelp('Para instalar como aplicativo, abra via link do Netlify (HTTPS) ou por http://127.0.0.1:8888/.');
    } else {
      showInstallHelp('No Chrome ou Edge: clique no ícone de instalação na barra de endereço (ou Menu ⋮ → "Instalar HORTI.A").');
    }
  }

  if ($('btnInstallLogin')) $('btnInstallLogin').addEventListener('click', triggerInstallApp);
  if ($('btnInstallApp')) $('btnInstallApp').addEventListener('click', triggerInstallApp);

  window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    deferredInstallPrompt = e;
    updateInstallButtons();
  });

  window.addEventListener('appinstalled', () => {
    deferredInstallPrompt = null;
    updateInstallButtons();
    if ($('installHint')) $('installHint').hidden = true;
    log('Aplicativo HORTI.A instalado com sucesso!');
  });

  if ('serviceWorker' in navigator && isSecureInstallCtx) {
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }
  updateInstallButtons();

  switchTab('overview');
  paintRegional();
  renderDevicesUI();
  restoreSession();
})();
