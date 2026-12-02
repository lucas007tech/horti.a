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

  let rainProb = null;
  let rainAt = 0;
  let openMeteo = { temp: null, hum: null, rain: null, at: 0 };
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
  };

  function prefixKey(name) {
    return (isDemo ? 'horti.demo.' : 'horti.') + name;
  }

  function loadHistory() {
    raw = store.get(prefixKey('raw'), []);
    blocks = store.get(prefixKey('blocks'), []);
    seq = store.get(prefixKey('seq'), 0);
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
    if (send) {
      if (m === 'AI') cmd('solar_auto');
      else cmd('solar_set', solarAngle);
    }
  }

  function paintSolar(angle, left, right) {
    const deg = Math.max(20, Math.min(160, Math.round(angle)));
    solarAngle = deg;
    $('solarAngle').textContent = String(deg);
    const tilt = deg - 90; // 90 deg = horizontal (0 deg rotacao em torno da origem local 0,0)
    $('solarPanelGroup').style.transform = `rotate(${tilt}deg)`;
    if ($('solarSunGroup')) $('solarSunGroup').style.transform = `rotate(${tilt}deg)`;
    if (solarMode === 'AI') {
      $('solarRange').value = String(deg);
      $('solarOut').textContent = String(deg);
    }
    if (left != null) $('ldrL').textContent = String(Math.round(left));
    if (right != null) $('ldrR').textContent = String(Math.round(right));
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

    $('temp').textContent = eff.temp == null ? (waitingFirst ? '0.0°C' : '--°C') : eff.temp.toFixed(1) + '°C';
    $('hum').textContent = 'Umidade do ar: ' + (eff.hum == null ? (waitingFirst ? '0.0' : '--') : eff.hum.toFixed(1)) + '%';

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

    const rule = overrideRule && overrideRule.ready
      ? overrideRule
      : evaluateRainRule(rainProb, eff.temp, eff.hum);

    $('rainIdx').textContent = rule.index == null ? '--' : rule.index.toFixed(1);
    const badge = $('rainBadge');
    if (!rule.ready) {
      badge.textContent = 'AGUARDANDO';
      badge.className = 'pill';
    } else if (rule.blocked) {
      badge.textContent = 'SUSPENSA (CHUVA)';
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

    $('rainIdx').textContent = '--';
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
    $('soil').textContent = pct.toFixed(1) + '%';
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
    $('water').innerHTML = '';
    $('water').append(totalMl + ' ');
    const u = document.createElement('small');
    u.textContent = 'mL';
    $('water').append(u);
    $('waterLiters').textContent = `${(totalMl / 1000).toFixed(2).replace('.', ',')} L acumulados · Ciclo: ${cycleMl} mL`;
    $('flowMeta').textContent = `Vazão nominal: ${flowLpm.toFixed(1).replace('.', ',')} L/min (${flowMlS.toFixed(0)} mL/s)`;

    // Modo & Bomba
    if (relay.mode === 'manual' && mode !== 'MANUAL') setMode('MANUAL', false);
    if (relay.mode === 'auto' && mode !== 'AI') setMode('AI', false);
    if (typeof relay.on === 'boolean') {
      pumpOn = relay.on;
      paintPump();
    }

    // Placa Solar
    if (solar.mode === 'manual' && solarMode !== 'MANUAL') setSolarMode('MANUAL', false);
    if (solar.mode === 'auto' && solarMode !== 'AI') setSolarMode('AI', false);
    if (solar.angle != null) {
      paintSolar(Number(solar.angle), solar.left, solar.right);
    }

    // Regra de 3 Composta
    const localRule = paintClimate(serverRainRule);
    const rainBlocked = relay.rainBlocked === true || localRule.blocked;
    setStatus(soil, relay, rainBlocked, relay.rainIndex != null ? Number(relay.rainIndex) : localRule.index);

    // Historico / Blocos Unificados (nao duplica amostra ao restaurar snapshot congelado)
    if (!fromFrozenRestore) {
      const eff = getEffectiveAtmosphere();
      raw.push({ t: rxTime, soil: pct, temp: eff.temp, hum: eff.hum });
      if (raw.length >= C.BATCH) {
        const n = raw.length;
        const avg = (k) => {
          const vals = raw.map((r) => r[k]).filter((x) => x != null);
          return vals.length ? vals.reduce((a, b) => a + b, 0) / vals.length : null;
        };
        blocks.push({ id: ++seq, at: new Date().toLocaleString('pt-BR'), n, soil: avg('soil'), temp: avg('temp'), hum: avg('hum') });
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
      const idxTxt = rainIndex != null && Number.isFinite(rainIndex) ? ` (índice ${rainIndex.toFixed(1)} ≥ 100)` : '';
      t = `Irrigação automática DESABILITADA pela Regra de 3 Composta${idxTxt}: alta chance de chuva com temperatura/umidade compatíveis.`;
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

  /* ---- Open-Meteo (chuva + fallback hibrido de temp/umidade quando DHT11 ausente) ---- */
  async function loadRainFallback() {
    if (isDemo) {
      rainProb = sim.rain;
      rainAt = Date.now();
      openMeteo = { temp: sim.airTemp, hum: sim.airHum, rain: sim.rain, at: rainAt };
      paintClimate();
      return;
    }
    const controller = new AbortController();
    const abort = setTimeout(() => controller.abort(), 10000);
    try {
      const url = 'https://api.open-meteo.com/v1/forecast?latitude=' + encodeURIComponent(C.LAT) +
        '&longitude=' + encodeURIComponent(C.LON) +
        '&current=temperature_2m,relative_humidity_2m&daily=precipitation_probability_max&forecast_days=1&timezone=' + encodeURIComponent(C.TIMEZONE);
      const res = await fetch(url, { signal: controller.signal });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const d = await res.json();
      const val = d && d.daily && Array.isArray(d.daily.precipitation_probability_max)
        ? d.daily.precipitation_probability_max[0]
        : null;
      const cur = d && d.current && typeof d.current === 'object' ? d.current : null;
      const oTemp = cur && typeof cur.temperature_2m === 'number' && Number.isFinite(cur.temperature_2m) ? cur.temperature_2m : null;
      const oHum = cur && typeof cur.relative_humidity_2m === 'number' && Number.isFinite(cur.relative_humidity_2m) ? cur.relative_humidity_2m : null;

      if (typeof val === 'number' && Number.isFinite(val)) {
        rainProb = val;
        rainAt = Date.now();
      }
      if (oTemp !== null || oHum !== null) {
        openMeteo = { temp: oTemp, hum: oHum, rain: rainProb, at: Date.now() };
      }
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
    const H = 300, L = 44, R = 16, T = 38, B = 28;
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

    const step = span > 44 ? 10 : span > 24 ? 4 : 2;
    for (let v = lo; v <= hi; v += step) {
      E('line', { x1: L, x2: W - R, y1: Y(v), y2: Y(v), stroke: '#1e293b' }, svg);
      E('text', { x: L - 8, y: Y(v) + 4, 'text-anchor': 'end', fill: '#64748b', 'font-size': 11 }, svg).textContent = v;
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
      ['soil', '#10b981', 'Umidade do Solo (%)', true],
      ['temp', '#f59e0b', 'Temperatura DHT11 (°C)', false],
      ['hum', '#22d3ee', 'Umidade Ar DHT11 (%)', false],
    ];
    series.forEach(([k, col, , fill]) => {
      const P = pts.map((p, i) => (p[k] == null ? null : [X(i), Y(p[k])])).filter(Boolean);
      if (!P.length) return;
      if (fill && P.length > 1) {
        E('path', { d: curve(P) + `L${P[P.length - 1][0]},${H - B}L${P[0][0]},${H - B}Z`, fill: 'rgba(16,185,129,.12)' }, svg);
      }
      if (P.length > 1) E('path', { d: curve(P), fill: 'none', stroke: col, 'stroke-width': 2 }, svg);
      P.forEach((p) => E('circle', { cx: p[0], cy: p[1], r: 3, fill: col, stroke: '#0f172a' }, svg));
    });

    const compact = W < 560;
    const itemW = compact ? W / 3 : 185;
    const startX = compact ? 8 : Math.max(8, (W - itemW * 3) / 2);
    series.forEach(([, col, txt], i) => {
      const x = startX + i * itemW;
      const boxW = compact ? 14 : 30;
      E('rect', { x, y: 10, width: boxW, height: 12, fill: col + '33', stroke: col, 'stroke-width': 2 }, svg);
      E('text', { x: x + boxW + 6, y: 21, fill: '#94a3b8', 'font-size': compact ? 10 : 12 }, svg).textContent = compact ? txt.replace(' DHT11', '') : txt;
    });
  }

  /* ---- Historico ---- */
  function openHist() {
    const body = $('modalBody');
    body.textContent = '';
    if (!blocks.length) {
      const p = document.createElement('p');
      p.className = 'sub';
      p.textContent = `Nenhum registro unificado ainda (acumule ${C.BATCH} amostras).`;
      body.append(p);
    }
    blocks.forEach((b) => {
      const d = document.createElement('div'); d.className = 'blk';
      const h = document.createElement('div'); h.className = 'row';
      const t = document.createElement('b'); t.textContent = 'Registro Unificado ' + b.id;
      const s = document.createElement('span'); s.className = 'sub'; s.textContent = b.at;
      h.append(t, s);
      const p = document.createElement('p'); p.className = 'sub';
      p.textContent = `${b.n} amostras | Solo: ${b.soil == null ? '--' : b.soil.toFixed(1)}% | Temp DHT11: ${b.temp == null ? '--' : b.temp.toFixed(1)}°C | Ar DHT11: ${b.hum == null ? '--' : b.hum.toFixed(1)}%`;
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
        at: rainAt,
      };
      paintClimate();
    });
    sock.on('telemetry_update', (ev) => {
      if (ev && ev.payload && typeof ev.payload === 'object') {
        ingest(ev.payload, ev.rainRule);
      }
    });
    sock.on('command_ack', (ack) => {
      if (ack && ack.ok) log(`Comando confirmado: ${ack.action}.`);
      else log(`Comando rejeitado${ack && ack.error ? `: ${ack.error}` : ''}.`, 'error');
    });

    wakeBackend();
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
    const ctrl = new AbortController();
    const abort = setTimeout(() => ctrl.abort(), 5000);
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

  $('btnSolarAi').addEventListener('click', () => setSolarMode('AI', true));
  $('btnSolarMan').addEventListener('click', () => setSolarMode('MANUAL', true));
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

  $('btnHist').addEventListener('click', openHist);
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

  if ('serviceWorker' in navigator && location.protocol === 'https:') {
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }

  restoreSession();
})();
