'use strict';

const fs = require('fs');
const path = require('path');

const SCHEMA_PATH = path.join(__dirname, 'sql', 'schema.sql');
const DEFAULT_DATA_FILE = path.join(__dirname, 'data', 'hortia-db.json');

const DEFAULT_DEVICES = Object.freeze({
  'esp32-001': { name: 'Canteiro 01 · Principal', crop: 'Alface / Folhosas', soilOn: 20, soilOff: 85 },
  'esp32-002': { name: 'Canteiro 02', crop: 'Tomate / Pimentão', soilOn: 30, soilOff: 75 },
  'esp32-003': { name: 'Canteiro 03', crop: 'Coentro / Cheiro-verde', soilOn: 35, soilOff: 80 },
});

const DEFAULT_SETTINGS = Object.freeze({
  soilLimits: { on: 20, off: 85 },
  tariff: {
    dist: 'equatorial_pi',
    flag: 'red2',
    waterComp: 'aguas_teresina',
    waterTaxMode: 'full',
  },
  devices: DEFAULT_DEVICES,
});

const VALID_DISTS = new Set([
  'equatorial_pi', 'equatorial_ma', 'equatorial_pa',
  'enel_ce', 'enel_sp', 'enel_rj', 'coelba_ba', 'cemig_mg',
]);
const VALID_FLAGS = new Set(['red2', 'red1', 'yellow', 'green']);
const VALID_WATER_COMPS = new Set([
  'aguas_teresina', 'cagece_ce', 'caema_ma', 'sabesp_sp',
  'embasa_ba', 'copasa_mg', 'compesa_pe', 'cosanpa_pa',
]);
const VALID_WATER_MODES = new Set(['full', 'water_only']);

function numOrNull(v) {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function intOrNull(v) {
  const n = numOrNull(v);
  return n === null ? null : Math.round(n);
}

function dayKeyFromMs(ms = Date.now(), offsetDays = 0) {
  const d = new Date(ms - offsetDays * 86400000);
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function formatPtBrDate(ms = Date.now()) {
  try {
    return new Date(ms).toLocaleString('pt-BR', { timeZone: process.env.WEATHER_TZ || 'America/Fortaleza' });
  } catch {
    return new Date(ms).toISOString();
  }
}

function sanitizeDeviceEntry(entry, fallback = {}) {
  const base = {
    name: String(fallback.name || 'Canteiro').slice(0, 48),
    crop: String(fallback.crop || 'Padrão HORTI.A').slice(0, 48),
    soilOn: Number.isFinite(fallback.soilOn) ? fallback.soilOn : 20,
    soilOff: Number.isFinite(fallback.soilOff) ? fallback.soilOff : 85,
  };
  if (!entry || typeof entry !== 'object') return base;
  if (typeof entry.name === 'string' && entry.name.trim()) base.name = entry.name.trim().slice(0, 48);
  if (typeof entry.crop === 'string' && entry.crop.trim()) base.crop = entry.crop.trim().slice(0, 48);
  const on = numOrNull(entry.soilOn);
  const off = numOrNull(entry.soilOff);
  if (on !== null && off !== null && on >= 5 && off <= 95 && off - on >= 10) {
    base.soilOn = Math.round(on);
    base.soilOff = Math.round(off);
  }
  return base;
}

function sanitizeSettingsPatch(patch, current = DEFAULT_SETTINGS) {
  const hasCurDevices = current && current.devices && typeof current.devices === 'object' && Object.keys(current.devices).length > 0;
  const curDevices = hasCurDevices ? current.devices : DEFAULT_DEVICES;
  const devices = {};
  for (const [id, val] of Object.entries(curDevices)) {
    if (/^[A-Za-z0-9_-]{1,32}$/.test(id) && val && typeof val === 'object') {
      devices[id] = sanitizeDeviceEntry(val, DEFAULT_DEVICES[id] || {});
    }
  }
  if (!devices['esp32-001']) {
    devices['esp32-001'] = sanitizeDeviceEntry(DEFAULT_DEVICES['esp32-001'], DEFAULT_DEVICES['esp32-001']);
  }

  const next = {
    soilLimits: { ...DEFAULT_SETTINGS.soilLimits, ...(current.soilLimits || {}) },
    tariff: { ...DEFAULT_SETTINGS.tariff, ...(current.tariff || {}) },
    devices,
  };
  if (!patch || typeof patch !== 'object') return next;

  if (patch.soilLimits && typeof patch.soilLimits === 'object') {
    const on = numOrNull(patch.soilLimits.on);
    const off = numOrNull(patch.soilLimits.off);
    if (on !== null && off !== null && on >= 5 && off <= 95 && off - on >= 10) {
      next.soilLimits = { on: Math.round(on), off: Math.round(off) };
    }
  }

  if (patch.tariff && typeof patch.tariff === 'object') {
    if (VALID_DISTS.has(patch.tariff.dist)) next.tariff.dist = patch.tariff.dist;
    if (VALID_FLAGS.has(patch.tariff.flag)) next.tariff.flag = patch.tariff.flag;
    if (VALID_WATER_COMPS.has(patch.tariff.waterComp)) next.tariff.waterComp = patch.tariff.waterComp;
    if (VALID_WATER_MODES.has(patch.tariff.waterTaxMode)) next.tariff.waterTaxMode = patch.tariff.waterTaxMode;
  }

  if (patch.devices && typeof patch.devices === 'object') {
    for (const [id, val] of Object.entries(patch.devices)) {
      if (!/^[A-Za-z0-9_-]{1,32}$/.test(id)) continue;
      if (val === null) {
        if (id !== 'esp32-001' && Object.keys(next.devices).length > 1) {
          delete next.devices[id];
        }
      } else if (val && typeof val === 'object') {
        next.devices[id] = sanitizeDeviceEntry(val, next.devices[id] || DEFAULT_DEVICES[id] || { name: id });
      }
    }
  }

  return next;
}

function shouldUseSsl(databaseUrl) {
  const envSsl = String(process.env.DATABASE_SSL || '').trim().toLowerCase();
  if (envSsl === 'false' || envSsl === '0' || envSsl === 'disable') return false;
  if (envSsl === 'true' || envSsl === '1' || envSsl === 'require') return { rejectUnauthorized: false };
  try {
    const u = new URL(databaseUrl);
    if (u.searchParams.get('sslmode') === 'disable') return false;
    const host = (u.hostname || '').toLowerCase();
    if (host === 'localhost' || host === '127.0.0.1' || host === '::1') return false;
    return { rejectUnauthorized: false };
  } catch {
    return { rejectUnauthorized: false };
  }
}

function redactDbUrl(raw) {
  if (!raw) return 'local-file';
  try {
    const u = new URL(raw);
    u.username = '';
    u.password = '';
    return u.toString().replace(/\/$/, '');
  } catch {
    return 'configured';
  }
}

function extractTelemetryFields({ topic, payload, rainRule, receivedAt }) {
  const p = payload && typeof payload === 'object' ? payload : {};
  const soil = p.soil && typeof p.soil === 'object' ? p.soil : {};
  const air = p.air && typeof p.air === 'object' ? p.air : {};
  const relay = p.relay && typeof p.relay === 'object' ? p.relay : {};
  const solar = p.solar && typeof p.solar === 'object' ? p.solar : {};
  const energy = solar.energy && typeof solar.energy === 'object' ? solar.energy : {};
  const rr = rainRule && typeof rainRule === 'object' ? rainRule : {};

  const airTemp = rr.airTemp !== undefined && rr.airTemp !== null ? numOrNull(rr.airTemp) : (air.fault ? null : numOrNull(air.temp));
  const airHum = rr.airHum !== undefined && rr.airHum !== null ? numOrNull(rr.airHum) : (air.fault ? null : numOrNull(air.hum));

  return {
    deviceId: String(p.deviceId || 'esp32-001').slice(0, 64),
    topic: String(topic || 'hortia/esp32-001/telemetry').slice(0, 128),
    receivedAt: receivedAt || new Date().toISOString(),
    soilPct: numOrNull(soil.pct),
    soilRaw: intOrNull(soil.raw),
    soilFault: soil.fault === true,
    airTemp,
    airHum,
    airSource: rr.source || (air.source ? String(air.source) : null),
    relayOn: relay.on === true,
    relayMode: relay.mode ? String(relay.mode) : null,
    totalMl: numOrNull(relay.totalMl) ?? 0,
    cycleMl: numOrNull(relay.cycleMl) ?? 0,
    solarAngle: numOrNull(solar.angle),
    solarMode: solar.mode ? String(solar.mode) : null,
    ldrLeft: intOrNull(solar.left),
    ldrRight: intOrNull(solar.right),
    energyProducedKwh: numOrNull(energy.producedKwh),
    energyPumpKwh: numOrNull(energy.pumpKwh),
    energyStoredKwh: numOrNull(energy.storedKwh),
    energyUsedKwh: numOrNull(energy.usedKwh),
    rainProb: numOrNull(rr.rain ?? relay.rainProb),
    rainBlocked: relay.rainBlocked === true || rr.blocked === true,
    rainIndex: numOrNull(relay.rainIndex ?? rr.index),
  };
}

function avgValues(list, key) {
  const vals = list.map((item) => item[key]).filter((v) => typeof v === 'number' && Number.isFinite(v));
  if (!vals.length) return null;
  return Number((vals.reduce((a, b) => a + b, 0) / vals.length).toFixed(4));
}

function computeDelta(prevSample, nextValue, currentDayTotal) {
  if (nextValue === null || nextValue < 0) return 0;
  if (prevSample === null || prevSample === undefined) {
    return currentDayTotal === 0 && nextValue > 0 ? nextValue : 0;
  }
  if (nextValue >= prevSample) return nextValue - prevSample;
  return nextValue; // ESP32 reiniciou acumulador
}

function buildUnifiedBlock(seq, batch, waterMonthL, nowMs) {
  const eVals = batch.map((r) => r.energyMonth).filter((v) => typeof v === 'number' && Number.isFinite(v));
  const energyDelta = eVals.length >= 2 ? Number(Math.max(0, eVals[eVals.length - 1] - eVals[0]).toFixed(5)) : null;
  return {
    id: seq,
    at: formatPtBrDate(nowMs),
    createdAt: new Date(nowMs).toISOString(),
    n: batch.length,
    soil: avgValues(batch, 'soil'),
    temp: avgValues(batch, 'temp'),
    hum: avgValues(batch, 'hum'),
    energyMonth: avgValues(batch, 'energyMonth'),
    energyDelta,
    waterMonthL: Number((waterMonthL || 0).toFixed(3)),
  };
}

/* ============================================================================
 * Driver 1: Arquivo Local JSON / Memoria (zero dependencias externas)
 * Usado automaticamente quando DATABASE_URL nao esta configurada.
 * ============================================================================ */

function createFileDatabase({
  dataFile = DEFAULT_DATA_FILE,
  maxTelemetryRows = 5000,
  maxBlocks = 50,
  maxCommands = 500,
  batchSize = 125,
  logger = console,
} = {}) {
  const isMemoryOnly = dataFile === null;
  let store = {
    telemetry: [],
    blocks: [],
    blockSeq: 0,
    batchBuffer: [],
    dailyLedgers: {},
    commands: [],
    settings: {
      soilLimits: { ...DEFAULT_SETTINGS.soilLimits },
      tariff: { ...DEFAULT_SETTINGS.tariff },
    },
    lastWeather: null,
    loginGuards: {},
    lastCounters: { usedKwh: null, waterMl: null },
  };
  let initialized = false;
  let dirty = false;
  let flushTimer = null;

  function persistNow() {
    if (isMemoryOnly) return;
    try {
      fs.mkdirSync(path.dirname(dataFile), { recursive: true });
      const tmp = `${dataFile}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(store, null, 2), 'utf8');
      fs.renameSync(tmp, dataFile);
      dirty = false;
    } catch (err) {
      logger.error(`[db:file] falha ao salvar ${dataFile}: ${err.message}`);
    }
  }

  function schedulePersist() {
    if (isMemoryOnly) return;
    dirty = true;
    if (flushTimer) return;
    flushTimer = setTimeout(() => {
      flushTimer = null;
      if (dirty) persistNow();
    }, 150);
    if (flushTimer.unref) flushTimer.unref();
  }

  function pruneLedgers(nowMs) {
    const keep = new Set();
    for (let i = 0; i < 60; i++) keep.add(dayKeyFromMs(nowMs, i));
    for (const k of Object.keys(store.dailyLedgers)) {
      if (!keep.has(k)) delete store.dailyLedgers[k];
    }
  }

  function sumWindow(field, daysCount, nowMs) {
    let total = 0;
    for (let i = 0; i < daysCount; i++) {
      const rec = store.dailyLedgers[dayKeyFromMs(nowMs, i)];
      if (rec && Number.isFinite(rec[field]) && rec[field] > 0) total += rec[field];
    }
    return total;
  }

  async function init() {
    if (!isMemoryOnly && fs.existsSync(dataFile)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(dataFile, 'utf8'));
        if (parsed && typeof parsed === 'object') {
          store = {
            ...store,
            ...parsed,
            settings: sanitizeSettingsPatch(parsed.settings, DEFAULT_SETTINGS),
            dailyLedgers: parsed.dailyLedgers && typeof parsed.dailyLedgers === 'object' ? parsed.dailyLedgers : {},
            loginGuards: parsed.loginGuards && typeof parsed.loginGuards === 'object' ? parsed.loginGuards : {},
            lastCounters: parsed.lastCounters && typeof parsed.lastCounters === 'object'
              ? parsed.lastCounters
              : { usedKwh: null, waterMl: null },
          };
        }
      } catch (err) {
        logger.warn(`[db:file] arquivo corrompido ignorado (${err.message}); recriando estado limpo.`);
      }
    }
    initialized = true;
    if (!isMemoryOnly) persistNow();
    return getInfo();
  }

  async function getInfo() {
    return {
      driver: isMemoryOnly ? 'memory' : 'file',
      connected: initialized,
      target: isMemoryOnly ? 'in-memory' : path.basename(dataFile),
      telemetryCount: store.telemetry.length,
      blocksCount: store.blocks.length,
      commandsCount: store.commands.length,
    };
  }

  async function recordTelemetry({ topic, payload, rainRule, receivedAt }) {
    const fields = extractTelemetryFields({ topic, payload, rainRule, receivedAt });
    const nowMs = Date.parse(fields.receivedAt) || Date.now();
    const today = dayKeyFromMs(nowMs, 0);

    if (!store.dailyLedgers[today]) {
      store.dailyLedgers[today] = { energyKwh: 0, waterL: 0, updatedAt: fields.receivedAt };
    }

    if (fields.energyUsedKwh !== null) {
      const dKwh = computeDelta(store.lastCounters.usedKwh, fields.energyUsedKwh, store.dailyLedgers[today].energyKwh);
      store.lastCounters.usedKwh = fields.energyUsedKwh;
      if (dKwh > 0) {
        store.dailyLedgers[today].energyKwh = Number((store.dailyLedgers[today].energyKwh + dKwh).toFixed(5));
      }
    }

    if (fields.totalMl !== null && fields.totalMl >= 0) {
      const dMl = computeDelta(store.lastCounters.waterMl, fields.totalMl, store.dailyLedgers[today].waterL * 1000);
      store.lastCounters.waterMl = fields.totalMl;
      if (dMl > 0) {
        store.dailyLedgers[today].waterL = Number((store.dailyLedgers[today].waterL + dMl / 1000).toFixed(4));
      }
    }

    store.dailyLedgers[today].updatedAt = fields.receivedAt;
    pruneLedgers(nowMs);

    const monthlyEnergyKwh = Number(Math.max(sumWindow('energyKwh', 30, nowMs), fields.energyUsedKwh || 0).toFixed(4));
    const monthlyWaterL = Number(Math.max(sumWindow('waterL', 30, nowMs), (fields.totalMl || 0) / 1000).toFixed(3));

    const row = {
      id: (store.telemetry.length ? store.telemetry[store.telemetry.length - 1].id : 0) + 1,
      ...fields,
      energyMonthKwh: monthlyEnergyKwh,
      payload,
      rainRule: rainRule || null,
    };
    store.telemetry.push(row);
    if (store.telemetry.length > maxTelemetryRows) {
      store.telemetry.splice(0, store.telemetry.length - maxTelemetryRows);
    }

    let createdBlock = null;
    if (fields.soilPct !== null) {
      store.batchBuffer.push({
        t: nowMs,
        soil: fields.soilPct,
        temp: fields.airTemp,
        hum: fields.airHum,
        energyMonth: monthlyEnergyKwh > 0 || fields.energyUsedKwh !== null ? monthlyEnergyKwh : null,
      });

      if (store.batchBuffer.length >= batchSize) {
        store.blockSeq += 1;
        createdBlock = buildUnifiedBlock(store.blockSeq, store.batchBuffer, monthlyWaterL, nowMs);
        store.blocks.push(createdBlock);
        if (store.blocks.length > maxBlocks) store.blocks.shift();
        store.batchBuffer = [];
      }
    }

    if (payload && payload.soil && payload.soil.onPct != null && payload.soil.offPct != null) {
      store.settings = sanitizeSettingsPatch(
        { soilLimits: { on: payload.soil.onPct, off: payload.soil.offPct } },
        store.settings,
      );
    }

    schedulePersist();
    return { sample: row, createdBlock, monthlyEnergyKwh, monthlyWaterL };
  }

  async function saveWeather(weather) {
    if (!weather || typeof weather !== 'object') return;
    store.lastWeather = weather;
    schedulePersist();
  }

  async function recordCommand({ username = 'OPERADOR', deviceId = null, action, payload, ok, error = null, issuedAt }) {
    const entry = {
      id: (store.commands.length ? store.commands[store.commands.length - 1].id : 0) + 1,
      issuedAt: issuedAt || new Date().toISOString(),
      username: String(username || 'OPERADOR').slice(0, 64),
      deviceId: deviceId ? String(deviceId).slice(0, 64) : null,
      action: String(action || '?').slice(0, 64),
      payload: payload && typeof payload === 'object' ? payload : {},
      ok: Boolean(ok),
      error: error ? String(error).slice(0, 200) : null,
    };
    store.commands.push(entry);
    if (store.commands.length > maxCommands) {
      store.commands.splice(0, store.commands.length - maxCommands);
    }
    if (ok && action === 'soil_limits' && payload) {
      store.settings = sanitizeSettingsPatch(
        { soilLimits: { on: payload.on, off: payload.off } },
        store.settings,
      );
    }
    schedulePersist();
    return entry;
  }

  async function getSettings() {
    return sanitizeSettingsPatch({}, store.settings);
  }

  async function updateSettings(patch) {
    store.settings = sanitizeSettingsPatch(patch, store.settings);
    schedulePersist();
    return getSettings();
  }

  async function getTelemetryHistory(limit = 100) {
    const n = Math.max(1, Math.min(500, Number(limit) || 100));
    return store.telemetry.slice(-n).reverse();
  }

  async function getUnifiedBlocks(limit = 20) {
    const n = Math.max(1, Math.min(100, Number(limit) || 20));
    return store.blocks.slice(-n);
  }

  async function getCommandLogs(limit = 30) {
    const n = Math.max(1, Math.min(200, Number(limit) || 30));
    return store.commands.slice(-n).reverse();
  }

  async function getDeviceSnapshots() {
    const byId = {};
    for (let i = store.telemetry.length - 1; i >= 0; i--) {
      const row = store.telemetry[i];
      const id = row.deviceId || 'esp32-001';
      if (!byId[id]) {
        byId[id] = {
          topic: row.topic,
          payload: row.payload,
          rainRule: row.rainRule,
          receivedAt: row.receivedAt,
        };
      }
    }
    return byId;
  }

  async function getBootstrapState() {
    const nowMs = Date.now();
    const energyDays = {};
    const waterDays = {};
    for (let i = 0; i < 31; i++) {
      const k = dayKeyFromMs(nowMs, i);
      const rec = store.dailyLedgers[k];
      if (rec) {
        if (rec.energyKwh > 0) energyDays[k] = rec.energyKwh;
        if (rec.waterL > 0) waterDays[k] = rec.waterL;
      }
    }
    const lastRow = store.telemetry.length ? store.telemetry[store.telemetry.length - 1] : null;
    const lastTelemetry = lastRow
      ? {
          topic: lastRow.topic,
          payload: lastRow.payload,
          rainRule: lastRow.rainRule,
          receivedAt: lastRow.receivedAt,
        }
      : null;

    return {
      lastTelemetry,
      devices: await getDeviceSnapshots(),
      weather: store.lastWeather,
      raw: store.batchBuffer.slice(-batchSize),
      blocks: store.blocks.slice(-5),
      seq: store.blockSeq,
      energyDays,
      waterDays,
      settings: await getSettings(),
      recentCommands: await getCommandLogs(20),
      db: await getInfo(),
    };
  }

  async function getLoginGuardStatus(keys, { maxAttempts = 8, lockoutMs = 40 * 60 * 1000, now = Date.now() } = {}) {
    let maxCount = 0;
    let maxLockedUntil = 0;
    let changed = false;
    for (const k of keys) {
      const rec = store.loginGuards[k];
      if (!rec) continue;
      if ((rec.lockedUntil && now >= rec.lockedUntil) || (!rec.lockedUntil && now - rec.lastAt >= lockoutMs)) {
        delete store.loginGuards[k];
        changed = true;
        continue;
      }
      if (rec.attempts > maxCount) maxCount = rec.attempts;
      if (rec.lockedUntil > maxLockedUntil) maxLockedUntil = rec.lockedUntil;
    }
    if (changed) schedulePersist();
    const locked = maxLockedUntil > now;
    return {
      locked,
      attempts: maxCount,
      maxAttempts,
      remaining: locked ? 0 : Math.max(0, maxAttempts - maxCount),
      retryAfterMs: locked ? maxLockedUntil - now : 0,
      lockedUntil: locked ? maxLockedUntil : 0,
    };
  }

  async function recordLoginFailure(keys, { maxAttempts = 8, lockoutMs = 40 * 60 * 1000, now = Date.now() } = {}) {
    for (const k of keys) {
      let prev = store.loginGuards[k];
      if (prev && ((prev.lockedUntil && now >= prev.lockedUntil) || (!prev.lockedUntil && now - prev.lastAt >= lockoutMs))) {
        prev = null;
      }
      const attempts = (prev ? prev.attempts : 0) + 1;
      const lockedUntil = attempts >= maxAttempts ? now + lockoutMs : (prev ? prev.lockedUntil : 0);
      store.loginGuards[k] = { attempts, lockedUntil, lastAt: now };
    }
    schedulePersist();
    return getLoginGuardStatus(keys, { maxAttempts, lockoutMs, now });
  }

  async function clearLoginGuard(keys) {
    let changed = false;
    for (const k of keys) {
      if (store.loginGuards[k]) {
        delete store.loginGuards[k];
        changed = true;
      }
    }
    if (changed) schedulePersist();
  }

  async function close() {
    if (flushTimer) {
      clearTimeout(flushTimer);
      flushTimer = null;
    }
    if (dirty) persistNow();
    initialized = false;
  }

  return {
    init,
    getInfo,
    recordTelemetry,
    saveWeather,
    recordCommand,
    getSettings,
    updateSettings,
    getTelemetryHistory,
    getUnifiedBlocks,
    getCommandLogs,
    getBootstrapState,
    getLoginGuardStatus,
    recordLoginFailure,
    clearLoginGuard,
    close,
  };
}

/* ============================================================================
 * Driver 2: PostgreSQL (Neon, Supabase, Render PostgreSQL) via pacote 'pg'
 * ============================================================================ */

function createPostgresDatabase({
  databaseUrl,
  maxTelemetryRows = 5000,
  maxCommands = 500,
  batchSize = 125,
  logger = console,
  poolFactory = null,
} = {}) {
  let pool = null;
  let connected = false;
  let lastCounters = { usedKwh: null, waterMl: null };

  function makePool() {
    if (typeof poolFactory === 'function') return poolFactory(databaseUrl);
    const { Pool } = require('pg');
    return new Pool({
      connectionString: databaseUrl,
      ssl: shouldUseSsl(databaseUrl),
      max: Number(process.env.PG_POOL_MAX) || 5,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 15000,
    });
  }

  async function getSetting(key, fallback = null) {
    const res = await pool.query('SELECT value_json FROM app_settings WHERE key = $1', [key]);
    if (!res.rows.length) return fallback;
    return res.rows[0].value_json;
  }

  async function setSetting(key, value) {
    await pool.query(
      `INSERT INTO app_settings (key, value_json, updated_at)
       VALUES ($1, $2::jsonb, NOW())
       ON CONFLICT (key) DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = NOW()`,
      [key, JSON.stringify(value)],
    );
  }

  async function init() {
    pool = makePool();
    pool.on('error', (err) => logger.error(`[db:pg] erro inesperado no pool: ${err.message}`));

    const schemaSql = fs.readFileSync(SCHEMA_PATH, 'utf8');
    await pool.query(schemaSql);

    const savedCounters = await getSetting('last_counters', null);
    if (savedCounters && typeof savedCounters === 'object') {
      lastCounters = {
        usedKwh: numOrNull(savedCounters.usedKwh),
        waterMl: numOrNull(savedCounters.waterMl),
      };
    }

    const existingSettings = await getSetting('system_settings', null);
    if (!existingSettings) {
      await setSetting('system_settings', DEFAULT_SETTINGS);
    }

    connected = true;
    logger.log(`[db:pg] conectado e schema verificado (${redactDbUrl(databaseUrl)})`);
    return getInfo();
  }

  async function getInfo() {
    if (!pool || !connected) {
      return { driver: 'postgres', connected: false, target: redactDbUrl(databaseUrl), telemetryCount: 0, blocksCount: 0, commandsCount: 0 };
    }
    const [tRes, bRes, cRes] = await Promise.all([
      pool.query('SELECT COUNT(*)::int AS c FROM telemetry_samples'),
      pool.query('SELECT COUNT(*)::int AS c FROM unified_blocks'),
      pool.query('SELECT COUNT(*)::int AS c FROM command_logs'),
    ]);
    return {
      driver: 'postgres',
      connected: true,
      target: redactDbUrl(databaseUrl),
      telemetryCount: tRes.rows[0].c,
      blocksCount: bRes.rows[0].c,
      commandsCount: cRes.rows[0].c,
    };
  }

  async function sumLedgerWindow(daysCount, nowMs) {
    const keys = [];
    for (let i = 0; i < daysCount; i++) keys.push(dayKeyFromMs(nowMs, i));
    const res = await pool.query(
      'SELECT COALESCE(SUM(energy_kwh), 0)::double precision AS e, COALESCE(SUM(water_l), 0)::double precision AS w FROM daily_ledgers WHERE day_key = ANY($1::text[])',
      [keys],
    );
    return {
      energyKwh: Number(res.rows[0].e) || 0,
      waterL: Number(res.rows[0].w) || 0,
    };
  }

  async function recordTelemetry({ topic, payload, rainRule, receivedAt }) {
    const fields = extractTelemetryFields({ topic, payload, rainRule, receivedAt });
    const nowMs = Date.parse(fields.receivedAt) || Date.now();
    const today = dayKeyFromMs(nowMs, 0);

    await pool.query(
      'INSERT INTO daily_ledgers (day_key, energy_kwh, water_l) VALUES ($1, 0, 0) ON CONFLICT (day_key) DO NOTHING',
      [today],
    );
    const curDay = await pool.query('SELECT energy_kwh, water_l FROM daily_ledgers WHERE day_key = $1', [today]);
    let dayEnergy = Number(curDay.rows[0].energy_kwh) || 0;
    let dayWater = Number(curDay.rows[0].water_l) || 0;

    if (fields.energyUsedKwh !== null) {
      const dKwh = computeDelta(lastCounters.usedKwh, fields.energyUsedKwh, dayEnergy);
      lastCounters.usedKwh = fields.energyUsedKwh;
      if (dKwh > 0) dayEnergy = Number((dayEnergy + dKwh).toFixed(5));
    }
    if (fields.totalMl !== null && fields.totalMl >= 0) {
      const dMl = computeDelta(lastCounters.waterMl, fields.totalMl, dayWater * 1000);
      lastCounters.waterMl = fields.totalMl;
      if (dMl > 0) dayWater = Number((dayWater + dMl / 1000).toFixed(4));
    }

    await pool.query(
      'UPDATE daily_ledgers SET energy_kwh = $2, water_l = $3, last_used_kwh = $4, last_water_ml = $5, updated_at = NOW() WHERE day_key = $1',
      [today, dayEnergy, dayWater, lastCounters.usedKwh, lastCounters.waterMl],
    );
    await setSetting('last_counters', lastCounters);

    const win30 = await sumLedgerWindow(30, nowMs);
    const monthlyEnergyKwh = Number(Math.max(win30.energyKwh, fields.energyUsedKwh || 0).toFixed(4));
    const monthlyWaterL = Number(Math.max(win30.waterL, (fields.totalMl || 0) / 1000).toFixed(3));

    const ins = await pool.query(
      `INSERT INTO telemetry_samples (
        device_id, topic, received_at, soil_pct, soil_raw, soil_fault,
        air_temp, air_hum, air_source, relay_on, relay_mode, total_ml, cycle_ml,
        solar_angle, solar_mode, ldr_left, ldr_right,
        energy_produced_kwh, energy_pump_kwh, energy_stored_kwh, energy_used_kwh, energy_month_kwh,
        rain_prob, rain_blocked, rain_index, payload_json, rain_rule_json
      ) VALUES (
        $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26::jsonb,$27::jsonb
      ) RETURNING id`,
      [
        fields.deviceId, fields.topic, fields.receivedAt, fields.soilPct, fields.soilRaw, fields.soilFault,
        fields.airTemp, fields.airHum, fields.airSource, fields.relayOn, fields.relayMode, fields.totalMl, fields.cycleMl,
        fields.solarAngle, fields.solarMode, fields.ldrLeft, fields.ldrRight,
        fields.energyProducedKwh, fields.energyPumpKwh, fields.energyStoredKwh, fields.energyUsedKwh, monthlyEnergyKwh,
        fields.rainProb, fields.rainBlocked, fields.rainIndex, JSON.stringify(payload || {}), JSON.stringify(rainRule || null),
      ],
    );

    // Poda leve para manter banco gratuito enxuto
    await pool.query(
      `DELETE FROM telemetry_samples
       WHERE id NOT IN (SELECT id FROM telemetry_samples ORDER BY id DESC LIMIT $1)`,
      [maxTelemetryRows],
    );

    let createdBlock = null;
    if (fields.soilPct !== null) {
      const batch = (await getSetting('batch_buffer', [])) || [];
      batch.push({
        t: nowMs,
        soil: fields.soilPct,
        temp: fields.airTemp,
        hum: fields.airHum,
        energyMonth: monthlyEnergyKwh > 0 || fields.energyUsedKwh !== null ? monthlyEnergyKwh : null,
      });

      if (batch.length >= batchSize) {
        const seqRes = await pool.query('SELECT COALESCE(MAX(block_seq), 0)::int AS m FROM unified_blocks');
        const nextSeq = seqRes.rows[0].m + 1;
        createdBlock = buildUnifiedBlock(nextSeq, batch, monthlyWaterL, nowMs);
        await pool.query(
          `INSERT INTO unified_blocks (
            block_seq, created_at, created_label, sample_count,
            avg_soil, avg_temp, avg_hum, avg_energy_month, energy_delta, water_month_l
          ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
          [
            createdBlock.id, createdBlock.createdAt, createdBlock.at, createdBlock.n,
            createdBlock.soil, createdBlock.temp, createdBlock.hum,
            createdBlock.energyMonth, createdBlock.energyDelta, createdBlock.waterMonthL,
          ],
        );
        await setSetting('batch_buffer', []);
      } else {
        await setSetting('batch_buffer', batch);
      }
    }

    if (payload && payload.soil && payload.soil.onPct != null && payload.soil.offPct != null) {
      await updateSettings({ soilLimits: { on: payload.soil.onPct, off: payload.soil.offPct } });
    }

    return {
      sample: { id: Number(ins.rows[0].id), ...fields, energyMonthKwh: monthlyEnergyKwh, payload, rainRule: rainRule || null },
      createdBlock,
      monthlyEnergyKwh,
      monthlyWaterL,
    };
  }

  async function saveWeather(weather) {
    if (!weather || typeof weather !== 'object') return;
    await setSetting('last_weather', weather);
  }

  async function recordCommand({ username = 'OPERADOR', deviceId = null, action, payload, ok, error = null, issuedAt }) {
    const at = issuedAt || new Date().toISOString();
    const ins = await pool.query(
      `INSERT INTO command_logs (issued_at, username, device_id, action, payload_json, ok, error_msg)
       VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7) RETURNING id`,
      [at, String(username || 'OPERADOR').slice(0, 64), deviceId ? String(deviceId).slice(0, 64) : null,
        String(action || '?').slice(0, 64), JSON.stringify(payload || {}), Boolean(ok), error ? String(error).slice(0, 200) : null],
    );
    await pool.query(
      `DELETE FROM command_logs WHERE id NOT IN (SELECT id FROM command_logs ORDER BY id DESC LIMIT $1)`,
      [maxCommands],
    );
    if (ok && action === 'soil_limits' && payload) {
      await updateSettings({ soilLimits: { on: payload.on, off: payload.off } });
    }
    return { id: Number(ins.rows[0].id), issuedAt: at, username, deviceId, action, payload, ok: Boolean(ok), error };
  }

  async function getSettings() {
    const cur = await getSetting('system_settings', DEFAULT_SETTINGS);
    return sanitizeSettingsPatch({}, cur || DEFAULT_SETTINGS);
  }

  async function updateSettings(patch) {
    const cur = await getSettings();
    const next = sanitizeSettingsPatch(patch, cur);
    await setSetting('system_settings', next);
    return next;
  }

  async function getTelemetryHistory(limit = 100) {
    const n = Math.max(1, Math.min(500, Number(limit) || 100));
    const res = await pool.query(
      `SELECT id, device_id, topic, received_at, soil_pct, soil_raw, soil_fault,
              air_temp, air_hum, air_source, relay_on, relay_mode, total_ml, cycle_ml,
              solar_angle, solar_mode, ldr_left, ldr_right,
              energy_produced_kwh, energy_pump_kwh, energy_stored_kwh, energy_used_kwh, energy_month_kwh,
              rain_prob, rain_blocked, rain_index, payload_json, rain_rule_json
       FROM telemetry_samples ORDER BY id DESC LIMIT $1`,
      [n],
    );
    return res.rows.map((r) => ({
      id: Number(r.id),
      deviceId: r.device_id,
      topic: r.topic,
      receivedAt: new Date(r.received_at).toISOString(),
      soilPct: r.soil_pct,
      soilRaw: r.soil_raw,
      soilFault: r.soil_fault,
      airTemp: r.air_temp,
      airHum: r.air_hum,
      airSource: r.air_source,
      relayOn: r.relay_on,
      relayMode: r.relay_mode,
      totalMl: r.total_ml,
      cycleMl: r.cycle_ml,
      solarAngle: r.solar_angle,
      solarMode: r.solar_mode,
      ldrLeft: r.ldr_left,
      ldrRight: r.ldr_right,
      energyProducedKwh: r.energy_produced_kwh,
      energyPumpKwh: r.energy_pump_kwh,
      energyStoredKwh: r.energy_stored_kwh,
      energyUsedKwh: r.energy_used_kwh,
      energyMonthKwh: r.energy_month_kwh,
      rainProb: r.rain_prob,
      rainBlocked: r.rain_blocked,
      rainIndex: r.rain_index,
      payload: r.payload_json,
      rainRule: r.rain_rule_json,
    }));
  }

  async function getUnifiedBlocks(limit = 20) {
    const n = Math.max(1, Math.min(100, Number(limit) || 20));
    const res = await pool.query(
      `SELECT block_seq, created_at, created_label, sample_count,
              avg_soil, avg_temp, avg_hum, avg_energy_month, energy_delta, water_month_l
       FROM unified_blocks ORDER BY block_seq DESC LIMIT $1`,
      [n],
    );
    return res.rows.reverse().map((r) => ({
      id: r.block_seq,
      at: r.created_label,
      createdAt: new Date(r.created_at).toISOString(),
      n: r.sample_count,
      soil: r.avg_soil,
      temp: r.avg_temp,
      hum: r.avg_hum,
      energyMonth: r.avg_energy_month,
      energyDelta: r.energy_delta,
      waterMonthL: r.water_month_l,
    }));
  }

  async function getCommandLogs(limit = 30) {
    const n = Math.max(1, Math.min(200, Number(limit) || 30));
    const res = await pool.query(
      'SELECT id, issued_at, username, device_id, action, payload_json, ok, error_msg FROM command_logs ORDER BY id DESC LIMIT $1',
      [n],
    );
    return res.rows.map((r) => ({
      id: Number(r.id),
      issuedAt: new Date(r.issued_at).toISOString(),
      username: r.username,
      deviceId: r.device_id,
      action: r.action,
      payload: r.payload_json,
      ok: r.ok,
      error: r.error_msg,
    }));
  }

  async function getDeviceSnapshots() {
    const res = await pool.query(
      `SELECT DISTINCT ON (device_id) device_id, topic, payload_json, rain_rule_json, received_at
       FROM telemetry_samples ORDER BY device_id, id DESC`,
    );
    const byId = {};
    for (const r of res.rows) {
      byId[r.device_id] = {
        topic: r.topic,
        payload: r.payload_json,
        rainRule: r.rain_rule_json,
        receivedAt: new Date(r.received_at).toISOString(),
      };
    }
    return byId;
  }

  async function getBootstrapState() {
    const nowMs = Date.now();
    const keys = [];
    for (let i = 0; i < 31; i++) keys.push(dayKeyFromMs(nowMs, i));

    const [lastRes, devices, ledgerRes, blocks, rawBatch, weather, settings, recentCommands, seqRes, dbInfo] = await Promise.all([
      pool.query('SELECT topic, payload_json, rain_rule_json, received_at FROM telemetry_samples ORDER BY id DESC LIMIT 1'),
      getDeviceSnapshots(),
      pool.query('SELECT day_key, energy_kwh, water_l FROM daily_ledgers WHERE day_key = ANY($1::text[])', [keys]),
      getUnifiedBlocks(5),
      getSetting('batch_buffer', []),
      getSetting('last_weather', null),
      getSettings(),
      getCommandLogs(20),
      pool.query('SELECT COALESCE(MAX(block_seq), 0)::int AS m FROM unified_blocks'),
      getInfo(),
    ]);

    const energyDays = {};
    const waterDays = {};
    for (const r of ledgerRes.rows) {
      if (Number(r.energy_kwh) > 0) energyDays[r.day_key] = Number(r.energy_kwh);
      if (Number(r.water_l) > 0) waterDays[r.day_key] = Number(r.water_l);
    }

    const lastTelemetry = lastRes.rows.length
      ? {
          topic: lastRes.rows[0].topic,
          payload: lastRes.rows[0].payload_json,
          rainRule: lastRes.rows[0].rain_rule_json,
          receivedAt: new Date(lastRes.rows[0].received_at).toISOString(),
        }
      : null;

    return {
      lastTelemetry,
      devices,
      weather,
      raw: Array.isArray(rawBatch) ? rawBatch.slice(-batchSize) : [],
      blocks,
      seq: seqRes.rows[0].m,
      energyDays,
      waterDays,
      settings,
      recentCommands,
      db: dbInfo,
    };
  }

  async function getLoginGuardStatus(keys, { maxAttempts = 8, lockoutMs = 40 * 60 * 1000, now = Date.now() } = {}) {
    if (!keys.length) {
      return { locked: false, attempts: 0, maxAttempts, remaining: maxAttempts, retryAfterMs: 0, lockedUntil: 0 };
    }
    const res = await pool.query(
      'SELECT guard_key, attempts, locked_until, last_at FROM login_guards WHERE guard_key = ANY($1::text[])',
      [keys],
    );
    let maxCount = 0;
    let maxLockedUntil = 0;
    const expired = [];
    for (const r of res.rows) {
      const lu = Number(r.locked_until) || 0;
      const la = Number(r.last_at) || 0;
      if ((lu && now >= lu) || (!lu && now - la >= lockoutMs)) {
        expired.push(r.guard_key);
        continue;
      }
      if (r.attempts > maxCount) maxCount = r.attempts;
      if (lu > maxLockedUntil) maxLockedUntil = lu;
    }
    if (expired.length) {
      await pool.query('DELETE FROM login_guards WHERE guard_key = ANY($1::text[])', [expired]);
    }
    const locked = maxLockedUntil > now;
    return {
      locked,
      attempts: maxCount,
      maxAttempts,
      remaining: locked ? 0 : Math.max(0, maxAttempts - maxCount),
      retryAfterMs: locked ? maxLockedUntil - now : 0,
      lockedUntil: locked ? maxLockedUntil : 0,
    };
  }

  async function recordLoginFailure(keys, { maxAttempts = 8, lockoutMs = 40 * 60 * 1000, now = Date.now() } = {}) {
    for (const k of keys) {
      const cur = await pool.query('SELECT attempts, locked_until, last_at FROM login_guards WHERE guard_key = $1', [k]);
      let prev = cur.rows[0] || null;
      if (prev) {
        const lu = Number(prev.locked_until) || 0;
        const la = Number(prev.last_at) || 0;
        if ((lu && now >= lu) || (!lu && now - la >= lockoutMs)) prev = null;
      }
      const attempts = (prev ? Number(prev.attempts) : 0) + 1;
      const lockedUntil = attempts >= maxAttempts ? now + lockoutMs : (prev ? Number(prev.locked_until) || 0 : 0);
      await pool.query(
        `INSERT INTO login_guards (guard_key, attempts, locked_until, last_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (guard_key) DO UPDATE SET attempts = EXCLUDED.attempts, locked_until = EXCLUDED.locked_until, last_at = EXCLUDED.last_at`,
        [k, attempts, lockedUntil, now],
      );
    }
    return getLoginGuardStatus(keys, { maxAttempts, lockoutMs, now });
  }

  async function clearLoginGuard(keys) {
    if (!keys.length) return;
    await pool.query('DELETE FROM login_guards WHERE guard_key = ANY($1::text[])', [keys]);
  }

  async function close() {
    connected = false;
    if (pool) {
      await pool.end();
      pool = null;
    }
  }

  return {
    init,
    getInfo,
    recordTelemetry,
    saveWeather,
    recordCommand,
    getSettings,
    updateSettings,
    getTelemetryHistory,
    getUnifiedBlocks,
    getCommandLogs,
    getBootstrapState,
    getLoginGuardStatus,
    recordLoginFailure,
    clearLoginGuard,
    close,
  };
}

function createDatabase(options = {}) {
  const databaseUrl = options.databaseUrl !== undefined ? options.databaseUrl : (process.env.DATABASE_URL || '').trim();
  if (databaseUrl) {
    return createPostgresDatabase({ ...options, databaseUrl });
  }
  return createFileDatabase(options);
}

module.exports = {
  SCHEMA_PATH,
  DEFAULT_DATA_FILE,
  DEFAULT_SETTINGS,
  sanitizeSettingsPatch,
  shouldUseSsl,
  redactDbUrl,
  createFileDatabase,
  createPostgresDatabase,
  createDatabase,
};
