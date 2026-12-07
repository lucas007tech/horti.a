'use strict';

const http = require('http');
const { randomBytes, createHash, createHmac, timingSafeEqual } = require('crypto');
const express = require('express');
const { Server } = require('socket.io');
const mqtt = require('mqtt');
const { createDatabase, DEFAULT_SETTINGS } = require('./db');

/* ------------------------------------------------------------------ Config */

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';
const MQTT_BROKER_URL = process.env.MQTT_BROKER_URL || 'mqtt://broker.emqx.io:1883';
const MQTT_TOPIC = process.env.MQTT_TOPIC || 'hortia-jn-9f4k7x2m8q3v/+/telemetry';
const MQTT_COMMAND_TOPIC = process.env.MQTT_COMMAND_TOPIC || 'hortia-jn-9f4k7x2m8q3v/commands';
const MQTT_WEATHER_TOPIC = process.env.MQTT_WEATHER_TOPIC || 'hortia-jn-9f4k7x2m8q3v/weather';
const DEFAULT_ORIGINS =
  'http://localhost:8888,http://127.0.0.1:8888,http://localhost:3000,http://127.0.0.1:3000,http://localhost:5500,http://127.0.0.1:5500';

const AUTH_USER = process.env.AUTH_USER || 'HORTA JN';
const AUTH_PASS = process.env.AUTH_PASS || 'HORTI.A';
const AUTH_SECRET =
  process.env.AUTH_SECRET ||
  createHash('sha256').update(`hortia-token-secret:${AUTH_USER}:${AUTH_PASS}`).digest('hex');
const AUTH_TTL_MS = Number(process.env.AUTH_TTL_MS) || 12 * 60 * 60 * 1000;

const ALLOWED_COMMANDS = new Set(['relay_on', 'relay_off', 'relay_auto', 'solar_set', 'solar_auto', 'solar_stop', 'soil_limits']);

const normalizeOrigin = (value) => String(value || '').trim().replace(/\/+$/, '').toLowerCase();

const parseAllowedOrigins = (raw) =>
  String(raw === undefined ? DEFAULT_ORIGINS : raw).split(',').map(normalizeOrigin).filter(Boolean);

const ALLOWED_ORIGINS = parseAllowedOrigins(process.env.ALLOWED_ORIGINS);

/** Origem explicitamente listada ou qualquer subdominio https://*.netlify.app. */
function isAllowedOrigin(origin, allowed = ALLOWED_ORIGINS) {
  const normalized = normalizeOrigin(origin);
  if (!normalized) return false;
  if (allowed.map(normalizeOrigin).includes(normalized)) return true;
  try {
    const url = new URL(normalized);
    return url.protocol === 'https:' && url.hostname.endsWith('.netlify.app');
  } catch {
    return false;
  }
}

function redactUrl(raw) {
  try {
    const url = new URL(raw);
    url.username = '';
    url.password = '';
    return url.toString().replace(/\/$/, '');
  } catch {
    return 'invalid-url';
  }
}

/* ----------------------------------------------------- Autenticacao (HMAC) */

function sha256Buf(text) {
  return createHash('sha256').update(String(text || ''), 'utf8').digest();
}

function safeEqualText(a, b) {
  return timingSafeEqual(sha256Buf(a), sha256Buf(b));
}

function createAuth({
  user = AUTH_USER,
  pass = AUTH_PASS,
  secret = AUTH_SECRET,
  ttlMs = AUTH_TTL_MS,
} = {}) {
  const expectedUser = String(user).trim().replace(/\s+/g, ' ');
  const expectedPass = String(pass);

  function verifyCredentials(inputUser, inputPass) {
    if (typeof inputUser !== 'string' || typeof inputPass !== 'string') return false;
    const normUser = inputUser.trim().replace(/\s+/g, ' ').toUpperCase();
    const refUser = expectedUser.toUpperCase();
    const normPass = inputPass.trim().toUpperCase();
    const refPass = expectedPass.trim().toUpperCase();
    const okUser = safeEqualText(normUser, refUser);
    const okPass = safeEqualText(normPass, refPass);
    return okUser && okPass;
  }

  function sign(payloadB64) {
    return createHmac('sha256', secret).update(payloadB64).digest('base64url');
  }

  function issueToken(username = expectedUser, now = Date.now()) {
    const exp = now + ttlMs;
    const payloadB64 = Buffer.from(JSON.stringify({ u: username, exp }), 'utf8').toString('base64url');
    const sig = sign(payloadB64);
    return { token: `${payloadB64}.${sig}`, user: username, expiresAt: new Date(exp).toISOString() };
  }

  function verifyToken(token, now = Date.now()) {
    if (typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [payloadB64, sig] = parts;
    if (!payloadB64 || !sig) return null;
    const expectedSig = sign(payloadB64);
    if (!safeEqualText(sig, expectedSig)) return null;
    try {
      const data = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
      if (!data || typeof data.u !== 'string' || typeof data.exp !== 'number') return null;
      if (data.exp <= now) return null;
      return { user: data.u, expiresAt: new Date(data.exp).toISOString() };
    } catch {
      return null;
    }
  }

  return { verifyCredentials, issueToken, verifyToken };
}

function extractBearer(authHeader) {
  if (typeof authHeader !== 'string') return null;
  const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
  return match ? match[1].trim() : null;
}

const LOGIN_MAX_ATTEMPTS = 8;
const LOGIN_LOCKOUT_MS = 40 * 60 * 1000;
const ENVELOPE_KEY = 'H0rt1A#Sec2026!v4';

function decodeEnvelope(encoded) {
  if (typeof encoded !== 'string' || !encoded) return null;
  try {
    const raw = Buffer.from(encoded, 'base64url');
    const out = Buffer.alloc(raw.length);
    for (let i = 0; i < raw.length; i++) {
      out[i] = raw[i] ^ ENVELOPE_KEY.charCodeAt(i % ENVELOPE_KEY.length);
    }
    const parsed = JSON.parse(out.toString('utf8'));
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Controle de tentativas de login em memoria (usado quando nao ha DB acoplado):
 * - Maximo 8 tentativas invalidas;
 * - Bloqueio de 40 minutos apos atingir o limite;
 * - Reinicia automaticamente apos expirar os 40 minutos ou em login valido.
 */
function createLoginGuard({
  maxAttempts = LOGIN_MAX_ATTEMPTS,
  lockoutMs = LOGIN_LOCKOUT_MS,
  nowFn = () => Date.now(),
} = {}) {
  const entries = new Map();

  function clean(key, now) {
    const rec = entries.get(key);
    if (!rec) return null;
    if (rec.lockedUntil && now >= rec.lockedUntil) {
      entries.delete(key);
      return null;
    }
    if (!rec.lockedUntil && now - rec.lastAt >= lockoutMs) {
      entries.delete(key);
      return null;
    }
    return rec;
  }

  function getStatus(keys) {
    const now = nowFn();
    let maxCount = 0;
    let maxLockedUntil = 0;
    for (const k of keys) {
      const rec = clean(k, now);
      if (!rec) continue;
      if (rec.count > maxCount) maxCount = rec.count;
      if (rec.lockedUntil > maxLockedUntil) maxLockedUntil = rec.lockedUntil;
    }
    const locked = maxLockedUntil > now;
    const retryAfterMs = locked ? maxLockedUntil - now : 0;
    return {
      locked,
      attempts: maxCount,
      maxAttempts,
      remaining: locked ? 0 : Math.max(0, maxAttempts - maxCount),
      retryAfterMs,
      lockedUntil: locked ? maxLockedUntil : 0,
    };
  }

  function recordFailure(keys) {
    const now = nowFn();
    for (const k of keys) {
      const prev = clean(k, now) || { count: 0, lockedUntil: 0, lastAt: now };
      const count = prev.count + 1;
      const lockedUntil = count >= maxAttempts ? now + lockoutMs : prev.lockedUntil;
      entries.set(k, { count, lockedUntil, lastAt: now });
    }
    return getStatus(keys);
  }

  function clear(keys) {
    for (const k of keys) entries.delete(k);
  }

  return { getStatus, recordFailure, clear };
}

/** Adaptador persistente que delega o bloqueio de login ao banco de dados. */
function createPersistentLoginGuard(db, {
  maxAttempts = LOGIN_MAX_ATTEMPTS,
  lockoutMs = LOGIN_LOCKOUT_MS,
  nowFn = () => Date.now(),
} = {}) {
  return {
    getStatus: (keys) => db.getLoginGuardStatus(keys, { maxAttempts, lockoutMs, now: nowFn() }),
    recordFailure: (keys) => db.recordLoginFailure(keys, { maxAttempts, lockoutMs, now: nowFn() }),
    clear: (keys) => db.clearLoginGuard(keys),
  };
}

/* ------------------------------------------- Regra de 3 Composta (Clima) */

const RAIN_RULE_REF = Object.freeze({
  rainRefPct: 70,
  humRefPct: 75,
  tempRefC: 26,
  minRainPct: 60,
  threshold: 100,
});

function evaluateRainSuppression({ rain, airTemp, airHum }) {
  const r = typeof rain === 'number' && Number.isFinite(rain) ? rain : null;
  const t = typeof airTemp === 'number' && Number.isFinite(airTemp) ? airTemp : null;
  const h = typeof airHum === 'number' && Number.isFinite(airHum) ? airHum : null;

  if (r === null || t === null || h === null) {
    return { ready: false, blocked: false, index: null, rain: r, airTemp: t, airHum: h };
  }

  const clampedRain = Math.max(0, Math.min(100, r));
  const clampedHum = Math.max(0, Math.min(100, h));
  const safeTemp = Math.max(10, t);

  const index =
    100 *
    (clampedRain / RAIN_RULE_REF.rainRefPct) *
    (clampedHum / RAIN_RULE_REF.humRefPct) *
    (RAIN_RULE_REF.tempRefC / safeTemp);

  const rounded = Math.round(index * 10) / 10;
  const blocked = clampedRain >= RAIN_RULE_REF.minRainPct && rounded >= RAIN_RULE_REF.threshold;

  return {
    ready: true,
    blocked,
    index: rounded,
    rain: clampedRain,
    airTemp: t,
    airHum: clampedHum,
  };
}

/* ------------------------------------------------------------------- State */

const createState = () => ({
  lastTelemetry: null,
  devices: {},
  regional: null,
  weather: null,
  mqttConnected: false,
  lastMqttError: null,
});
const defaultState = createState();

function computeRegionalConsensus(state, staleMs = 60000, nowMs = Date.now()) {
  const entries = Object.values((state && state.devices) || {});
  const online = entries.filter((ev) => {
    const t = Date.parse(ev && ev.receivedAt);
    return Number.isFinite(t) && (nowMs - t) <= staleMs;
  });

  const temps = [];
  const hums = [];
  const soils = [];
  let totalWaterMl = 0;
  let activeValves = 0;

  for (const ev of online) {
    const p = ev.payload || {};
    if (p.soil && typeof p.soil.pct === 'number' && Number.isFinite(p.soil.pct)) {
      soils.push(p.soil.pct);
    }
    if (p.air && p.air.fault !== true && typeof p.air.temp === 'number' && Number.isFinite(p.air.temp) && typeof p.air.hum === 'number' && Number.isFinite(p.air.hum)) {
      temps.push(p.air.temp);
      hums.push(p.air.hum);
    }
    if (p.relay) {
      if (p.relay.on === true) activeValves += 1;
      if (typeof p.relay.totalMl === 'number' && Number.isFinite(p.relay.totalMl)) totalWaterMl += p.relay.totalMl;
    }
  }

  const avg = (arr) => (arr.length ? Math.round((arr.reduce((a, b) => a + b, 0) / arr.length) * 10) / 10 : null);
  const dhtTemp = avg(temps);
  const dhtHum = avg(hums);
  const useOpenMeteo = (dhtTemp === null || dhtHum === null) && Boolean(state.weather && typeof state.weather.temp === 'number' && typeof state.weather.hum === 'number');
  const effTemp = dhtTemp !== null ? dhtTemp : useOpenMeteo ? state.weather.temp : null;
  const effHum = dhtHum !== null ? dhtHum : useOpenMeteo ? state.weather.hum : null;
  const airSource = dhtTemp !== null ? (temps.length > 1 ? `consenso-${temps.length}-dht11` : 'dht11') : useOpenMeteo ? 'open-meteo' : null;

  const rainRule = {
    ...evaluateRainSuppression({
      rain: state.weather ? state.weather.rain : null,
      airTemp: effTemp,
      airHum: effHum,
    }),
    source: airSource,
  };

  return {
    onlineCount: online.length,
    totalDevices: entries.length,
    dhtCount: temps.length,
    avgTemp: effTemp,
    avgHum: effHum,
    avgSoil: avg(soils),
    totalWaterMl: Math.round(totalWaterMl),
    activeValves,
    airSource,
    rainRule,
    updatedAt: new Date(nowMs).toISOString(),
  };
}

/* ------------------------------------------------- MQTT -> Socket.io bridge */

const bridgeRegistry = new WeakMap();

function parseJsonObject(message) {
  const text = Buffer.isBuffer(message) ? message.toString('utf8') : String(message);
  const parsed = JSON.parse(text);
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new TypeError('payload deve ser um objeto JSON');
  }
  return parsed;
}

function publishWeatherToMqtt(client, weatherTopic, weather, logger = console) {
  if (!client || !client.connected || !weather || typeof weather.rain !== 'number') return false;
  const payload = { rain: weather.rain, at: weather.at };
  if (typeof weather.temp === 'number') payload.temp = weather.temp;
  if (typeof weather.hum === 'number') payload.hum = weather.hum;
  client.publish(
    weatherTopic,
    JSON.stringify(payload),
    { qos: 1, retain: true },
    (err) => {
      if (err) logger.warn(`[mqtt] falha ao publicar clima em ${weatherTopic}: ${err.message}`);
    },
  );
  return true;
}

/**
 * Ponte idempotente MQTT -> Socket.io + persistencia no banco de dados.
 */
function attachMqttBridge({
  ioInstance,
  client,
  topic = MQTT_TOPIC,
  weatherTopic = MQTT_WEATHER_TOPIC,
  state = defaultState,
  db = null,
  logger = console,
}) {
  if (!ioInstance || !client) throw new TypeError('ioInstance e client sao obrigatorios');

  const previous = bridgeRegistry.get(client);
  if (previous) previous.detach();

  const onConnect = () => {
    state.mqttConnected = true;
    state.lastMqttError = null;
    logger.log(`[mqtt] conectado; assinando ${topic}`);
    client.subscribe(topic, { qos: 1 }, (err) => {
      if (err) {
        state.lastMqttError = `subscribe: ${err.message}`;
        logger.error(`[mqtt] falha ao assinar ${topic}: ${err.message}`);
      }
    });
    if (state.weather) publishWeatherToMqtt(client, weatherTopic, state.weather, logger);
  };

  const onClose = () => {
    state.mqttConnected = false;
    logger.warn('[mqtt] conexao encerrada');
  };

  const onError = (err) => {
    state.lastMqttError = err && err.message ? err.message : String(err);
    logger.error(`[mqtt] erro: ${state.lastMqttError}`);
  };

  const onMessage = (receivedTopic, message) => {
    let payload;
    try {
      payload = parseJsonObject(message);
    } catch (err) {
      logger.error(`[mqtt] payload invalido em ${receivedTopic}: ${err.message}`);
      return;
    }

    const air = payload.air && typeof payload.air === 'object' ? payload.air : null;
    const dhtValid = Boolean(
      air && air.fault !== true && typeof air.temp === 'number' && Number.isFinite(air.temp) && typeof air.hum === 'number' && Number.isFinite(air.hum),
    );
    const useOpenMeteo = !dhtValid && Boolean(state.weather && typeof state.weather.temp === 'number' && typeof state.weather.hum === 'number');
    const airTemp = dhtValid ? air.temp : useOpenMeteo ? state.weather.temp : null;
    const airHum = dhtValid ? air.hum : useOpenMeteo ? state.weather.hum : null;
    const airSource = dhtValid ? 'dht11' : useOpenMeteo ? 'open-meteo' : null;

    const deviceId = String(payload.deviceId || receivedTopic.split('/')[1] || 'esp32-001');
    if (!state.devices || typeof state.devices !== 'object') state.devices = {};
    const prelimEvent = { topic: receivedTopic, payload, receivedAt: new Date().toISOString() };
    state.devices[deviceId] = prelimEvent;

    const regional = computeRegionalConsensus(state);
    state.regional = regional;

    const rainRule = {
      ...evaluateRainSuppression({
        rain: state.weather ? state.weather.rain : null,
        airTemp,
        airHum,
      }),
      source: airSource,
    };

    const event = { topic: receivedTopic, payload, rainRule, regional, receivedAt: prelimEvent.receivedAt };
    state.devices[deviceId] = event;
    state.lastTelemetry = event;
    ioInstance.emit('telemetry_update', event);

    if (db && typeof db.recordTelemetry === 'function') {
      Promise.resolve(db.recordTelemetry(event))
        .then((res) => {
          if (res && res.createdBlock) {
            ioInstance.emit('block_created', res.createdBlock);
          }
        })
        .catch((err) => logger.error(`[db] erro ao persistir telemetria: ${err.message}`));
    }
  };

  const handlers = { connect: onConnect, close: onClose, error: onError, message: onMessage };
  for (const [name, fn] of Object.entries(handlers)) client.on(name, fn);

  const entry = {
    detach() {
      for (const [name, fn] of Object.entries(handlers)) client.off(name, fn);
      if (bridgeRegistry.get(client) === entry) bridgeRegistry.delete(client);
    },
  };
  bridgeRegistry.set(client, entry);

  if (client.connected) onConnect();
  return entry.detach;
}

/* --------------------------------------------------- Comandos (Socket.io) */

function parseNumericValue(raw) {
  if (raw === null || raw === '' || typeof raw === 'boolean') return NaN;
  const n = Number(raw);
  return Number.isFinite(n) ? n : NaN;
}

function validateCommand(command) {
  if (!command || typeof command !== 'object' || Array.isArray(command)) return 'comando deve ser um objeto';
  if (!ALLOWED_COMMANDS.has(command.action)) return 'acao nao permitida';
  if (command.deviceId !== undefined && !/^[A-Za-z0-9_-]{1,32}$/.test(String(command.deviceId))) {
    return 'deviceId invalido';
  }
  if (command.action === 'solar_set') {
    const angle = parseNumericValue(command.value);
    if (!Number.isFinite(angle)) return 'value deve ser numerico';
    if (angle < 20 || angle > 160) return 'angulo solar deve estar entre 20 e 160';
    return null;
  }
  if (command.action === 'soil_limits') {
    const on = parseNumericValue(command.on);
    const off = parseNumericValue(command.off);
    if (!Number.isFinite(on) || !Number.isFinite(off)) return 'limites on e off devem ser numericos';
    if (on < 5 || off > 95 || off - on < 10) return 'limites invalidos (5..95 com diferenca minima de 10%)';
    return null;
  }
  if (command.value !== undefined) {
    const n = parseNumericValue(command.value);
    if (!Number.isFinite(n)) return 'value deve ser numerico';
    if (command.action === 'relay_on' && (n < 1 || n > 300)) {
      return 'duracao deve estar entre 1 e 300 segundos';
    }
  }
  return null;
}

function dispatchCommand(command, client, commandTopic, logger = console) {
  const at = new Date().toISOString();
  const invalid = validateCommand(command);
  if (invalid) return Promise.resolve({ ok: false, error: invalid, at });
  if (!client || !client.connected) {
    return Promise.resolve({ ok: false, action: command.action, error: 'broker MQTT indisponivel', at });
  }

  const message = { action: command.action, issuedAt: at };
  if (command.value !== undefined) message.value = Number(command.value);
  if (command.action === 'soil_limits') {
    message.on = Math.round(Number(command.on));
    message.off = Math.round(Number(command.off));
  }
  if (command.deviceId !== undefined) message.deviceId = String(command.deviceId);

  return new Promise((resolve) => {
    client.publish(commandTopic, JSON.stringify(message), { qos: 1 }, (err) => {
      if (err) {
        logger.error(`[cmd] falha ao publicar: ${err.message}`);
        resolve({ ok: false, action: command.action, error: 'falha ao publicar', at });
      } else {
        resolve({ ok: true, action: command.action, at });
      }
    });
  });
}

function registerSocketHandlers({
  ioInstance,
  getMqttClient,
  state = defaultState,
  db = null,
  commandTopic = MQTT_COMMAND_TOPIC,
  logger = console,
}) {
  const onConnection = (socket) => {
    if (state.lastTelemetry) socket.emit('telemetry_update', state.lastTelemetry);
    if (state.weather) socket.emit('weather_update', state.weather);

    socket.on('send_command', async (command, callback) => {
      const ack = await dispatchCommand(command, getMqttClient(), commandTopic, logger);
      logger.log(`[cmd] ${ack.ok ? 'enviado' : 'rejeitado'}: ${ack.action || '?'}${ack.error ? ` (${ack.error})` : ''}`);

      if (db && typeof db.recordCommand === 'function') {
        try {
          await db.recordCommand({
            username: socket.user || 'OPERADOR',
            deviceId: command && typeof command === 'object' ? command.deviceId || null : null,
            action: (command && typeof command === 'object' && command.action) || ack.action || '?',
            payload: command && typeof command === 'object' ? command : {},
            ok: ack.ok,
            error: ack.error || null,
            issuedAt: ack.at,
          });
          if (ack.ok && command && command.action === 'soil_limits') {
            ioInstance.emit('settings_update', await db.getSettings());
          }
        } catch (err) {
          logger.error(`[db] erro ao registrar comando: ${err.message}`);
        }
      }

      socket.emit('command_ack', ack);
      if (typeof callback === 'function') callback(ack);
    });
  };
  ioInstance.on('connection', onConnection);
  return () => ioInstance.off('connection', onConnection);
}

/* -------------------- Clima hibrido (Open-Meteo: chuva, mm, vento + fallback) */

function classifyRainIntensity(rainMm, rainNowMm, rainProb) {
  const now = typeof rainNowMm === 'number' && Number.isFinite(rainNowMm) ? rainNowMm : 0;
  const day = typeof rainMm === 'number' && Number.isFinite(rainMm) ? rainMm : 0;
  if (now >= 10 || day >= 25) return 'Muito forte';
  if (now >= 4 || day >= 10) return 'Forte';
  if (now >= 1 || day >= 2.5) return 'Moderada';
  if (now >= 0.1 || day >= 0.2) return 'Fraca';
  if (rainProb >= 50) return 'Pancadas isoladas';
  return 'Sem precipitação';
}

function parseWeather(d) {
  const list = d && d.daily && Array.isArray(d.daily.precipitation_probability_max)
    ? d.daily.precipitation_probability_max
    : null;
  const rain = list ? list[0] : null;
  if (typeof rain !== 'number' || !Number.isFinite(rain)) return null;
  const cur = d && d.current && typeof d.current === 'object' ? d.current : null;
  const sumList = d && d.daily && Array.isArray(d.daily.precipitation_sum) ? d.daily.precipitation_sum : null;
  const rainMm = sumList && typeof sumList[0] === 'number' && Number.isFinite(sumList[0]) ? Math.max(0, sumList[0]) : null;
  const rainNowMm = cur && typeof cur.precipitation === 'number' && Number.isFinite(cur.precipitation) ? Math.max(0, cur.precipitation) : null;
  const wind = cur && typeof cur.wind_speed_10m === 'number' && Number.isFinite(cur.wind_speed_10m) ? Math.max(0, cur.wind_speed_10m) : null;
  const temp = cur && typeof cur.temperature_2m === 'number' && Number.isFinite(cur.temperature_2m) ? cur.temperature_2m : null;
  const hum = cur && typeof cur.relative_humidity_2m === 'number' && Number.isFinite(cur.relative_humidity_2m) ? cur.relative_humidity_2m : null;
  const clampedRain = Math.max(0, Math.min(100, rain));
  return {
    rain: clampedRain,
    rainMm,
    rainNowMm,
    intensity: classifyRainIntensity(rainMm, rainNowMm, clampedRain),
    wind,
    temp,
    hum,
    at: new Date().toISOString(),
  };
}

function startWeatherPolling({
  ioInstance,
  getMqttClient = () => null,
  weatherTopic = MQTT_WEATHER_TOPIC,
  state = defaultState,
  db = null,
  fetchFn = globalThis.fetch,
  lat = process.env.WEATHER_LAT || '-5.0892',
  lon = process.env.WEATHER_LON || '-42.8019',
  timezone = process.env.WEATHER_TZ || 'America/Fortaleza',
  intervalMs = 15 * 60 * 1000,
  retryMs = 60 * 1000,
  rateLimitMs = 30 * 60 * 1000,
  logger = console,
}) {
  let timer = null;
  let stopped = false;
  const url =
    'https://api.open-meteo.com/v1/forecast?latitude=' +
    encodeURIComponent(lat) +
    '&longitude=' +
    encodeURIComponent(lon) +
    '&current=temperature_2m,relative_humidity_2m,wind_speed_10m,precipitation&daily=precipitation_probability_max,precipitation_sum&forecast_days=1&timezone=' +
    encodeURIComponent(timezone);

  async function refresh() {
    let ok = false;
    let nextDelay = retryMs;
    try {
      const res = await fetchFn(url, { signal: AbortSignal.timeout(10000) });
      if (res.status === 429) {
        nextDelay = rateLimitMs;
        throw new Error('HTTP 429 (rate limit - aguardando 30 min mantendo cache)');
      }
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const weather = parseWeather(await res.json());
      if (!weather) throw new Error('resposta sem probabilidade de chuva');
      state.weather = weather;
      ioInstance.emit('weather_update', weather);
      publishWeatherToMqtt(getMqttClient(), weatherTopic, weather, logger);
      if (db && typeof db.saveWeather === 'function') {
        db.saveWeather(weather).catch((err) => logger.warn(`[db] falha ao salvar clima: ${err.message}`));
      }
      ok = true;
      nextDelay = intervalMs;
    } catch (err) {
      logger.warn(`[clima] falhou: ${err.message}`);
    }
    if (!stopped) {
      clearTimeout(timer);
      timer = setTimeout(refresh, ok ? intervalMs : nextDelay);
      if (timer.unref) timer.unref();
    }
    return ok;
  }

  const stop = () => { stopped = true; clearTimeout(timer); };
  return { refresh, stop };
}

/* ------------------------------------------------------------ HTTP / CORS */

function createApp({
  allowedOrigins = ALLOWED_ORIGINS,
  state = defaultState,
  brokerUrl = MQTT_BROKER_URL,
  port = PORT,
  auth = createAuth(),
  db = null,
  loginGuard = null,
  getMqttClient = () => null,
  commandTopic = MQTT_COMMAND_TOPIC,
  getIo = () => null,
  logger = console,
} = {}) {
  const app = express();
  app.disable('x-powered-by');

  const guard = loginGuard || (db ? createPersistentLoginGuard(db) : createLoginGuard());

  function getClientKeys(req) {
    const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown').split(',')[0].trim();
    const keys = [`ip:${ip}`];
    const devId = typeof req.headers['x-device-id'] === 'string' ? req.headers['x-device-id'].trim().slice(0, 64) : '';
    if (devId && /^[A-Za-z0-9_-]{8,64}$/.test(devId)) keys.push(`dev:${devId}`);
    return keys;
  }

  function requireAuth(req, res, next) {
    const token = extractBearer(req.headers.authorization);
    const session = auth.verifyToken(token);
    if (!session) return res.status(401).json({ ok: false, error: 'Sessão inválida ou expirada.' });
    req.session = session;
    return next();
  }

  app.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin) {
      res.setHeader('Vary', 'Origin');
      if (isAllowedOrigin(origin, allowedOrigins)) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Device-Id');
      }
    }
    if (req.method === 'OPTIONS') return res.sendStatus(204);
    return next();
  });

  app.use(express.json({ limit: '16kb' }));

  app.get('/', (req, res) => res.type('text/plain').send('HORTI.A backend com banco de dados ativo. Veja /health.'));

  app.get('/health', async (req, res) => {
    let dbInfo = { driver: 'memory', connected: false, telemetryCount: 0, blocksCount: 0, commandsCount: 0 };
    if (db && typeof db.getInfo === 'function') {
      try {
        dbInfo = await db.getInfo();
      } catch (err) {
        dbInfo = { driver: 'error', connected: false, error: err.message };
      }
    }
    res.status(200).json({
      status: 'ok',
      service: 'horti-a-backend',
      port,
      broker: redactUrl(brokerUrl),
      mqttConnected: state.mqttConnected,
      lastMqttError: state.lastMqttError,
      hasTelemetry: Boolean(state.lastTelemetry),
      hasWeather: Boolean(state.weather),
      db: dbInfo,
      uptime: Math.round(process.uptime()),
    });
  });

  app.get('/api/login-status', async (req, res) => {
    try {
      const status = await guard.getStatus(getClientKeys(req));
      return res.status(200).json({ ok: true, ...status });
    } catch (err) {
      logger.error(`[auth] erro ao consultar login-status: ${err.message}`);
      return res.status(200).json({ ok: true, locked: false, attempts: 0, maxAttempts: LOGIN_MAX_ATTEMPTS, remaining: LOGIN_MAX_ATTEMPTS, retryAfterMs: 0, lockedUntil: 0 });
    }
  });

  app.post('/api/login', async (req, res) => {
    try {
      const keys = getClientKeys(req);
      const current = await guard.getStatus(keys);
      if (current.locked) {
        const mins = Math.ceil(current.retryAfterMs / 60000);
        return res.status(429).json({
          ok: false,
          ...current,
          error: `Limite de ${current.maxAttempts} tentativas atingido. Aguarde ${mins} min para tentar novamente.`,
        });
      }

      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const decoded = typeof body.enc === 'string' ? decodeEnvelope(body.enc) : body;
      const { user, password } = decoded || {};

      if (!auth.verifyCredentials(user, password)) {
        const updated = await guard.recordFailure(keys);
        if (updated.locked) {
          return res.status(429).json({
            ok: false,
            ...updated,
            error: `Limite de ${updated.maxAttempts} tentativas atingido. Acesso bloqueado por 40 minutos.`,
          });
        }
        return res.status(401).json({
          ok: false,
          ...updated,
          error: `Acesso ou senha inválidos. Restam ${updated.remaining} tentativa(s).`,
        });
      }

      await guard.clear(keys);
      const session = auth.issueToken(String(user).trim().replace(/\s+/g, ' ').toUpperCase());
      return res.status(200).json({ ok: true, ...session });
    } catch (err) {
      logger.error(`[auth] erro no login: ${err.message}`);
      return res.status(500).json({ ok: false, error: 'Erro interno na autenticação.' });
    }
  });

  app.get('/api/me', requireAuth, (req, res) => {
    return res.status(200).json({ ok: true, ...req.session });
  });

  app.get('/api/bootstrap', requireAuth, async (req, res) => {
    try {
      if (db && typeof db.getBootstrapState === 'function') {
        const boot = await db.getBootstrapState();
        const mergedDevices = { ...(boot.devices || {}), ...(state.devices || {}) };
        return res.status(200).json({
          ok: true,
          ...boot,
          devices: mergedDevices,
          regional: state.regional || computeRegionalConsensus({ devices: mergedDevices, weather: state.weather || boot.weather }),
          lastTelemetry: state.lastTelemetry || boot.lastTelemetry,
          weather: state.weather || boot.weather,
        });
      }
      return res.status(200).json({
        ok: true,
        lastTelemetry: state.lastTelemetry,
        devices: state.devices || {},
        regional: state.regional || computeRegionalConsensus(state),
        weather: state.weather,
        raw: [],
        blocks: [],
        seq: 0,
        energyDays: {},
        waterDays: {},
        settings: DEFAULT_SETTINGS,
        recentCommands: [],
        db: { driver: 'none', connected: false },
      });
    } catch (err) {
      logger.error(`[api] erro em /api/bootstrap: ${err.message}`);
      return res.status(500).json({ ok: false, error: 'Erro ao carregar estado do banco de dados.' });
    }
  });

  app.get('/api/devices', requireAuth, async (req, res) => {
    try {
      const settings = db ? await db.getSettings() : DEFAULT_SETTINGS;
      const dbDevices = db && typeof db.getDeviceSnapshots === 'function' ? await db.getDeviceSnapshots() : {};
      const snapshots = { ...dbDevices, ...(state.devices || {}) };
      return res.status(200).json({
        ok: true,
        configs: settings.devices || DEFAULT_SETTINGS.devices,
        snapshots,
        regional: computeRegionalConsensus({ devices: snapshots, weather: state.weather }),
      });
    } catch (err) {
      logger.error(`[api] erro em GET /api/devices: ${err.message}`);
      return res.status(500).json({ ok: false, error: 'Erro ao listar dispositivos ESP32.' });
    }
  });

  app.put('/api/devices/:deviceId', requireAuth, async (req, res) => {
    try {
      const deviceId = String(req.params.deviceId || '').trim();
      if (!/^[A-Za-z0-9_-]{1,32}$/.test(deviceId)) {
        return res.status(400).json({ ok: false, error: 'deviceId inválido.' });
      }
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const settings = db ? await db.updateSettings({ devices: { [deviceId]: body } }) : DEFAULT_SETTINGS;
      const ioInst = typeof getIo === 'function' ? getIo() : null;
      if (ioInst && typeof ioInst.emit === 'function') {
        ioInst.emit('settings_update', settings);
      }
      return res.status(200).json({ ok: true, deviceId, config: (settings.devices || {})[deviceId], settings });
    } catch (err) {
      logger.error(`[api] erro em PUT /api/devices: ${err.message}`);
      return res.status(500).json({ ok: false, error: 'Erro ao salvar configuração da ESP32.' });
    }
  });

  app.get('/api/telemetry', requireAuth, async (req, res) => {
    try {
      const limit = Number(req.query.limit) || 100;
      const items = db ? await db.getTelemetryHistory(limit) : [];
      return res.status(200).json({ ok: true, count: items.length, items });
    } catch (err) {
      logger.error(`[api] erro em /api/telemetry: ${err.message}`);
      return res.status(500).json({ ok: false, error: 'Erro ao consultar telemetria.' });
    }
  });

  app.get('/api/blocks', requireAuth, async (req, res) => {
    try {
      const limit = Number(req.query.limit) || 20;
      const items = db ? await db.getUnifiedBlocks(limit) : [];
      return res.status(200).json({ ok: true, count: items.length, items });
    } catch (err) {
      logger.error(`[api] erro em /api/blocks: ${err.message}`);
      return res.status(500).json({ ok: false, error: 'Erro ao consultar blocos unificados.' });
    }
  });

  app.get('/api/commands', requireAuth, async (req, res) => {
    try {
      const limit = Number(req.query.limit) || 30;
      const items = db ? await db.getCommandLogs(limit) : [];
      return res.status(200).json({ ok: true, count: items.length, items });
    } catch (err) {
      logger.error(`[api] erro em /api/commands: ${err.message}`);
      return res.status(500).json({ ok: false, error: 'Erro ao consultar histórico de comandos.' });
    }
  });

  app.post('/api/commands', requireAuth, async (req, res) => {
    try {
      const command = req.body && typeof req.body === 'object' ? req.body : null;
      const ack = await dispatchCommand(command, getMqttClient(), commandTopic, logger);
      if (db && typeof db.recordCommand === 'function') {
        await db.recordCommand({
          username: req.session.user || 'OPERADOR',
          deviceId: command && command.deviceId ? command.deviceId : null,
          action: (command && command.action) || ack.action || '?',
          payload: command || {},
          ok: ack.ok,
          error: ack.error || null,
          issuedAt: ack.at,
        });
      }
      return res.status(ack.ok ? 200 : 400).json(ack);
    } catch (err) {
      logger.error(`[api] erro em POST /api/commands: ${err.message}`);
      return res.status(500).json({ ok: false, error: 'Erro ao enviar comando.' });
    }
  });

  app.get('/api/settings', requireAuth, async (req, res) => {
    try {
      const settings = db ? await db.getSettings() : DEFAULT_SETTINGS;
      return res.status(200).json({ ok: true, settings });
    } catch (err) {
      logger.error(`[api] erro em GET /api/settings: ${err.message}`);
      return res.status(500).json({ ok: false, error: 'Erro ao ler configurações.' });
    }
  });

  app.put('/api/settings', requireAuth, async (req, res) => {
    try {
      const patch = req.body && typeof req.body === 'object' ? req.body : {};
      const settings = db ? await db.updateSettings(patch) : DEFAULT_SETTINGS;
      const ioInst = typeof getIo === 'function' ? getIo() : null;
      if (ioInst && typeof ioInst.emit === 'function') {
        ioInst.emit('settings_update', settings);
      }
      return res.status(200).json({ ok: true, settings });
    } catch (err) {
      logger.error(`[api] erro em PUT /api/settings: ${err.message}`);
      return res.status(500).json({ ok: false, error: 'Erro ao salvar configurações.' });
    }
  });

  return app;
}

function createSocketServer(server, allowedOrigins = ALLOWED_ORIGINS, auth = createAuth()) {
  const io = new Server(server, {
    cors: {
      origin: (origin, callback) => {
        if (!origin || isAllowedOrigin(origin, allowedOrigins)) return callback(null, true);
        return callback(new Error('Origem nao permitida'));
      },
      methods: ['GET', 'POST'],
    },
  });

  if (auth) {
    io.use((socket, next) => {
      const fromAuth = socket.handshake && socket.handshake.auth ? socket.handshake.auth.token : null;
      const fromHeader = extractBearer(socket.handshake && socket.handshake.headers ? socket.handshake.headers.authorization : null);
      const session = auth.verifyToken(fromAuth || fromHeader);
      if (!session) return next(new Error('unauthorized'));
      socket.user = session.user;
      return next();
    });
  }

  return io;
}

/* ------------------------------------------------------ Graceful shutdown */

function createGracefulShutdown({
  detachBridge,
  stopWeather = () => {},
  mqttClient,
  io,
  server,
  db = null,
  logger = console,
  exit = process.exit,
  timeoutMs = 8000,
}) {
  let shuttingDown = false;
  return function gracefulShutdown(signal, exitCode = 0) {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.log(`[shutdown] ${signal} recebido`);

    setTimeout(() => {
      logger.error('[shutdown] timeout; forcando saida');
      exit(1);
    }, timeoutMs).unref();

    try {
      stopWeather();
      detachBridge();
    } catch (err) {
      logger.error(`[shutdown] teardown: ${err.message}`);
    }

    const finalize = () => {
      Promise.resolve(db && typeof db.close === 'function' ? db.close() : null)
        .catch((err) => logger.error(`[shutdown] erro ao fechar db: ${err.message}`))
        .finally(() => exit(exitCode));
    };

    mqttClient.end(false, {}, () => {
      io.close(() => {
        if (server.listening) server.close(finalize);
        else finalize();
      });
    });
  };
}

/* -------------------------------------------------------------------- Main */

async function initDatabaseWithRetry(db, retries = 3, delayMs = 1500, logger = console) {
  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      return await db.init();
    } catch (err) {
      logger.warn(`[db] tentativa ${attempt}/${retries} falhou: ${err.message}`);
      if (attempt === retries) throw err;
      await new Promise((r) => setTimeout(r, delayMs * attempt));
    }
  }
  return null;
}

async function start() {
  const state = defaultState;
  const auth = createAuth();
  const db = createDatabase();

  const dbInfo = await initDatabaseWithRetry(db);
  const restored = await db.getBootstrapState();
  if (restored.lastTelemetry) state.lastTelemetry = restored.lastTelemetry;
  if (restored.devices) state.devices = restored.devices;
  if (restored.weather) state.weather = restored.weather;
  state.regional = computeRegionalConsensus(state);

  const mqttClient = mqtt.connect(MQTT_BROKER_URL, {
    clientId: `hortia-backend-${randomBytes(4).toString('hex')}`,
    username: process.env.MQTT_USERNAME || undefined,
    password: process.env.MQTT_PASSWORD || undefined,
    reconnectPeriod: 5000,
    connectTimeout: 30000,
    clean: true,
  });

  let io = null;
  const app = createApp({
    state,
    auth,
    db,
    getMqttClient: () => mqttClient,
    commandTopic: MQTT_COMMAND_TOPIC,
    getIo: () => io,
  });
  const server = http.createServer(app);
  io = createSocketServer(server, ALLOWED_ORIGINS, auth);

  const detachBridge = attachMqttBridge({
    ioInstance: io,
    client: mqttClient,
    topic: MQTT_TOPIC,
    weatherTopic: MQTT_WEATHER_TOPIC,
    state,
    db,
  });
  registerSocketHandlers({ ioInstance: io, getMqttClient: () => mqttClient, state, db });
  const weatherPoller = startWeatherPolling({
    ioInstance: io,
    getMqttClient: () => mqttClient,
    weatherTopic: MQTT_WEATHER_TOPIC,
    state,
    db,
  });
  weatherPoller.refresh();

  const gracefulShutdown = createGracefulShutdown({
    detachBridge,
    stopWeather: weatherPoller.stop,
    mqttClient,
    io,
    server,
    db,
  });
  process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
  process.on('SIGINT', () => gracefulShutdown('SIGINT'));
  process.on('unhandledRejection', (reason) => console.error('[fatal?] unhandledRejection:', reason));
  process.on('uncaughtException', (err) => {
    console.error('[fatal] uncaughtException:', err);
    gracefulShutdown('uncaughtException', 1);
  });

  server.listen(PORT, HOST, () => {
    console.log(`[http] escutando em ${HOST}:${PORT}`);
    console.log(`[db] driver=${dbInfo.driver} destino=${dbInfo.target} amostras=${dbInfo.telemetryCount} blocos=${dbInfo.blocksCount}`);
    console.log(`[mqtt] broker ${redactUrl(MQTT_BROKER_URL)} topico ${MQTT_TOPIC}`);
    console.log(`[cors] origens: ${ALLOWED_ORIGINS.join(', ') || '(nenhuma)'} + *.netlify.app`);
    console.log(`[auth] login habilitado para acesso "${AUTH_USER}"`);
  });
}

if (require.main === module) {
  start().catch((err) => {
    console.error('[fatal] falha ao iniciar servidor:', err);
    process.exit(1);
  });
}

module.exports = {
  RAIN_RULE_REF,
  LOGIN_MAX_ATTEMPTS,
  LOGIN_LOCKOUT_MS,
  isAllowedOrigin,
  parseAllowedOrigins,
  createAuth,
  createLoginGuard,
  createPersistentLoginGuard,
  evaluateRainSuppression,
  createState,
  computeRegionalConsensus,
  attachMqttBridge,
  parseWeather,
  startWeatherPolling,
  registerSocketHandlers,
  validateCommand,
  dispatchCommand,
  createApp,
  createSocketServer,
  createGracefulShutdown,
  initDatabaseWithRetry,
};
