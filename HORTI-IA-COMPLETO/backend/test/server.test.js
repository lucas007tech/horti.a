'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const {
  isAllowedOrigin,
  createAuth,
  createLoginGuard,
  evaluateRainSuppression,
  createState,
  computeRegionalConsensus,
  attachMqttBridge,
  parseWeather,
  startWeatherPolling,
  registerSocketHandlers,
  createApp,
  createGracefulShutdown,
} = require('../server');

/* ------------------------------------------------------------ Test Doubles */

const silent = { log() {}, warn() {}, error() {} };

class FakeMqttClient extends EventEmitter {
  constructor() {
    super();
    this.connected = false;
    this.subscriptions = [];
    this.published = [];
    this.ended = false;
  }
  subscribe(topic, opts, cb) { this.subscriptions.push({ topic, opts }); if (cb) cb(null); }
  publish(topic, payload, opts, cb) { this.published.push({ topic, payload: JSON.parse(payload), opts }); if (cb) cb(null); }
  end(force, opts, cb) { this.ended = true; if (cb) cb(); }
}

class FakeIo {
  constructor() { this.emitted = []; this.bus = new EventEmitter(); }
  emit(event, data) { this.emitted.push({ event, data }); return true; }
  on(event, fn) { this.bus.on(event, fn); return this; }
  off(event, fn) { this.bus.off(event, fn); return this; }
  close(cb) { cb(); }
}

class FakeSocket {
  constructor() { this.emitted = []; this.handlers = {}; }
  on(event, fn) { this.handlers[event] = fn; }
  emit(event, data) { this.emitted.push({ event, data }); }
  trigger(event, ...args) { return this.handlers[event](...args); }
}

const setup = () => {
  const client = new FakeMqttClient();
  const io = new FakeIo();
  const state = createState();
  const args = { ioInstance: io, client, topic: 'hortia/+/telemetry', state, logger: silent };
  return { client, io, state, args };
};

const telemetry = (pct, air = { temp: 27.5, hum: 72, fault: false }) =>
  Buffer.from(JSON.stringify({ deviceId: 'esp32-001', soil: { pct }, air }));

/* -------------------------------------------------------------------- CORS */

test('isAllowedOrigin: listadas, *.netlify.app (com/sem barra) e nao autorizadas', () => {
  const allowed = ['https://horti.example.com'];
  for (const ok of [
    'https://horti.example.com',
    'https://horti.example.com/',
    'https://meu-site.netlify.app',
    'https://meu-site.netlify.app/',
    'https://deploy-preview-3--meu-site.netlify.app',
  ]) assert.equal(isAllowedOrigin(ok, allowed), true, ok);

  for (const bad of [
    'https://evil.example.com',
    'https://netlify.app.evil.com',
    'https://evil.com/.netlify.app',
    'http://meu-site.netlify.app',
    'https://netlify.app',
    'null',
    '',
    undefined,
  ]) assert.equal(isAllowedOrigin(bad, allowed), false, String(bad));
});

/* ------------------------------------------------------------------ Bridge */

test('attachMqttBridge e idempotente: connect repetido nao duplica listeners nem eventos', () => {
  const { client, io, args } = setup();
  attachMqttBridge(args);
  attachMqttBridge(args);
  client.emit('connect');
  client.emit('connect');
  client.emit('connect');

  for (const name of ['connect', 'close', 'error', 'message']) {
    assert.equal(client.listenerCount(name), 1, name);
  }
  assert.ok(client.subscriptions.length >= 3);
  assert.ok(client.subscriptions.every((s) => s.opts.qos === 1 && s.topic === 'hortia/+/telemetry'));

  client.emit('message', 'hortia/esp32-001/telemetry', telemetry(40));
  assert.equal(io.emitted.filter((e) => e.event === 'telemetry_update').length, 1);
});

test('teardown remove apenas os listeners da ponte e preserva os de terceiros', () => {
  const { client, args } = setup();
  const foreign = () => {};
  client.on('connect', foreign);

  const detach = attachMqttBridge(args);
  assert.equal(client.listenerCount('connect'), 2);

  detach();
  for (const name of ['close', 'error', 'message']) assert.equal(client.listenerCount(name), 0, name);
  assert.deepEqual(client.listeners('connect'), [foreign]);
});

test('payloads malformados nao derrubam o processo nem emitem eventos', () => {
  const { client, io, state, args } = setup();
  attachMqttBridge(args);

  for (const bad of ['not json{', 'null', '[1,2,3]', '"texto"', '']) {
    assert.doesNotThrow(() => client.emit('message', 'hortia/x/telemetry', Buffer.from(bad)), bad);
  }
  assert.equal(io.emitted.length, 0);
  assert.equal(state.lastTelemetry, null);

  client.emit('message', 'hortia/x/telemetry', telemetry(55));
  assert.equal(io.emitted.length, 1);
});

test('telemetry_update envia rainRule calculada e repassa lastTelemetry para novos clientes', () => {
  const { client, io, state, args } = setup();
  state.weather = { rain: 80, at: '2026-11-30T14:00:00.000Z' };
  attachMqttBridge(args);
  registerSocketHandlers({ ioInstance: io, getMqttClient: () => client, state, logger: silent });

  const early = new FakeSocket();
  io.bus.emit('connection', early);
  assert.equal(early.emitted.length, 1, 'recebe weather_update inicial');

  client.emit('message', 'hortia/esp32-001/telemetry', telemetry(42, { temp: 25, hum: 80, fault: false }));
  const event = io.emitted.find((e) => e.event === 'telemetry_update').data;
  assert.equal(event.topic, 'hortia/esp32-001/telemetry');
  assert.equal(event.payload.soil.pct, 42);
  assert.equal(event.rainRule.blocked, true);
  assert.ok(event.rainRule.index >= 100);
  assert.ok(!Number.isNaN(Date.parse(event.receivedAt)));

  const late = new FakeSocket();
  io.bus.emit('connection', late);
  assert.equal(late.emitted[0].event, 'telemetry_update');
  assert.deepEqual(late.emitted[0].data, event);
});

/* ---------------------------------------------------------------- Comandos */

test('send_command: publica relay e solar (opcao 3) e confirma com command_ack', async () => {
  const { client, io, state } = setup();
  client.connected = true;
  registerSocketHandlers({ ioInstance: io, getMqttClient: () => client, state, commandTopic: 'hortia/commands', logger: silent });
  const socket = new FakeSocket();
  io.bus.emit('connection', socket);

  await socket.trigger('send_command', { action: 'relay_on', value: 60 });
  await socket.trigger('send_command', { action: 'solar_set', value: 120 });
  await socket.trigger('send_command', { action: 'solar_auto' });
  await socket.trigger('send_command', { action: 'soil_limits', on: 35, off: 80 });

  assert.equal(client.published.length, 4);
  assert.equal(client.published[0].payload.action, 'relay_on');
  assert.equal(client.published[0].payload.value, 60);
  assert.equal(client.published[1].payload.action, 'solar_set');
  assert.equal(client.published[1].payload.value, 120);
  assert.equal(client.published[2].payload.action, 'solar_auto');
  assert.equal(client.published[3].payload.action, 'soil_limits');
  assert.equal(client.published[3].payload.on, 35);
  assert.equal(client.published[3].payload.off, 80);
  assert.ok(socket.emitted.every((e) => e.event === 'command_ack' && e.data.ok === true));
});

test('send_command: rejeita broker offline, acao invalida e valores fora de faixa', async () => {
  const { client, io, state } = setup();
  registerSocketHandlers({ ioInstance: io, getMqttClient: () => client, state, logger: silent });
  const socket = new FakeSocket();
  io.bus.emit('connection', socket);

  await socket.trigger('send_command', { action: 'relay_on' });
  assert.equal(socket.emitted.at(-1).data.ok, false);

  client.connected = true;
  await socket.trigger('send_command', { action: 'format_disk' });
  await socket.trigger('send_command', { action: 'solar_set', value: 10 });
  await socket.trigger('send_command', { action: 'solar_set', value: 180 });
  await socket.trigger('send_command', { action: 'solar_set' });
  await socket.trigger('send_command', { action: 'relay_on', value: 'abc' });
  await socket.trigger('send_command', { action: 'relay_on', value: 999 });
  await socket.trigger('send_command', { action: 'relay_on', value: '' });
  await socket.trigger('send_command', { action: 'soil_limits', on: 70, off: 60 });
  await socket.trigger('send_command', { action: 'soil_limits', on: 50, off: 55 });
  await socket.trigger('send_command', null);
  assert.equal(client.published.length, 0);
  assert.ok(socket.emitted.every((e) => e.data.ok === false));
});

/* ------------------------------------------- Regra de 3 Composta (Clima) */

test('evaluateRainSuppression: aplica regra de 3 composta corretamente', () => {
  // Chuva forte (80%) + ar umido (80%) + temp amena (25 C) => I = 126.8 >= 100 -> bloqueia
  const rainy = evaluateRainSuppression({ rain: 80, airTemp: 25, airHum: 80 });
  assert.equal(rainy.ready, true);
  assert.equal(rainy.blocked, true);
  assert.ok(rainy.index > 120);

  // Chuva 70%, mas muito calor (36 C) e ar seco (45%) => I = 43.3 < 100 -> nao bloqueia
  const hotDry = evaluateRainSuppression({ rain: 70, airTemp: 36, airHum: 45 });
  assert.equal(hotDry.blocked, false);
  assert.ok(hotDry.index < 50);

  // Frio e umido, mas baixa chance de chuva (30% < 60%) -> nao bloqueia
  const coldNoRain = evaluateRainSuppression({ rain: 30, airTemp: 12, airHum: 95 });
  assert.equal(coldNoRain.blocked, false);

  // Sem dado do DHT11 -> fail-safe nao bloqueia
  const missing = evaluateRainSuppression({ rain: 90, airTemp: null, airHum: 80 });
  assert.equal(missing.ready, false);
  assert.equal(missing.blocked, false);
});

/* ----------------------------------------------------------- Autenticacao */

test('createAuth: valida HORTA JN / HORTI.A, emite e verifica token HMAC', () => {
  const auth = createAuth({ user: 'HORTA JN', pass: 'HORTI.A', secret: 'test-secret', ttlMs: 60000 });
  assert.equal(auth.verifyCredentials('HORTA JN', 'HORTI.A'), true);
  assert.equal(auth.verifyCredentials('  horta   jn ', 'horti.a'), true);
  assert.equal(auth.verifyCredentials('HORTA JN', 'ERRADA'), false);
  assert.equal(auth.verifyCredentials('OUTRO', 'HORTI.A'), false);

  const now = 1_700_000_000_000;
  const issued = auth.issueToken('HORTA JN', now);
  assert.equal(auth.verifyToken(issued.token, now + 1000).user, 'HORTA JN');
  assert.equal(auth.verifyToken(issued.token, now + 70000), null);
  assert.equal(auth.verifyToken(issued.token + 'x', now + 1000), null);
});

test('createLoginGuard: bloqueia por 40 min apos 8 tentativas e libera apos expirar', () => {
  let now = 1_700_000_000_000;
  const guard = createLoginGuard({ maxAttempts: 8, lockoutMs: 40 * 60 * 1000, nowFn: () => now });
  const keys = ['ip:10.0.0.1'];

  for (let i = 1; i <= 7; i++) {
    const st = guard.recordFailure(keys);
    assert.equal(st.locked, false);
    assert.equal(st.remaining, 8 - i);
  }
  const locked = guard.recordFailure(keys);
  assert.equal(locked.locked, true);
  assert.equal(locked.remaining, 0);
  assert.equal(locked.retryAfterMs, 40 * 60 * 1000);

  // Outro navegador no mesmo IP (sem X-Device-Id) tambem recebe bloqueado
  assert.equal(guard.getStatus(['ip:10.0.0.1']).locked, true);

  // Apos 39 min ainda bloqueado
  now += 39 * 60 * 1000;
  assert.equal(guard.getStatus(['ip:10.0.0.1']).locked, true);

  // Apos 40 min reinicia limite para 8 novas tentativas
  now += 60 * 1000;
  const reset = guard.getStatus(['ip:10.0.0.1']);
  assert.equal(reset.locked, false);
  assert.equal(reset.remaining, 8);
});

/* ------------------------------------------------------------ HTTP + Login */

test('GET /health, POST /api/login, GET /api/me e preflight CORS', async () => {
  const state = createState();
  const auth = createAuth({ user: 'HORTA JN', pass: 'HORTI.A', secret: 'test-secret' });
  const app = createApp({
    state,
    auth,
    allowedOrigins: ['http://localhost:8888'],
    brokerUrl: 'mqtt://user:secret@broker.emqx.io:1883',
    port: 0,
  });
  const server = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
  const base = `http://127.0.0.1:${server.address().port}`;

  try {
    const health = await fetch(`${base}/health`);
    assert.equal(health.status, 200);
    const body = await health.json();
    assert.equal(body.status, 'ok');
    assert.ok(!JSON.stringify(body).includes('secret'), 'credenciais nao podem vazar');

    const badLogin = await fetch(`${base}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ user: 'HORTA JN', password: 'ERRADA' }),
    });
    assert.equal(badLogin.status, 401);

    const goodLogin = await fetch(`${base}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ user: 'HORTA JN', password: 'HORTI.A' }),
    });
    assert.equal(goodLogin.status, 200);
    const session = await goodLogin.json();
    assert.equal(session.ok, true);
    assert.ok(session.token);

    const meOk = await fetch(`${base}/api/me`, { headers: { Authorization: `Bearer ${session.token}` } });
    assert.equal(meOk.status, 200);
    const meNoAuth = await fetch(`${base}/api/me`);
    assert.equal(meNoAuth.status, 401);

    const ok = await fetch(`${base}/health`, { method: 'OPTIONS', headers: { Origin: 'https://app.netlify.app' } });
    assert.equal(ok.status, 204);
    assert.equal(ok.headers.get('access-control-allow-origin'), 'https://app.netlify.app');
    assert.equal(ok.headers.get('vary'), 'Origin');

    const bad = await fetch(`${base}/health`, { method: 'OPTIONS', headers: { Origin: 'https://evil.example.com' } });
    assert.equal(bad.status, 204);
    assert.equal(bad.headers.get('access-control-allow-origin'), null);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

/* --------------------------------------------------------- Graceful shutdown */

test('gracefulShutdown: teardown, para clima, encerra MQTT/io/http e sai uma unica vez com 0', async () => {
  const client = new FakeMqttClient();
  const io = new FakeIo();
  const server = { listening: true, close(cb) { this.listening = false; cb(); } };
  const exits = [];
  let detached = 0;
  let weatherStopped = 0;

  const done = new Promise((resolve) => {
    const shutdown = createGracefulShutdown({
      detachBridge: () => { detached += 1; },
      stopWeather: () => { weatherStopped += 1; },
      mqttClient: client, io, server, logger: silent,
      exit: (code) => { exits.push(code); resolve(); },
    });
    shutdown('SIGTERM');
    shutdown('SIGINT');
  });
  await done;

  assert.equal(detached, 1);
  assert.equal(weatherStopped, 1);
  assert.equal(client.ended, true);
  assert.equal(server.listening, false);
  assert.deepEqual(exits, [0]);
});

/* ----------------------- Clima hibrido (Open-Meteo + prioridade DHT11) */

test('clima hibrido: busca chuva e fallback temp/hum na Open-Meteo e usa fallback quando DHT11 falha', async () => {
  const emitted = [];
  const io = { emit: (ev, p) => emitted.push([ev, p]) };
  const client = new FakeMqttClient();
  client.connected = true;
  const state = createState();
  const body = {
    current: { temperature_2m: 25.5, relative_humidity_2m: 82, wind_speed_10m: 16.4, precipitation: 1.8 },
    daily: { precipitation_probability_max: [75], precipitation_sum: [12.6] },
  };
  let mode = 'ok';
  const fetchFn = async (url) => {
    assert.ok(url.includes('precipitation_probability_max'));
    assert.ok(url.includes('precipitation_sum'));
    assert.ok(url.includes('wind_speed_10m'));
    assert.ok(url.includes('temperature_2m'));
    if (mode === 'fail') throw new Error('rede');
    if (mode === 'bad') return { ok: false, status: 500, json: async () => ({}) };
    return { ok: true, json: async () => body };
  };
  const poller = startWeatherPolling({
    ioInstance: io,
    getMqttClient: () => client,
    weatherTopic: 'hortia/weather',
    state,
    fetchFn,
    logger: silent,
    intervalMs: 3600000,
    retryMs: 3600000,
  });
  assert.equal(await poller.refresh(), true);
  assert.equal(emitted.length, 1);
  assert.equal(emitted[0][0], 'weather_update');
  assert.equal(state.weather.rain, 75);
  assert.equal(state.weather.rainMm, 12.6);
  assert.equal(state.weather.wind, 16.4);
  assert.equal(state.weather.intensity, 'Forte');
  assert.equal(state.weather.temp, 25.5);
  assert.equal(state.weather.hum, 82);
  assert.equal(client.published.length, 1);
  assert.equal(client.published[0].topic, 'hortia/weather');
  assert.equal(client.published[0].opts.retain, true);
  assert.equal(client.published[0].payload.rain, 75);
  assert.equal(client.published[0].payload.temp, 25.5);

  // Quando DHT11 falha, bridge usa fallback Open-Meteo para a Regra de 3 Composta
  const io2 = new FakeIo();
  const client2 = new FakeMqttClient();
  attachMqttBridge({ ioInstance: io2, client: client2, state, logger: silent });
  client2.emit('message', 'hortia/esp32-001/telemetry', Buffer.from(JSON.stringify({
    deviceId: 'esp32-001',
    soil: { pct: 25 },
    air: { temp: null, hum: null, fault: true },
  })));
  const evFallback = io2.emitted.at(-1).data;
  assert.equal(evFallback.rainRule.source, 'open-meteo');
  assert.equal(evFallback.rainRule.blocked, true);

  // Quando DHT11 conecta, prioriza DHT11
  client2.emit('message', 'hortia/esp32-001/telemetry', Buffer.from(JSON.stringify({
    deviceId: 'esp32-001',
    soil: { pct: 25 },
    air: { temp: 36, hum: 40, fault: false },
  })));
  const evDht = io2.emitted.at(-1).data;
  assert.equal(evDht.rainRule.source, 'dht11');
  assert.equal(evDht.rainRule.blocked, false);

  mode = 'fail';
  assert.equal(await poller.refresh(), false);
  mode = 'bad';
  assert.equal(await poller.refresh(), false);
  assert.equal(emitted.length, 1);
  assert.equal(state.weather.rain, 75);
  poller.stop();
  assert.equal(parseWeather({}), null);
  assert.equal(parseWeather({ daily: { precipitation_probability_max: ['x'] } }), null);
});

test('computeRegionalConsensus calcula media DHT11/solo entre multiplas ESP32 e ignora falha', () => {
  const now = Date.now();
  const state = createState();
  state.weather = { rain: 75, temp: 30, hum: 60 };
  state.devices = {
    'esp32-001': {
      receivedAt: new Date(now - 2000).toISOString(),
      payload: { soil: { pct: 40 }, air: { temp: 26.0, hum: 80.0, fault: false }, relay: { on: false, totalMl: 1200 } },
    },
    'esp32-002': {
      receivedAt: new Date(now - 4000).toISOString(),
      payload: { soil: { pct: 60 }, air: { temp: 24.0, hum: 76.0, fault: false }, relay: { on: true, totalMl: 800 } },
    },
    'esp32-003': {
      receivedAt: new Date(now - 3000).toISOString(),
      payload: { soil: { pct: 50 }, air: { temp: null, hum: null, fault: true }, relay: { on: false, totalMl: 500 } },
    },
  };
  const reg = computeRegionalConsensus(state, 60000, now);
  assert.equal(reg.onlineCount, 3);
  assert.equal(reg.dhtCount, 2);
  assert.equal(reg.avgTemp, 25.0);
  assert.equal(reg.avgHum, 78.0);
  assert.equal(reg.avgSoil, 50.0);
  assert.equal(reg.totalWaterMl, 2500);
  assert.equal(reg.activeValves, 1);
  assert.equal(reg.airSource, 'consenso-2-dht11');
  assert.equal(reg.rainRule.blocked, true);
});

test('send_command aceita solar_stop e startWeatherPolling trata HTTP 429 sem perder cache', async () => {
  const { client, io, state } = setup();
  client.connected = true;
  registerSocketHandlers({ ioInstance: io, getMqttClient: () => client, state, logger: silent });
  const socket = new FakeSocket();
  io.bus.emit('connection', socket);

  await socket.trigger('send_command', { action: 'solar_stop', deviceId: 'esp32-001' });
  assert.equal(client.published.at(-1).payload.action, 'solar_stop');
  assert.equal(client.published.at(-1).payload.deviceId, 'esp32-001');
  assert.equal(socket.emitted.at(-1).data.ok, true);

  state.weather = { rain: 40, temp: 29, hum: 65 };
  const poller = startWeatherPolling({
    ioInstance: io,
    state,
    fetchFn: async () => ({ ok: false, status: 429, json: async () => ({}) }),
    logger: silent,
    intervalMs: 3600000,
    retryMs: 3600000,
    rateLimitMs: 3600000,
  });
  assert.equal(await poller.refresh(), false);
  assert.equal(state.weather.rain, 40);
  poller.stop();
});
