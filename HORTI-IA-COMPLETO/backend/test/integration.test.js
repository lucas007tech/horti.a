'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const {
  createAuth,
  createState,
  attachMqttBridge,
  registerSocketHandlers,
  createApp,
  createSocketServer,
} = require('../server');
const { createFileDatabase } = require('../db');

const silent = { log() {}, warn() {}, error() {} };
const ENVELOPE_KEY = 'H0rt1A#Sec2026!v4';

function packEnvelope(obj) {
  const bytes = Buffer.from(JSON.stringify(obj), 'utf8');
  const out = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    out[i] = bytes[i] ^ ENVELOPE_KEY.charCodeAt(i % ENVELOPE_KEY.length);
  }
  return out.toString('base64url');
}

class FakeMqttClient extends EventEmitter {
  constructor() {
    super();
    this.connected = true;
    this.published = [];
  }
  subscribe(t, o, cb) { if (cb) cb(null); }
  publish(topic, payload, opts, cb) {
    this.published.push({ topic, payload: JSON.parse(payload), opts });
    if (cb) cb(null);
  }
  end(f, o, cb) { if (cb) cb(); }
}

test('Integracao Completa: Login cifrado -> DB -> MQTT -> Blocos -> Settings -> Comandos REST -> Reinicio', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hortia-int-'));
  const dataFile = path.join(tmpDir, 'hortia-int.json');
  const auth = createAuth({ user: 'HORTA JN', pass: 'HORTI.A', secret: 'integration-secret' });

  async function bootServer() {
    const db = createFileDatabase({ dataFile, batchSize: 3, logger: silent });
    await db.init();
    const state = createState();
    const restored = await db.getBootstrapState();
    if (restored.lastTelemetry) state.lastTelemetry = restored.lastTelemetry;
    if (restored.weather) state.weather = restored.weather;

    const mqttClient = new FakeMqttClient();
    let io = null;
    const app = createApp({
      state,
      auth,
      db,
      allowedOrigins: ['http://127.0.0.1:8888'],
      getMqttClient: () => mqttClient,
      commandTopic: 'hortia-jn-9f4k7x2m8q3v/commands',
      getIo: () => io,
      logger: silent,
    });
    const server = http.createServer(app);
    io = createSocketServer(server, ['http://127.0.0.1:8888'], auth);
    const detach = attachMqttBridge({
      ioInstance: io,
      client: mqttClient,
      topic: 'hortia-jn-9f4k7x2m8q3v/+/telemetry',
      state,
      db,
      logger: silent,
    });
    const offSock = registerSocketHandlers({ ioInstance: io, getMqttClient: () => mqttClient, state, db, logger: silent });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${server.address().port}`;

    return {
      base,
      db,
      mqttClient,
      async stop() {
        detach();
        offSock();
        await new Promise((r) => io.close(r));
        if (server.listening) await new Promise((r) => server.close(r));
        await db.close();
      },
    };
  }

  try {
    // 1. Primeira execucao do servidor
    const s1 = await bootServer();
    try {
      // /health reporta DB conectado
      const hRes = await fetch(`${s1.base}/health`);
      assert.equal(hRes.status, 200);
      const health = await hRes.json();
      assert.equal(health.status, 'ok');
      assert.equal(health.db.connected, true);
      assert.equal(health.db.driver, 'file');

      // Endpoints protegidos exigem Bearer token
      assert.equal((await fetch(`${s1.base}/api/bootstrap`)).status, 401);
      assert.equal((await fetch(`${s1.base}/api/telemetry`)).status, 401);
      assert.equal((await fetch(`${s1.base}/api/settings`)).status, 401);

      // Login usando envelope cifrado (igual ao frontend)
      const loginRes = await fetch(`${s1.base}/api/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Device-Id': 'dev_test123456' },
        body: JSON.stringify({ enc: packEnvelope({ user: 'HORTA JN', password: 'HORTI.A' }) }),
      });
      assert.equal(loginRes.status, 200);
      const { token } = await loginRes.json();
      assert.ok(token);
      const headers = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };

      // Simula 3 pacotes MQTT chegando da ESP32 (fecha 1 Bloco Unificado porque batchSize=3)
      for (const [i, pct] of [32, 35, 38].entries()) {
        s1.mqttClient.emit('message', 'hortia-jn-9f4k7x2m8q3v/esp32-001/telemetry', Buffer.from(JSON.stringify({
          deviceId: 'esp32-001',
          soil: { pct, raw: 2600 - i * 80, onPct: 20, offPct: 85, fault: false },
          air: { temp: 28.4 + i * 0.2, hum: 66, fault: false },
          relay: { on: false, mode: 'auto', totalMl: 1000 + i * 500, cycleMl: 0, flowLpm: 4.5 },
          solar: {
            angle: 90 + i * 5,
            mode: 'auto',
            left: 2000,
            right: 1900,
            energy: { genW: 14.5, pumpW: 0, producedKwh: 0.05, pumpKwh: 0.01, storedKwh: 0.06, usedKwh: 0.02 + i * 0.01, batteryPct: 72 },
          },
        })));
      }
      await new Promise((r) => setTimeout(r, 80));

      // Atualiza configuracoes de custo e limites no banco via PUT /api/settings
      const putRes = await fetch(`${s1.base}/api/settings`, {
        method: 'PUT',
        headers,
        body: JSON.stringify({
          soilLimits: { on: 30, off: 80 },
          tariff: { dist: 'enel_sp', flag: 'red1', waterComp: 'cagece_ce', waterTaxMode: 'water_only' },
        }),
      });
      assert.equal(putRes.status, 200);
      const putBody = await putRes.json();
      assert.equal(putBody.settings.tariff.dist, 'enel_sp');
      assert.equal(putBody.settings.tariff.waterComp, 'cagece_ce');

      // Dispara comando via POST /api/commands (auditoria gravada no DB)
      const cmdRes = await fetch(`${s1.base}/api/commands`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ action: 'solar_set', value: 125 }),
      });
      assert.equal(cmdRes.status, 200);
      assert.equal(s1.mqttClient.published.at(-1).payload.action, 'solar_set');
      assert.equal(s1.mqttClient.published.at(-1).payload.value, 125);

      // Valida consultas REST
      const telBody = await (await fetch(`${s1.base}/api/telemetry?limit=10`, { headers })).json();
      assert.equal(telBody.count, 3);
      const blkBody = await (await fetch(`${s1.base}/api/blocks?limit=10`, { headers })).json();
      assert.equal(blkBody.count, 1);
      assert.equal(blkBody.items[0].soil, 35);
      const cmdLogBody = await (await fetch(`${s1.base}/api/commands?limit=10`, { headers })).json();
      assert.equal(cmdLogBody.count, 1);
      assert.equal(cmdLogBody.items[0].action, 'solar_set');
    } finally {
      await s1.stop();
    }

    // 2. Segunda execucao (simula servidor reiniciando no Render e recuperando 100% do banco)
    const s2 = await bootServer();
    try {
      const login2 = await (await fetch(`${s2.base}/api/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ user: 'HORTA JN', password: 'HORTI.A' }),
      })).json();
      const headers2 = { Authorization: `Bearer ${login2.token}` };

      const boot = await (await fetch(`${s2.base}/api/bootstrap`, { headers: headers2 })).json();
      assert.equal(boot.ok, true);
      assert.equal(boot.db.telemetryCount, 3);
      assert.equal(boot.db.blocksCount, 1);
      assert.equal(boot.db.commandsCount, 1);
      assert.equal(boot.lastTelemetry.payload.soil.pct, 38);
      assert.deepEqual(boot.settings.soilLimits, { on: 30, off: 80 });
      assert.equal(boot.settings.tariff.dist, 'enel_sp');
      assert.equal(boot.settings.tariff.waterComp, 'cagece_ce');
      assert.equal(boot.recentCommands[0].action, 'solar_set');

      // Preflight CORS aceita PUT para /api/settings
      const corsPut = await fetch(`${s2.base}/api/settings`, {
        method: 'OPTIONS',
        headers: { Origin: 'https://hortia-prod.netlify.app' },
      });
      assert.equal(corsPut.status, 204);
      assert.ok((corsPut.headers.get('access-control-allow-methods') || '').includes('PUT'));
    } finally {
      await s2.stop();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
