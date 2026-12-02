'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  SCHEMA_PATH,
  DEFAULT_SETTINGS,
  sanitizeSettingsPatch,
  shouldUseSsl,
  redactDbUrl,
  createFileDatabase,
  createPostgresDatabase,
} = require('../db');

const silent = { log() {}, warn() {}, error() {} };

function makeSample(pct, usedKwh, totalMl, deviceId = 'esp32-001') {
  return {
    topic: `hortia-jn-9f4k7x2m8q3v/${deviceId}/telemetry`,
    receivedAt: new Date().toISOString(),
    rainRule: { ready: true, blocked: false, index: 42.5, rain: 25, airTemp: 29.2, airHum: 62, source: 'dht11' },
    payload: {
      deviceId,
      soil: { pct, raw: Math.round(4095 - pct * 25), onPct: 20, offPct: 85, fault: false },
      air: { temp: 29.2, hum: 62, fault: false, source: 'dht11' },
      relay: { on: pct < 25, mode: 'auto', totalMl, cycleMl: 150, flowLpm: 4.5, rainBlocked: false, rainIndex: 42.5, rainProb: 25 },
      solar: {
        angle: 95,
        mode: 'auto',
        left: 2100,
        right: 1950,
        energy: { genW: 15.2, pumpW: 12.0, producedKwh: 0.08, pumpKwh: 0.02, storedKwh: 0.06, usedKwh, batteryPct: 71 },
      },
    },
  };
}

test('schema.sql contem todas as 6 tabelas e indices PostgreSQL', () => {
  const sql = fs.readFileSync(SCHEMA_PATH, 'utf8');
  for (const table of [
    'telemetry_samples',
    'unified_blocks',
    'daily_ledgers',
    'command_logs',
    'app_settings',
    'login_guards',
  ]) {
    assert.ok(sql.includes(`CREATE TABLE IF NOT EXISTS ${table}`), `falta tabela ${table}`);
  }
  for (const idx of [
    'idx_telemetry_received_at',
    'idx_telemetry_device_time',
    'idx_unified_blocks_seq',
    'idx_command_logs_issued_at',
  ]) {
    assert.ok(sql.includes(`CREATE INDEX IF NOT EXISTS ${idx}`), `falta indice ${idx}`);
  }
});

test('shouldUseSsl e redactDbUrl: Neon/Supabase/Render usam SSL e nunca vazam senha', () => {
  assert.deepEqual(shouldUseSsl('postgresql://user:supersecret@ep-cool-123.us-east-2.aws.neon.tech/hortia?sslmode=require'), { rejectUnauthorized: false });
  assert.deepEqual(shouldUseSsl('postgresql://postgres:pass@db.abc.supabase.co:5432/postgres'), { rejectUnauthorized: false });
  assert.equal(shouldUseSsl('postgresql://postgres:pass@localhost:5432/hortia'), false);
  assert.equal(shouldUseSsl('postgresql://postgres:pass@127.0.0.1:5432/hortia'), false);
  assert.equal(shouldUseSsl('postgresql://user:pass@remote.host/db?sslmode=disable'), false);

  const redacted = redactDbUrl('postgresql://admin:minhaSenha123@ep-test.neon.tech/hortia');
  assert.ok(!redacted.includes('minhaSenha123'));
  assert.ok(!redacted.includes('admin'));
  assert.ok(redacted.includes('ep-test.neon.tech/hortia'));
});

test('sanitizeSettingsPatch valida limites de solo e tarifas de energia/agua', () => {
  const ok = sanitizeSettingsPatch({
    soilLimits: { on: 35, off: 80 },
    tariff: { dist: 'enel_sp', flag: 'red1', waterComp: 'cagece_ce', waterTaxMode: 'water_only' },
  }, DEFAULT_SETTINGS);
  assert.deepEqual(ok.soilLimits, { on: 35, off: 80 });
  assert.deepEqual(ok.tariff, { dist: 'enel_sp', flag: 'red1', waterComp: 'cagece_ce', waterTaxMode: 'water_only' });

  // Valores invalidos devem ser ignorados preservando configuracao anterior
  const bad = sanitizeSettingsPatch({
    soilLimits: { on: 75, off: 70 },
    tariff: { dist: 'falsa', flag: 'roxa', waterComp: 'inexistente', waterTaxMode: 'hack' },
  }, ok);
  assert.deepEqual(bad, ok);
});

test('FileDatabase: persiste telemetria, blocos unificados, comandos, tarifas e sobrevive reinicio', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hortia-db-test-'));
  const dataFile = path.join(tmpDir, 'hortia-db.json');

  try {
    const db1 = createFileDatabase({ dataFile, batchSize: 4, logger: silent });
    const info1 = await db1.init();
    assert.equal(info1.driver, 'file');
    assert.equal(info1.connected, true);

    // 4 amostras fecham exatamente 1 Bloco Unificado (batchSize = 4)
    const r1 = await db1.recordTelemetry(makeSample(40, 0.010, 1000));
    const r2 = await db1.recordTelemetry(makeSample(42, 0.025, 1500));
    const r3 = await db1.recordTelemetry(makeSample(44, 0.040, 2000));
    assert.equal(r3.createdBlock, null);
    const r4 = await db1.recordTelemetry(makeSample(46, 0.055, 2500));
    assert.ok(r4.createdBlock, 'deve consolidar Bloco Unificado ao completar lote');
    assert.equal(r4.createdBlock.id, 1);
    assert.equal(r4.createdBlock.n, 4);
    assert.equal(r4.createdBlock.soil, 43);

    // Simula reinicio da ESP32 (acumulador volta para 0.005 kWh e 500 mL) -> soma continua monotonica!
    const r5 = await db1.recordTelemetry(makeSample(48, 0.005, 500));
    assert.ok(r5.monthlyEnergyKwh >= 0.060, `esperado >= 0.060 kWh, veio ${r5.monthlyEnergyKwh}`);
    assert.ok(r5.monthlyWaterL >= 3.0, `esperado >= 3.0 L, veio ${r5.monthlyWaterL}`);

    await db1.saveWeather({ rain: 70, rainMm: 8.5, intensity: 'Moderada', wind: 15, temp: 26, hum: 80, at: new Date().toISOString() });
    await db1.updateSettings({
      soilLimits: { on: 30, off: 75 },
      tariff: { dist: 'enel_ce', flag: 'red1', waterComp: 'cagece_ce', waterTaxMode: 'full' },
    });
    await db1.recordCommand({ username: 'HORTA JN', action: 'relay_on', payload: { action: 'relay_on', value: 45 }, ok: true });
    await db1.recordLoginFailure(['ip:192.168.0.5'], { now: 1_700_000_000_000 });
    await db1.close();

    // Reabre em nova instancia simulando reinicio completo do servidor Render
    const db2 = createFileDatabase({ dataFile, batchSize: 4, logger: silent });
    await db2.init();
    const boot = await db2.getBootstrapState();
    assert.equal(boot.db.telemetryCount, 5);
    assert.equal(boot.db.blocksCount, 1);
    assert.equal(boot.db.commandsCount, 1);
    assert.equal(boot.blocks.length, 1);
    assert.equal(boot.blocks[0].id, 1);
    assert.equal(boot.raw.length, 1, '1 amostra acumulada apos fechar bloco 1');
    assert.equal(boot.lastTelemetry.payload.soil.pct, 48);
    assert.equal(boot.weather.rain, 70);
    assert.deepEqual(boot.settings.soilLimits, { on: 30, off: 75 });
    assert.equal(boot.settings.tariff.dist, 'enel_ce');
    assert.equal(boot.settings.tariff.waterComp, 'cagece_ce');
    assert.equal(boot.recentCommands[0].action, 'relay_on');

    const lockSt = await db2.getLoginGuardStatus(['ip:192.168.0.5'], { now: 1_700_000_005_000 });
    assert.equal(lockSt.attempts, 1);
    assert.equal(lockSt.remaining, 7);
    await db2.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('PostgresDatabase: executa schema.sql e consultas parametrizadas ($1..$N) com pool PostgreSQL', async () => {
  const queries = [];
  const kv = new Map();
  let ended = false;

  const fakePool = {
    on() {},
    async query(sql, params = []) {
      queries.push({ sql: sql.trim(), params });
      if (sql.includes('CREATE TABLE IF NOT EXISTS')) return { rows: [] };
      if (sql.startsWith('SELECT value_json FROM app_settings')) {
        return kv.has(params[0]) ? { rows: [{ value_json: JSON.parse(kv.get(params[0])) }] } : { rows: [] };
      }
      if (sql.startsWith('INSERT INTO app_settings')) {
        kv.set(params[0], params[1]);
        return { rows: [] };
      }
      if (sql.includes('SELECT COUNT(*)::int AS c FROM')) return { rows: [{ c: 3 }] };
      if (sql.includes('SELECT energy_kwh, water_l FROM daily_ledgers')) return { rows: [{ energy_kwh: 0.02, water_l: 1.5 }] };
      if (sql.includes('COALESCE(SUM(energy_kwh)')) return { rows: [{ e: 0.05, w: 2.5 }] };
      if (sql.startsWith('INSERT INTO telemetry_samples')) return { rows: [{ id: 101 }] };
      if (sql.startsWith('INSERT INTO command_logs')) return { rows: [{ id: 55 }] };
      if (sql.includes('COALESCE(MAX(block_seq)')) return { rows: [{ m: 2 }] };
      if (sql.includes('FROM login_guards WHERE guard_key = ANY')) return { rows: [] };
      return { rows: [] };
    },
    async end() { ended = true; },
  };

  const pgDb = createPostgresDatabase({
    databaseUrl: 'postgresql://user:pass@ep-test.neon.tech/hortia?sslmode=require',
    batchSize: 2,
    logger: silent,
    poolFactory: () => fakePool,
  });

  const info = await pgDb.init();
  assert.equal(info.driver, 'postgres');
  assert.equal(info.connected, true);
  assert.ok(queries[0].sql.includes('CREATE TABLE IF NOT EXISTS telemetry_samples'));

  const rec = await pgDb.recordTelemetry(makeSample(52, 0.03, 1200));
  assert.equal(rec.sample.id, 101);
  assert.ok(queries.some((q) => q.sql.startsWith('INSERT INTO telemetry_samples') && q.params.length === 27));

  const cmd = await pgDb.recordCommand({ username: 'HORTA JN', action: 'solar_set', payload: { action: 'solar_set', value: 110 }, ok: true });
  assert.equal(cmd.id, 55);

  const settings = await pgDb.updateSettings({ tariff: { dist: 'enel_sp', flag: 'yellow' } });
  assert.equal(settings.tariff.dist, 'enel_sp');
  assert.equal(settings.tariff.flag, 'yellow');

  await pgDb.close();
  assert.equal(ended, true);
});
