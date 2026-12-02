-- ============================================================================
-- HORTI.A (RAIZ TECH · HORTA JN) - Schema PostgreSQL Oficial
-- Compativel com Neon.tech, Supabase e Render PostgreSQL (>= 14)
-- Executado automaticamente na inicializacao do backend (db.init()),
-- mas tambem pode ser colado manualmente no SQL Editor do provedor.
-- ============================================================================

CREATE TABLE IF NOT EXISTS telemetry_samples (
  id                  BIGSERIAL PRIMARY KEY,
  device_id           TEXT NOT NULL DEFAULT 'esp32-001',
  topic               TEXT NOT NULL DEFAULT 'hortia/esp32-001/telemetry',
  received_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  soil_pct            DOUBLE PRECISION,
  soil_raw            INTEGER,
  soil_fault          BOOLEAN NOT NULL DEFAULT FALSE,
  air_temp            DOUBLE PRECISION,
  air_hum             DOUBLE PRECISION,
  air_source          TEXT,
  relay_on            BOOLEAN NOT NULL DEFAULT FALSE,
  relay_mode          TEXT,
  total_ml            DOUBLE PRECISION DEFAULT 0,
  cycle_ml            DOUBLE PRECISION DEFAULT 0,
  solar_angle         DOUBLE PRECISION,
  solar_mode          TEXT,
  ldr_left            INTEGER,
  ldr_right           INTEGER,
  energy_produced_kwh DOUBLE PRECISION,
  energy_pump_kwh     DOUBLE PRECISION,
  energy_stored_kwh   DOUBLE PRECISION,
  energy_used_kwh     DOUBLE PRECISION,
  energy_month_kwh    DOUBLE PRECISION,
  rain_prob           DOUBLE PRECISION,
  rain_blocked        BOOLEAN NOT NULL DEFAULT FALSE,
  rain_index          DOUBLE PRECISION,
  payload_json        JSONB NOT NULL,
  rain_rule_json      JSONB
);

CREATE INDEX IF NOT EXISTS idx_telemetry_received_at
  ON telemetry_samples (received_at DESC);

CREATE INDEX IF NOT EXISTS idx_telemetry_device_time
  ON telemetry_samples (device_id, received_at DESC);

CREATE TABLE IF NOT EXISTS unified_blocks (
  id                SERIAL PRIMARY KEY,
  block_seq         INTEGER NOT NULL UNIQUE,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_label     TEXT NOT NULL,
  sample_count      INTEGER NOT NULL,
  avg_soil          DOUBLE PRECISION,
  avg_temp          DOUBLE PRECISION,
  avg_hum           DOUBLE PRECISION,
  avg_energy_month  DOUBLE PRECISION,
  energy_delta      DOUBLE PRECISION,
  water_month_l     DOUBLE PRECISION
);

CREATE INDEX IF NOT EXISTS idx_unified_blocks_seq
  ON unified_blocks (block_seq DESC);

CREATE TABLE IF NOT EXISTS daily_ledgers (
  day_key        TEXT PRIMARY KEY,
  energy_kwh     DOUBLE PRECISION NOT NULL DEFAULT 0,
  water_l        DOUBLE PRECISION NOT NULL DEFAULT 0,
  last_used_kwh  DOUBLE PRECISION,
  last_water_ml  DOUBLE PRECISION,
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS command_logs (
  id            BIGSERIAL PRIMARY KEY,
  issued_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  username      TEXT NOT NULL DEFAULT 'OPERADOR',
  device_id     TEXT,
  action        TEXT NOT NULL,
  payload_json  JSONB NOT NULL,
  ok            BOOLEAN NOT NULL DEFAULT FALSE,
  error_msg     TEXT
);

CREATE INDEX IF NOT EXISTS idx_command_logs_issued_at
  ON command_logs (issued_at DESC);

CREATE TABLE IF NOT EXISTS app_settings (
  key         TEXT PRIMARY KEY,
  value_json  JSONB NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS login_guards (
  guard_key     TEXT PRIMARY KEY,
  attempts      INTEGER NOT NULL DEFAULT 0,
  locked_until  BIGINT NOT NULL DEFAULT 0,
  last_at       BIGINT NOT NULL DEFAULT 0
);
