// Ajuste aqui sem tocar em app.js. Se mudar BACKEND_URL, atualize tambem o CSP no netlify.toml.
window.HORTI_CONFIG = {
  BACKEND_URL: 'https://horti-a-backend.onrender.com',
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
};
