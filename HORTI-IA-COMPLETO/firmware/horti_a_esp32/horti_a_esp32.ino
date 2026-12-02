/*
  HORTI.A - Firmware ESP32 (RAIZ TECH / HORTA JN) — Opcao 3 Completa
  - Sensor RESISTIVO de umidade do solo YL-69 + modulo LM393 (A0 -> GPIO34, VCC pulsado -> GPIO25 anti-corrosao)
  - Sensor DHT11 de temperatura e umidade do ar (GPIO27) com fallback hibrido Open-Meteo
  - Valvula solenoide 12V acionada por modulo rele 3.3V (GPIO26) com estimativa de vazao (mL)
  - Rastreamento solar de 1 eixo: Servo (GPIO18) + 2 LDRs (GPIO35 / GPIO32)
  - Regra de 3 Composta local (Chuva Open-Meteo via MQTT + Temp/Umidade DHT11/Open-Meteo) para
    desabilitar irrigacao automatica quando houver grande chance de chuva e clima compativel.

  Bibliotecas necessarias na Arduino IDE:
  1. PubSubClient (Nick O'Leary)
  2. ArduinoJson (Benoit Blanchon, versao 7.x)
  3. ESP32Servo (Kevin Harrington)
  4. DHT sensor library (Adafruit) + Adafruit Unified Sensor

  Placa: "ESP32 Dev Module" (core Espressif 2.x ou 3.x).
  Antes de compilar: verifique secrets.h (Wi-Fi e MQTT).
*/

#include <WiFi.h>
#include <PubSubClient.h>
#include <ArduinoJson.h>
#include <ESP32Servo.h>
#include <DHT.h>
#include "secrets.h"

// ---------------------------------------------------------------- Pinos (ESP32 DevKit)
constexpr uint8_t PIN_SOIL     = 34;  // ADC1 (somente entrada) - Pino A0 do modulo LM393 (sensor resistivo YL-69)
constexpr uint8_t PIN_SOIL_PWR = 25;  // Saida digital - Alimenta VCC do modulo LM393 so durante leitura (evita corrosao!)
constexpr uint8_t PIN_LDR_L    = 35;  // ADC1 (somente entrada) - LDR esquerdo
constexpr uint8_t PIN_LDR_R    = 32;  // ADC1 - LDR direito
constexpr uint8_t PIN_DHT      = 27;  // Digital I/O livre - Sensor DHT11 (DATA)
constexpr uint8_t PIN_RELAY    = 26;  // Saida digital - Modulo rele -> Valvula solenoide 12V
constexpr uint8_t PIN_SERVO    = 18;  // PWM - Servo SG90/MG995 da placa solar

// ---------------------------------------------------------------- Parametros de Solo Resistivo (YL-69/LM393) & Valvula 12V
constexpr bool     RELAY_ACTIVE_LOW = true;     // true na maioria dos modulos rele; false se ativo em HIGH
constexpr int      SOIL_RAW_DRY     = 4095;     // CALIBRAR: sensor resistivo YL-69 no ar / solo seco (~4050-4095)
constexpr int      SOIL_RAW_WET     = 1400;     // CALIBRAR: sensor resistivo YL-69 na agua (~1100-1600)
constexpr int      SOIL_FAULT_MIN   = 80;       // abaixo disso: curto direto entre as hastes ou A0 em GND
constexpr float    DEFAULT_SOIL_ON  = 20.0f;    // modo IA liga abaixo ou igual a 20% (ajustavel via dashboard)
constexpr float    DEFAULT_SOIL_OFF = 85.0f;    // modo IA desliga acima ou igual a 85% (histerese ajustavel)
constexpr float    NO_RESPONSE_MIN  = 2.0f;     // subida minima (%) esperada apos ciclo maximo
constexpr uint32_t MAX_RUN_MS       = 300000UL; // limite duro por ciclo: 5 min (300 s)
constexpr uint32_t MIN_REST_MS      = 600000UL; // descanso minimo entre ciclos auto: 10 min (600 s)
constexpr uint16_t DEFAULT_MANUAL_S = 60;

// Vazao estimada da valvula solenoide 12V NF 1/2":
// - Caixa d'agua por gravidade (~0,2 a 0,5 bar): 3,0 a 6,0 L/min (padrao: 4,5 L/min = 75 mL/s)
// - Rede pressurizada (~1 a 2 bar): 8,0 a 15,0 L/min
// - Linha com gotejadores: 0,5 a 2,0 L/min
// CALIBRE com o teste do copo medidor de 10 segundos e ajuste VALVE_FLOW_LPM abaixo:
constexpr float    VALVE_FLOW_LPM   = 4.5f;
constexpr float    VALVE_FLOW_MLS   = (VALVE_FLOW_LPM * 1000.0f) / 60.0f;

// ---------------------------------------------------------------- Regra de 3 Composta (Clima)
// I = 100 * (P_chuva / P0) * (U_ar / U0) * (T0 / max(T_ar, 10))
// Desabilita irrigacao automatica se P_chuva >= 60% e I >= 100.
constexpr float    RAIN_REF_PCT     = 70.0f;
constexpr float    HUM_REF_PCT      = 75.0f;
constexpr float    TEMP_REF_C       = 26.0f;
constexpr float    RAIN_MIN_PCT     = 60.0f;
constexpr float    RAIN_THRESHOLD   = 100.0f;
constexpr uint32_t RAIN_STALE_MS    = 5400000UL; // 90 min sem atualizar previsao -> fail-safe

// ---------------------------------------------------------------- Rastreamento Solar & Energia (kWh)
constexpr int      SOLAR_MIN_DEG    = 20;
constexpr int      SOLAR_MAX_DEG    = 160;
constexpr int      SOLAR_STEP_DEG   = 1;
constexpr int      SOLAR_DEADBAND   = 150;
constexpr int      SOLAR_MIN_LIGHT  = 400;
constexpr int      SOLAR_DIR        = -1;       // troque para +1 se a placa girar para o lado oposto
constexpr float    SOLAR_PANEL_W    = 20.0f;    // potencia nominal da placa solar (W) - ajuste conforme seu painel
constexpr float    PUMP_POWER_W     = 12.0f;    // potencia da bomba/valvula 12V (W)
constexpr float    CTRL_POWER_W     = 1.5f;     // consumo base da ESP32 + sensores (W)
constexpr float    BATTERY_CAP_WH   = 84.0f;    // bateria 12V 7Ah = 84 Wh (0,084 kWh)

// ---------------------------------------------------------------- Periodos
constexpr uint32_t SOIL_PERIOD_MS   = 3000;     // leitura pulsada a cada 3 s (protege sonda resistiva contra eletrolise)
constexpr uint32_t DHT_PERIOD_MS    = 2500;     // DHT11 requer >= 2 s entre leituras
constexpr uint32_t SOLAR_PERIOD_MS  = 500;
constexpr uint32_t TELEMETRY_MS     = 5000;
constexpr uint32_t WIFI_RETRY_MS    = 10000;
constexpr uint32_t MQTT_RETRY_MS    = 5000;

const char* TOPIC_TELEMETRY = TOPIC_PREFIX "/" DEVICE_ID "/telemetry";
const char* TOPIC_COMMANDS  = TOPIC_PREFIX "/commands";
const char* TOPIC_WEATHER   = TOPIC_PREFIX "/weather";

// ---------------------------------------------------------------- Objetos e Estado
WiFiClient   net;
PubSubClient mqtt(net);
Servo        servo;
DHT          dht(PIN_DHT, DHT11);

bool     relayOn = false;
bool     relayAuto = true;
bool     hasRunCycle = false;
uint32_t relayOnSince = 0;
uint32_t manualUntil = 0;
uint32_t lastCycleEnd = 0;
uint32_t lastFlowMs = 0;
float    soilAtCycleStart = 0.0f;
float    cycleMl = 0.0f;
double   totalMl = 0.0;

float    soilFiltered = -1.0f;
float    soilPct = 0.0f;
float    soilOnPct = DEFAULT_SOIL_ON;
float    soilOffPct = DEFAULT_SOIL_OFF;
bool     soilFault = false;
bool     noResponseLock = false;
const char* soilFaultReason = nullptr;

float    airTemp = NAN;
float    airHum = NAN;
bool     airFault = true;
uint8_t  dhtFailCount = 0;

float    rainProb = NAN;
float    wxTemp = NAN;        // fallback hibrido da Open-Meteo (usado se DHT11 desconectar)
float    wxHum = NAN;
uint32_t rainUpdatedMs = 0;
bool     rainBlocked = false;
float    rainIndex = NAN;
const char* airSource = "none";

bool     solarAuto = true;
int      solarAngle = 90;
int      ldrLeft = 0;
int      ldrRight = 0;
uint32_t lastEnergyMs = 0;
float    solarGenW = 0.0f;
float    pumpLoadW = 0.0f;
double   energyProducedWh = 0.0;
double   energyPumpWh = 0.0;
double   energyUsedWh = 0.0;
double   energyStoredWh = BATTERY_CAP_WH * 0.5; // estimativa inicial 50% de carga na bateria

uint32_t tSoil = 0, tDht = 0, tSolar = 0, tTelemetry = 0, tWifi = 0, tMqtt = 0;

// ---------------------------------------------------------------- Utilitarios
int readMedian(uint8_t pin, uint8_t n) {
  int v[21];
  if (n > 21) n = 21;
  for (uint8_t i = 0; i < n; i++) {
    v[i] = analogRead(pin);
    delay(2);
  }
  for (uint8_t i = 1; i < n; i++) {
    int key = v[i];
    int j = i - 1;
    while (j >= 0 && v[j] > key) {
      v[j + 1] = v[j];
      j--;
    }
    v[j + 1] = key;
  }
  return v[n / 2];
}

void updateFlowAccum(uint32_t now) {
  if (!relayOn) {
    lastFlowMs = now;
    return;
  }
  uint32_t dt = now - lastFlowMs;
  lastFlowMs = now;
  float addedMl = VALVE_FLOW_MLS * ((float)dt / 1000.0f);
  cycleMl += addedMl;
  totalMl += addedMl;
}

void updateEnergyAccum(uint32_t now) {
  if (lastEnergyMs == 0) {
    lastEnergyMs = now;
    return;
  }
  uint32_t dt = now - lastEnergyMs;
  if (dt == 0) return;
  lastEnergyMs = now;

  double dtHours = (double)dt / 3600000.0;
  float avgLdr = (ldrLeft + ldrRight) / 2.0f;
  float lightFactor = (avgLdr < SOLAR_MIN_LIGHT) ? 0.0f : constrain(avgLdr / 3600.0f, 0.0f, 1.0f);
  solarGenW = SOLAR_PANEL_W * lightFactor;
  pumpLoadW = relayOn ? PUMP_POWER_W : 0.0f;
  float totalLoadW = pumpLoadW + CTRL_POWER_W;

  double dProdWh = (double)solarGenW * dtHours;
  double dPumpWh = (double)pumpLoadW * dtHours;
  double dUsedWh = (double)totalLoadW * dtHours;

  energyProducedWh += dProdWh;
  energyPumpWh += dPumpWh;
  energyUsedWh += dUsedWh;
  energyStoredWh = constrain(energyStoredWh + (dProdWh - dUsedWh), 0.0, (double)BATTERY_CAP_WH);
}

// ---------------------------------------------------------------- Rele / Valvula 12V
void setRelay(bool on) {
  uint32_t now = millis();
  if (relayOn) updateFlowAccum(now);
  if (on == relayOn) return;

  relayOn = on;
  digitalWrite(PIN_RELAY, (on != RELAY_ACTIVE_LOW) ? HIGH : LOW);
  if (on) {
    relayOnSince = now;
    lastFlowMs = now;
    cycleMl = 0.0f;
    soilAtCycleStart = soilPct;
  } else {
    lastCycleEnd = now;
    hasRunCycle = true;
    cycleMl = 0.0f;
  }
  Serial.printf("[valvula] %s (acumulado=%.0f mL)\n", on ? "ABERTA" : "FECHADA", totalMl);
}

// ---------------------------------------------------------------- DHT11 + Regra de 3 Composta
void dhtTick() {
  float h = dht.readHumidity();
  float t = dht.readTemperature();
  bool valid = !isnan(h) && !isnan(t) && t >= 0.0f && t <= 60.0f && h >= 10.0f && h <= 100.0f;

  if (valid) {
    airTemp = t;
    airHum = h;
    airFault = false;
    dhtFailCount = 0;
  } else {
    if (dhtFailCount < 10) dhtFailCount++;
    if (dhtFailCount >= 3) airFault = true;
  }
}

void updateRainRule() {
  uint32_t now = millis();
  bool rainFresh = !isnan(rainProb) && (rainUpdatedMs != 0) && ((now - rainUpdatedMs) <= RAIN_STALE_MS);

  // Sistema hibrido: prioriza DHT11 fisico; se desconectado/falho, usa Open-Meteo real
  float effTemp = NAN;
  float effHum = NAN;
  if (!airFault && !isnan(airTemp) && !isnan(airHum)) {
    effTemp = airTemp;
    effHum = airHum;
    airSource = "dht11";
  } else if (rainFresh && !isnan(wxTemp) && !isnan(wxHum)) {
    effTemp = wxTemp;
    effHum = wxHum;
    airSource = "open-meteo";
  } else {
    airSource = "none";
  }

  if (!rainFresh || isnan(effTemp) || isnan(effHum)) {
    rainIndex = NAN;
    rainBlocked = false;
    return;
  }

  float p = constrain(rainProb, 0.0f, 100.0f);
  float u = constrain(effHum, 0.0f, 100.0f);
  float t = max(effTemp, 10.0f);

  // Regra de 3 Composta: I = 100 * (P / P0) * (U / U0) * (T0 / T)
  rainIndex = 100.0f * (p / RAIN_REF_PCT) * (u / HUM_REF_PCT) * (TEMP_REF_C / t);
  rainBlocked = (p >= RAIN_MIN_PCT) && (rainIndex >= RAIN_THRESHOLD);
}

// ---------------------------------------------------------------- Solo Resistivo (YL-69 / LM393) e Irrigacao
void soilTick() {
  // Alimenta o modulo LM393 somente durante a leitura (~50 ms a cada 3 s) para evitar oxidacao das hastes
  digitalWrite(PIN_SOIL_PWR, HIGH);
  delay(20);
  int raw = readMedian(PIN_SOIL, 15);
  digitalWrite(PIN_SOIL_PWR, LOW);

  // No sensor resistivo YL-69/LM393: ~4095 e solo seco normal; somente < SOIL_FAULT_MIN indica curto direto
  bool shorted = (raw < SOIL_FAULT_MIN);

  if (shorted) {
    soilFault = true;
    soilFaultReason = "range";
    return; // nao polui a media exponencial com curto
  }

  soilFiltered = (soilFiltered < 0.0f) ? (float)raw : (soilFiltered * 0.8f + (float)raw * 0.2f);
  float pct = (SOIL_RAW_DRY - soilFiltered) * 100.0f / (float)(SOIL_RAW_DRY - SOIL_RAW_WET);
  soilPct = constrain(pct, 0.0f, 100.0f);

  if (noResponseLock) {
    soilFault = true;
    soilFaultReason = "no_response";
  } else {
    soilFault = false;
    soilFaultReason = nullptr;
  }
}

uint32_t getRestRemainingS(uint32_t now) {
  if (!hasRunCycle || relayOn) return 0;
  uint32_t elapsed = now - lastCycleEnd;
  if (elapsed >= MIN_REST_MS) return 0;
  return (MIN_REST_MS - elapsed + 999) / 1000;
}

void irrigationTick() {
  uint32_t now = millis();
  updateFlowAccum(now);
  updateRainRule();

  // Limite duro de seguranca: 5 min em qualquer modo
  if (relayOn && (now - relayOnSince) >= MAX_RUN_MS) {
    Serial.println("[valvula] limite maximo de 5 min atingido");
    if (relayAuto && (soilPct - soilAtCycleStart) < NO_RESPONSE_MIN) {
      noResponseLock = true;
      soilFault = true;
      soilFaultReason = "no_response";
      Serial.println("[seguranca] umidade nao respondeu apos 5 min: automatico suspenso");
    }
    setRelay(false);
    manualUntil = 0;
    return;
  }

  // Modo Manual: respeita temporizador se configurado, mas permanece em Manual ate voltar para IA
  if (!relayAuto) {
    if (relayOn && manualUntil != 0 && (int32_t)(now - manualUntil) >= 0) {
      setRelay(false);
      manualUntil = 0;
    }
    return;
  }

  // Modo IA (Automatico): bloqueia em falha de sensor ou chuva compativel (Regra de 3 Composta)
  if (soilFault || noResponseLock) {
    setRelay(false);
    return;
  }
  if (rainBlocked) {
    if (relayOn) Serial.println("[clima] irrigacao automatica suspensa pela Regra de 3 Composta");
    setRelay(false);
    return;
  }

  if (!relayOn) {
    bool rested = !hasRunCycle || ((now - lastCycleEnd) >= MIN_REST_MS);
    if (soilPct <= soilOnPct && rested) {
      setRelay(true);
    }
  } else if (soilPct >= soilOffPct) {
    setRelay(false);
  }
}

// ---------------------------------------------------------------- Rastreamento Solar
void moveServo(int deg) {
  deg = constrain(deg, SOLAR_MIN_DEG, SOLAR_MAX_DEG);
  if (deg != solarAngle) {
    solarAngle = deg;
    servo.write(solarAngle);
  }
}

void solarTick() {
  ldrLeft = readMedian(PIN_LDR_L, 9);
  ldrRight = readMedian(PIN_LDR_R, 9);
  if (!solarAuto) return;
  if ((ldrLeft + ldrRight) / 2 < SOLAR_MIN_LIGHT) return;
  int diff = ldrLeft - ldrRight;
  if (abs(diff) <= SOLAR_DEADBAND) return;
  moveServo(solarAngle + (diff > 0 ? SOLAR_DIR : -SOLAR_DIR) * SOLAR_STEP_DEG);
}

// ---------------------------------------------------------------- MQTT
void onMqttMessage(char* topic, byte* payload, unsigned int length) {
  JsonDocument doc;
  if (deserializeJson(doc, payload, length)) {
    Serial.println("[mqtt] JSON invalido");
    return;
  }

  // Topico de clima (Open-Meteo: chuva + fallback temp/umidade para sistema hibrido)
  if (strcmp(topic, TOPIC_WEATHER) == 0) {
    if (doc["rain"].is<float>() || doc["rain"].is<int>()) {
      rainProb = constrain(doc["rain"].as<float>(), 0.0f, 100.0f);
      if (doc["temp"].is<float>() || doc["temp"].is<int>()) wxTemp = doc["temp"].as<float>();
      if (doc["hum"].is<float>() || doc["hum"].is<int>()) wxHum = constrain(doc["hum"].as<float>(), 0.0f, 100.0f);
      rainUpdatedMs = millis();
      if (rainUpdatedMs == 0) rainUpdatedMs = 1;
      updateRainRule();
      Serial.printf("[clima] chuva=%.0f%% fonte=%s indice=%.1f bloqueio=%s\n",
                    rainProb, airSource, isnan(rainIndex) ? -1.0f : rainIndex, rainBlocked ? "SIM" : "NAO");
    }
    return;
  }

  // Topico de comandos
  const char* target = doc["deviceId"] | "";
  if (target[0] != '\0' && strcmp(target, DEVICE_ID) != 0) return;

  const char* action = doc["action"] | "";
  float value = doc["value"] | NAN;
  Serial.printf("[cmd] %s %.1f\n", action, isnan(value) ? -1.0f : value);

  if (strcmp(action, "relay_on") == 0) {
    uint32_t s = isnan(value) ? DEFAULT_MANUAL_S : (uint32_t)constrain(value, 1.0f, (float)(MAX_RUN_MS / 1000));
    relayAuto = false;
    manualUntil = millis() + s * 1000UL;
    if (manualUntil == 0) manualUntil = 1;
    setRelay(true);
  } else if (strcmp(action, "relay_off") == 0) {
    relayAuto = false;
    manualUntil = 0;
    setRelay(false);
  } else if (strcmp(action, "relay_auto") == 0) {
    relayAuto = true;
    manualUntil = 0;
    noResponseLock = false; // reativa modo IA apos verificacao humana
  } else if (strcmp(action, "solar_set") == 0 && !isnan(value)) {
    solarAuto = false;
    moveServo((int)roundf(value));
  } else if (strcmp(action, "solar_auto") == 0) {
    solarAuto = true;
  } else if (strcmp(action, "soil_limits") == 0) {
    float onVal = doc["on"] | NAN;
    float offVal = doc["off"] | NAN;
    if (!isnan(onVal) && !isnan(offVal) && onVal >= 5.0f && offVal <= 95.0f && (offVal - onVal) >= 10.0f) {
      soilOnPct = onVal;
      soilOffPct = offVal;
      Serial.printf("[solo] novos limites: liga<=%.0f%% desliga>=%.0f%%\n", soilOnPct, soilOffPct);
    }
  }
}

void publishTelemetry() {
  uint32_t now = millis();
  updateFlowAccum(now);
  updateEnergyAccum(now);
  updateRainRule();

  JsonDocument doc;
  doc["deviceId"] = DEVICE_ID;
  doc["uptimeS"] = now / 1000;
  doc["rssi"] = WiFi.RSSI();

  JsonObject soil = doc["soil"].to<JsonObject>();
  soil["type"] = "resistive_yl69";
  soil["raw"] = (int)roundf(soilFiltered);
  soil["pct"] = serialized(String(soilPct, 1));
  soil["onPct"] = (int)roundf(soilOnPct);
  soil["offPct"] = (int)roundf(soilOffPct);
  soil["fault"] = soilFault;
  if (soilFaultReason != nullptr) soil["faultReason"] = soilFaultReason;
  else soil["faultReason"] = nullptr;

  JsonObject air = doc["air"].to<JsonObject>();
  if (!airFault && !isnan(airTemp)) air["temp"] = serialized(String(airTemp, 1));
  else air["temp"] = nullptr;
  if (!airFault && !isnan(airHum)) air["hum"] = serialized(String(airHum, 1));
  else air["hum"] = nullptr;
  air["fault"] = airFault;
  air["source"] = airSource;

  JsonObject relay = doc["relay"].to<JsonObject>();
  relay["on"] = relayOn;
  relay["mode"] = relayAuto ? "auto" : "manual";
  uint32_t remaining = 0;
  if (relayOn) {
    uint32_t elapsed = now - relayOnSince;
    uint32_t limit = MAX_RUN_MS;
    if (!relayAuto && manualUntil != 0) {
      int32_t left = (int32_t)(manualUntil - now);
      limit = min<uint32_t>(limit, left > 0 ? (uint32_t)left + elapsed : elapsed);
    }
    remaining = (limit > elapsed) ? (limit - elapsed) / 1000 : 0;
  }
  relay["remainingS"] = remaining;
  relay["restS"] = getRestRemainingS(now);
  relay["totalMl"] = (uint32_t)round(totalMl);
  relay["cycleMl"] = (uint32_t)roundf(cycleMl);
  relay["flowLpm"] = serialized(String(VALVE_FLOW_LPM, 1));
  relay["flowMlS"] = serialized(String(VALVE_FLOW_MLS, 1));
  relay["rainBlocked"] = rainBlocked;
  if (!isnan(rainIndex)) relay["rainIndex"] = serialized(String(rainIndex, 1));
  else relay["rainIndex"] = nullptr;
  if (!isnan(rainProb)) relay["rainProb"] = serialized(String(rainProb, 0));
  else relay["rainProb"] = nullptr;

  JsonObject solar = doc["solar"].to<JsonObject>();
  solar["angle"] = solarAngle;
  solar["mode"] = solarAuto ? "auto" : "manual";
  solar["left"] = ldrLeft;
  solar["right"] = ldrRight;

  JsonObject energy = solar["energy"].to<JsonObject>();
  energy["genW"] = serialized(String(solarGenW, 1));
  energy["pumpW"] = serialized(String(pumpLoadW, 1));
  energy["producedKwh"] = serialized(String(energyProducedWh / 1000.0, 4));
  energy["pumpKwh"] = serialized(String(energyPumpWh / 1000.0, 4));
  energy["storedKwh"] = serialized(String(energyStoredWh / 1000.0, 4));
  energy["usedKwh"] = serialized(String(energyUsedWh / 1000.0, 4));
  energy["batteryPct"] = (int)round((energyStoredWh / (double)BATTERY_CAP_WH) * 100.0);

  char buf[896];
  size_t n = serializeJson(doc, buf, sizeof(buf));
  if (n > 0 && n < sizeof(buf)) {
    mqtt.publish(TOPIC_TELEMETRY, buf, n);
  }
}

// ---------------------------------------------------------------- Conectividade (nao bloqueante)
void ensureConnectivity() {
  uint32_t now = millis();
  if (WiFi.status() != WL_CONNECTED) {
    if (now - tWifi >= WIFI_RETRY_MS) {
      tWifi = now;
      Serial.println("[wifi] (re)conectando");
      WiFi.disconnect();
      WiFi.begin(WIFI_SSID, WIFI_PASS);
    }
    return;
  }
  if (!mqtt.connected() && now - tMqtt >= MQTT_RETRY_MS) {
    tMqtt = now;
    String clientId = String("hortia-") + DEVICE_ID + "-" + String((uint32_t)(esp_random() & 0xFFFF), HEX);
    bool ok = (MQTT_USERNAME[0] != '\0')
      ? mqtt.connect(clientId.c_str(), MQTT_USERNAME, MQTT_PASSWORD)
      : mqtt.connect(clientId.c_str());

    if (ok) {
      mqtt.subscribe(TOPIC_COMMANDS, 1);
      mqtt.subscribe(TOPIC_WEATHER, 1);
      Serial.println("[mqtt] conectado e inscrito em comandos e clima");
    } else {
      Serial.printf("[mqtt] falhou, rc=%d\n", mqtt.state());
    }
  }
}

// ---------------------------------------------------------------- Arduino
void setup() {
  digitalWrite(PIN_RELAY, RELAY_ACTIVE_LOW ? HIGH : LOW); // nivel DESLIGADO antes de virar saida
  pinMode(PIN_RELAY, OUTPUT);

  digitalWrite(PIN_SOIL_PWR, LOW);                        // sonda resistiva nasce desligada (anti-corrosao)
  pinMode(PIN_SOIL_PWR, OUTPUT);

  Serial.begin(115200);
  analogReadResolution(12);
  analogSetPinAttenuation(PIN_SOIL, ADC_11db);
  analogSetPinAttenuation(PIN_LDR_L, ADC_11db);
  analogSetPinAttenuation(PIN_LDR_R, ADC_11db);

  dht.begin();

  servo.setPeriodHertz(50);
  servo.attach(PIN_SERVO, 500, 2400);
  servo.write(solarAngle);

  mqtt.setServer(MQTT_HOST, MQTT_PORT);
  mqtt.setBufferSize(1024);
  mqtt.setCallback(onMqttMessage);

  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  tWifi = millis();

  soilTick();
  dhtTick();
  Serial.println("[boot] HORTI.A (Opcao 3 + DHT11 + Solenoide 12V + Placa Solar) pronto");
}

void loop() {
  uint32_t now = millis();
  ensureConnectivity();
  if (mqtt.connected()) mqtt.loop();

  if (now - tDht >= DHT_PERIOD_MS)       { tDht = now;       dhtTick(); }
  if (now - tSoil >= SOIL_PERIOD_MS)     { tSoil = now;      soilTick(); irrigationTick(); updateEnergyAccum(now); }
  if (now - tSolar >= SOLAR_PERIOD_MS)   { tSolar = now;     solarTick(); }
  if (now - tTelemetry >= TELEMETRY_MS)  { tTelemetry = now; if (mqtt.connected()) publishTelemetry(); }
}
