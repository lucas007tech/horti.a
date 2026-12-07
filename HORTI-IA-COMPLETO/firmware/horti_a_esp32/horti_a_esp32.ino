/*
  HORTI.A - Firmware ESP32 Completo (Arquivo Unico - SEM secrets.h)
  Versao: Servo MG995 360 graus (Rotacao Continua) + Multi-ESP32 + Anti-queda Wi-Fi

  Pinagem ESP32 DevKit:
  - Sensor Solo YL-69 + LM393 : A0 -> GPIO34 | VCC pulsado -> GPIO25 | GND -> GND
  - Sensor DHT11              : DATA -> GPIO27 | VCC -> 3V3 | GND -> GND
  - LDR Esquerdo (LM393)      : A0 -> GPIO35 | VCC -> 3V3 | GND -> GND
  - LDR Direito  (LM393)      : A0 -> GPIO32 | VCC -> 3V3 | GND -> GND
  - Modulo Rele 3,3V (12V)    : IN -> GPIO26 | VCC -> 3V3/5V | GND -> GND
  - Servo MG995 360 graus     : Sinal -> GPIO18 | +5V -> Fonte externa 5V 2A | GND comum com ESP32

  Como funciona o Servo MG995 360 graus (rotacao continua):
  - Diferente do servo de 180°, o MG995 360° NAO para em um angulo fixo por PWM:
    * 1500 us (~90)  = PARADO
    * < 1500 us      = Gira continuo para um lado
    * > 1500 us      = Gira continuo para o outro lado
  - Por isso, este firmware controla o 360° por PULSOS CURTOS e SUAVES e depois
    CORTA O PWM (servo.detach()) imediatamente ao concluir o movimento, garantindo que:
    1) Ele NUNCA fique girando sem parar nem solte cabos;
    2) O botao "Parar placa" trave o motor imediatamente (0% de movimento/deriva);
    3) No Modo IA, ele de apenas pulsos curtos a cada 1,5 s quando a diferenca dos LDRs > 300.

  Bibliotecas necessarias na Arduino IDE:
  1. PubSubClient (Nick O'Leary)
  2. ArduinoJson (Benoit Blanchon, versao 7.x)
  3. ESP32Servo (Kevin Harrington)
  4. DHT sensor library (Adafruit) + Adafruit Unified Sensor
*/

#include <WiFi.h>
#include <PubSubClient.h>
#include <ArduinoJson.h>
#include <ESP32Servo.h>
#include <DHT.h>
#include <esp_task_wdt.h>

// ======================= CONFIGURACAO WI-FI, MQTT E PLANTA =======================
// Para montar esp32-002, esp32-003, etc., basta trocar apenas DEVICE_ID e CROP_NAME!
#define WIFI_SSID      "ESCOLA-PROFESSORES"
#define WIFI_PASS      "!Mestres@Piaui#"

#define MQTT_HOST      "broker.emqx.io"
#define MQTT_PORT      1883
#define MQTT_USERNAME  ""
#define MQTT_PASSWORD  ""

#define DEVICE_ID      "esp32-001"
#define CROP_NAME      "Alface / Folhosas"
#define TOPIC_PREFIX   "hortia-jn-9f4k7x2m8q3v"
// =================================================================================

// ---------------------------------------------------------------- Pinos (ESP32 DevKit)
constexpr uint8_t PIN_SOIL     = 34;  // ADC1 - Pino A0 do modulo LM393 (YL-69)
constexpr uint8_t PIN_SOIL_PWR = 25;  // VCC pulsado do LM393 (evita corrosao da sonda)
constexpr uint8_t PIN_LDR_L    = 35;  // ADC1 - LDR esquerdo (A0)
constexpr uint8_t PIN_LDR_R    = 32;  // ADC1 - LDR direito (A0)
constexpr uint8_t PIN_DHT      = 27;  // DHT11 (DATA)
constexpr uint8_t PIN_RELAY    = 26;  // Modulo rele -> Valvula solenoide 12V
constexpr uint8_t PIN_SERVO    = 18;  // Servo MG995 360 graus da placa solar

// ---------------------------------------------------------------- Solo & Valvula 12V
constexpr bool     RELAY_ACTIVE_LOW = true;     // troque para false se o rele ligar em HIGH
constexpr int      SOIL_RAW_DRY     = 4095;     // sensor seco no ar
constexpr int      SOIL_RAW_WET     = 1400;     // sensor na agua
constexpr int      SOIL_FAULT_MIN   = 80;       // abaixo disso: curto direto
constexpr float    DEFAULT_SOIL_ON  = 20.0f;    // liga irrigacao <= 20%
constexpr float    DEFAULT_SOIL_OFF = 85.0f;    // desliga irrigacao >= 85%
constexpr float    NO_RESPONSE_MIN  = 2.0f;
constexpr uint32_t MAX_RUN_MS       = 300000UL; // limite duro por ciclo: 5 min
constexpr uint32_t MIN_REST_MS      = 600000UL; // descanso minimo: 10 min (economia de agua)
constexpr uint16_t DEFAULT_MANUAL_S = 60;

constexpr float    VALVE_FLOW_LPM   = 4.5f;
constexpr float    VALVE_FLOW_MLS   = (VALVE_FLOW_LPM * 1000.0f) / 60.0f;

// ---------------------------------------------------------------- Regra de 3 Composta (Clima)
constexpr float    RAIN_REF_PCT     = 70.0f;
constexpr float    HUM_REF_PCT      = 75.0f;
constexpr float    TEMP_REF_C       = 26.0f;
constexpr float    RAIN_MIN_PCT     = 60.0f;
constexpr float    RAIN_THRESHOLD   = 100.0f;
constexpr uint32_t RAIN_STALE_MS    = 5400000UL;

// ---------------------------------------------------------------- Servo MG995 360° (Rotacao Continua) & Energia
constexpr int      SOLAR_MIN_DEG        = 20;
constexpr int      SOLAR_MAX_DEG        = 160;
constexpr int      SOLAR_STEP_DEG       = 3;       // ~3 graus por pulso no Modo IA
constexpr int      SOLAR_DEADBAND       = 300;     // diferenca minima media de 300 entre os LDRs
constexpr int      SOLAR_MIN_LIGHT      = 400;
constexpr int      SOLAR_DIR            = -1;      // troque para +1 se girar para o lado oposto

// Calibracao especifica para Servo 360 graus continuo (MG995-360):
constexpr int      SERVO_360_STOP_US    = 1500;    // pulso neutro de parada (ajuste 1480..1520 se derivar)
constexpr int      SERVO_360_SPEED_US   = 85;      // velocidade suave (1500 +/- 85 us -> gira devagar sem tranco)
constexpr uint32_t SERVO_360_MS_PER_DEG = 18;      // tempo de pulso por grau estimado (~18 ms/grau -> 3° = 54 ms)
constexpr uint32_t SERVO_360_MAX_PULSE  = 900;     // seguranca: nunca pulsa mais de 0,9s seguidos!

constexpr float    SOLAR_PANEL_W        = 20.0f;
constexpr float    PUMP_POWER_W         = 12.0f;
constexpr float    CTRL_POWER_W         = 1.5f;
constexpr float    BATTERY_CAP_WH       = 84.0f;

// ---------------------------------------------------------------- Periodos
constexpr uint32_t SOIL_PERIOD_MS       = 1500;    // leitura solo a cada 1,5 s
constexpr uint32_t DHT_PERIOD_MS        = 2000;    // leitura DHT11 a cada 2 s
constexpr uint32_t LDR_READ_MS          = 250;     // leitura suavizada dos LDRs (4x/s)
constexpr uint32_t SOLAR_TRACK_MS       = 1500;    // passo IA: ~3 graus a cada 1,5 s
constexpr uint32_t TELEMETRY_MS         = 2000;    // atualiza plataforma a cada 2 s
constexpr uint32_t WIFI_RETRY_MS        = 10000;
constexpr uint32_t MQTT_RETRY_MS        = 5000;
constexpr uint32_t WDT_TIMEOUT_S        = 30;      // watchdog de 30s contra travamento de rede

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
float    wxTemp = NAN;
float    wxHum = NAN;
uint32_t rainUpdatedMs = 0;
bool     rainBlocked = false;
float    rainIndex = NAN;
const char* airSource = "none";

// Estado do Servo 360°
bool     solarAuto = true;
bool     solarStopped = false;
bool     servoAttached = false;
bool     servoPulsing = false;
int      solarAngle = 90;         // posicao virtual estimada (20..160)
int      servoPulseDir = 0;       // -1, 0 ou +1
uint32_t servoPulseEndMs = 0;
float    ldrLeftFiltered = -1.0f;
float    ldrRightFiltered = -1.0f;
int      ldrLeft = 0;
int      ldrRight = 0;

uint32_t lastEnergyMs = 0;
float    solarGenW = 0.0f;
float    pumpLoadW = 0.0f;
double   energyProducedWh = 0.0;
double   energyPumpWh = 0.0;
double   energyUsedWh = 0.0;
double   energyStoredWh = BATTERY_CAP_WH * 0.5;

uint32_t tSoil = 0, tDht = 0, tLdr = 0, tSolar = 0, tTelemetry = 0, tWifi = 0, tMqtt = 0;
uint8_t  wifiFailStreak = 0;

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

  rainIndex = 100.0f * (p / RAIN_REF_PCT) * (u / HUM_REF_PCT) * (TEMP_REF_C / t);
  rainBlocked = (p >= RAIN_MIN_PCT) && (rainIndex >= RAIN_THRESHOLD);
}

// ---------------------------------------------------------------- Solo Resistivo e Irrigacao
void soilTick() {
  digitalWrite(PIN_SOIL_PWR, HIGH);
  delay(20);
  int raw = readMedian(PIN_SOIL, 15);
  digitalWrite(PIN_SOIL_PWR, LOW);

  bool shorted = (raw < SOIL_FAULT_MIN);
  if (shorted) {
    soilFault = true;
    soilFaultReason = "range";
    return;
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

  if (!relayAuto) {
    if (relayOn && manualUntil != 0 && (int32_t)(now - manualUntil) >= 0) {
      setRelay(false);
      manualUntil = 0;
    }
    return;
  }

  if (soilFault || noResponseLock) {
    setRelay(false);
    return;
  }
  if (rainBlocked) {
    if (relayOn) Serial.println("[clima] irrigacao automatica suspensa por previsao de chuva");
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

// ---------------------------------------------------------------- Servo MG995 360° (Pulso Temporizado + Trava Total)
void haltServo360Output() {
  if (servoAttached) {
    servo.writeMicroseconds(SERVO_360_STOP_US);
    delay(10);
    servo.detach(); // corta PWM totalmente: servo 360 nao deriva nem consome corrente parado
    servoAttached = false;
  }
  servoPulsing = false;
  servoPulseDir = 0;
}

void stopSolarNow() {
  solarAuto = false;
  solarStopped = true;
  haltServo360Output();
  Serial.printf("[solar-360] PARADA TOTAL acionada em %d°\n", solarAngle);
}

void pulseServo360To(int targetDeg) {
  solarStopped = false;
  targetDeg = constrain(targetDeg, SOLAR_MIN_DEG, SOLAR_MAX_DEG);
  int delta = targetDeg - solarAngle;
  if (delta == 0) {
    haltServo360Output();
    return;
  }
  int dir = (delta > 0) ? 1 : -1;
  uint32_t pulseMs = min<uint32_t>((uint32_t)abs(delta) * SERVO_360_MS_PER_DEG, SERVO_360_MAX_PULSE);

  if (!servoAttached) {
    servo.setPeriodHertz(50);
    servo.attach(PIN_SERVO, 500, 2500);
    servoAttached = true;
  }
  servo.writeMicroseconds(SERVO_360_STOP_US + dir * SERVO_360_SPEED_US);
  servoPulseDir = dir;
  servoPulseEndMs = millis() + pulseMs;
  servoPulsing = true;
  solarAngle = targetDeg;
}

void servo360Tick(uint32_t now) {
  if (!servoPulsing) return;
  if ((int32_t)(now - servoPulseEndMs) >= 0) {
    haltServo360Output();
  }
}

void ldrReadTick() {
  int rawL = readMedian(PIN_LDR_L, 7);
  int rawR = readMedian(PIN_LDR_R, 7);
  ldrLeftFiltered  = (ldrLeftFiltered < 0.0f)  ? (float)rawL : (ldrLeftFiltered * 0.75f + (float)rawL * 0.25f);
  ldrRightFiltered = (ldrRightFiltered < 0.0f) ? (float)rawR : (ldrRightFiltered * 0.75f + (float)rawR * 0.25f);
  ldrLeft  = (int)roundf(ldrLeftFiltered);
  ldrRight = (int)roundf(ldrRightFiltered);
}

void solarTick() {
  if (!solarAuto || solarStopped || servoPulsing) return;
  if ((ldrLeft + ldrRight) / 2 < SOLAR_MIN_LIGHT) return;
  int diff = ldrLeft - ldrRight;
  if (abs(diff) <= SOLAR_DEADBAND) return; // zona morta de 300: nao oscila
  int nextDeg = solarAngle + (diff > 0 ? SOLAR_DIR : -SOLAR_DIR) * SOLAR_STEP_DEG;
  if (nextDeg < SOLAR_MIN_DEG || nextDeg > SOLAR_MAX_DEG) return;
  pulseServo360To(nextDeg);
}

// ---------------------------------------------------------------- MQTT
void onMqttMessage(char* topic, byte* payload, unsigned int length) {
  JsonDocument doc;
  if (deserializeJson(doc, payload, length)) {
    Serial.println("[mqtt] JSON invalido");
    return;
  }

  if (strcmp(topic, TOPIC_WEATHER) == 0) {
    if (doc["rain"].is<float>() || doc["rain"].is<int>()) {
      rainProb = constrain(doc["rain"].as<float>(), 0.0f, 100.0f);
      if (doc["temp"].is<float>() || doc["temp"].is<int>()) wxTemp = doc["temp"].as<float>();
      if (doc["hum"].is<float>() || doc["hum"].is<int>()) wxHum = constrain(doc["hum"].as<float>(), 0.0f, 100.0f);
      rainUpdatedMs = millis();
      if (rainUpdatedMs == 0) rainUpdatedMs = 1;
      updateRainRule();
    }
    return;
  }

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
    noResponseLock = false;
  } else if (strcmp(action, "solar_stop") == 0) {
    stopSolarNow();
  } else if (strcmp(action, "solar_set") == 0 && !isnan(value)) {
    solarAuto = false;
    solarStopped = false;
    pulseServo360To((int)roundf(value));
  } else if (strcmp(action, "solar_auto") == 0) {
    solarStopped = false;
    solarAuto = true;
    haltServo360Output();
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
  doc["crop"] = CROP_NAME;
  doc["servoType"] = "MG995-360";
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
  solar["mode"] = solarStopped ? "stopped" : (solarAuto ? "auto" : "manual");
  solar["servoType"] = "360";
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

  char buf[960];
  size_t n = serializeJson(doc, buf, sizeof(buf));
  if (n > 0 && n < sizeof(buf)) {
    mqtt.publish(TOPIC_TELEMETRY, buf, n);
  }
}

// ---------------------------------------------------------------- Conectividade (Anti-Queda Wi-Fi Fraco)
void ensureConnectivity() {
  uint32_t now = millis();
  if (WiFi.status() != WL_CONNECTED) {
    if (now - tWifi >= WIFI_RETRY_MS) {
      tWifi = now;
      wifiFailStreak++;
      Serial.printf("[wifi] reconectando (tentativa %u)...\n", wifiFailStreak);
      if (wifiFailStreak >= 6) {
        WiFi.disconnect(false, false);
        WiFi.mode(WIFI_STA);
        wifiFailStreak = 0;
      }
      WiFi.begin(WIFI_SSID, WIFI_PASS);
    }
    return;
  }
  wifiFailStreak = 0;

  if (!mqtt.connected() && now - tMqtt >= MQTT_RETRY_MS) {
    tMqtt = now;
    String clientId = String("hortia-") + DEVICE_ID + "-" + String((uint32_t)(esp_random() & 0xFFFF), HEX);
    bool ok = (MQTT_USERNAME[0] != '\0')
      ? mqtt.connect(clientId.c_str(), MQTT_USERNAME, MQTT_PASSWORD)
      : mqtt.connect(clientId.c_str());

    if (ok) {
      mqtt.subscribe(TOPIC_COMMANDS, 1);
      mqtt.subscribe(TOPIC_WEATHER, 1);
      Serial.printf("[mqtt] conectado (%s, RSSI=%d dBm)\n", DEVICE_ID, WiFi.RSSI());
    } else {
      Serial.printf("[mqtt] falhou, rc=%d\n", mqtt.state());
    }
  }
}

// ---------------------------------------------------------------- Arduino
void setup() {
  digitalWrite(PIN_RELAY, RELAY_ACTIVE_LOW ? HIGH : LOW);
  pinMode(PIN_RELAY, OUTPUT);

  digitalWrite(PIN_SOIL_PWR, LOW);
  pinMode(PIN_SOIL_PWR, OUTPUT);

  Serial.begin(115200);
  analogReadResolution(12);
  analogSetPinAttenuation(PIN_SOIL, ADC_11db);
  analogSetPinAttenuation(PIN_LDR_L, ADC_11db);
  analogSetPinAttenuation(PIN_LDR_R, ADC_11db);

  dht.begin();
  haltServo360Output(); // servo 360 nasce parado e sem sinal PWM

  mqtt.setServer(MQTT_HOST, MQTT_PORT);
  mqtt.setBufferSize(1024);
  mqtt.setKeepAlive(30);
  mqtt.setSocketTimeout(5);
  mqtt.setCallback(onMqttMessage);

  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);        // desativa economia de energia do Wi-Fi (evita cair em sinal fraco!)
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  tWifi = millis();

  // Watchdog de hardware (compativel com core ESP32 2.x e 3.x)
#if defined(ESP_IDF_VERSION_MAJOR) && ESP_IDF_VERSION_MAJOR >= 5
  esp_task_wdt_config_t wdtCfg = { .timeout_ms = WDT_TIMEOUT_S * 1000, .idle_core_mask = 0, .trigger_panic = true };
  esp_task_wdt_init(&wdtCfg);
#else
  esp_task_wdt_init(WDT_TIMEOUT_S, true);
#endif
  esp_task_wdt_add(NULL);

  soilTick();
  dhtTick();
  Serial.println("[boot] HORTI.A pronto (MG995 360° + Sem secrets.h + Watchdog)");
}

void loop() {
  esp_task_wdt_reset();
  uint32_t now = millis();
  ensureConnectivity();
  if (mqtt.connected()) mqtt.loop();

  servo360Tick(now);
  if (now - tLdr >= LDR_READ_MS)         { tLdr = now;       ldrReadTick(); }
  if (now - tDht >= DHT_PERIOD_MS)       { tDht = now;       dhtTick(); }
  if (now - tSoil >= SOIL_PERIOD_MS)     { tSoil = now;      soilTick(); irrigationTick(); updateEnergyAccum(now); }
  if (now - tSolar >= SOLAR_TRACK_MS)    { tSolar = now;     solarTick(); }
  if (now - tTelemetry >= TELEMETRY_MS)  { tTelemetry = now; if (mqtt.connected()) publishTelemetry(); }
}
