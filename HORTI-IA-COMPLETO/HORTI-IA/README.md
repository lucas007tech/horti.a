# HORTI.A (RAIZ TECH · HORTA JN) — Versão Completa Unificada

Sistema IoT completo de irrigação inteligente e rastreamento solar com **ESP32**, **sensor resistivo de umidade do solo YL-69 / LM393 (com alimentação pulsada anti-corrosão)**, **sistema híbrido de clima (sensor DHT11 prioritário + fallback automático Open-Meteo)**, **válvula solenoide 12V** com estimativa de vazão, **rastreamento solar de 1 eixo** (servo + 2 LDRs), **Regra de 3 Composta** para suspensão automática por chuva, **marcadores arrastáveis de umidade (`20%–85%`) + seletor de culturas**, **autenticação por login/senha com bloqueio de 8 tentativas / 40 min**, backend Node.js (Render) e PWA estático (Netlify).

## 1. Acesso à Plataforma (Login Padrão)

- **Acesso (usuário):** `HORTA JN`
- **Senha:** `HORTI.A`
- Configurável via variáveis de ambiente no backend: `AUTH_USER`, `AUTH_PASS`, `AUTH_SECRET`.
- O backend autentica em `POST /api/login`, emite token HMAC-SHA256 validado em `GET /api/me` e exige token no handshake do Socket.io (`io.use`).
- **Modo Normal (sem Demo):** abre mesmo com a ESP32 desconectada (mantendo leituras exclusivas da ESP32 zeradas e usando Open-Meteo real para atmosfera). Após receber telemetria real, caso a ESP32 desconecte, **congela** os dados na última atualização até reconectar.

## 2. Sistema Híbrido de Clima + Regra de 3 Composta

- **Prioridade 1:** Sensor físico **DHT11** (`GPIO27`) mede temperatura ($T_{\text{ar}}$) e umidade do ar ($U_{\text{ar}}$) locais (badge **`DHT11`**).
- **Prioridade 2 (Fallback automático):** quando o DHT11 estiver desconectado ou em falha, a plataforma e o firmware assumem automaticamente dados verídicos da **Open-Meteo** para Teresina-PI (badge **`OPEN-METEO`**).
- **Regra de 3 Composta** (referências: $P_0 = 70\%$ de chuva, $U_0 = 75\%$ de umidade do ar, $T_0 = 26^\circ\text{C}$):

$$I = 100 \times \left(\frac{P_{\text{chuva}}}{70}\right) \times \left(\frac{U_{\text{ar}}}{75}\right) \times \left(\frac{26}{\max(T_{\text{ar}}, 10)}\right)$$

- Quando $P_{\text{chuva}} \ge 60\%$ **e** $I \ge 100$, o **Modo IA** desabilita automaticamente a irrigação. O **Modo Manual** mantém override humano (limite de segurança de 5 min).

## 3. Limites Ajustáveis de Umidade & Vazão da Válvula Solenoide 12V

- **Marcadores arrastáveis na dashboard:** o agricultor pode arrastar os traços **âmbar (liga)** e **ciano (desliga)** na barra de umidade do solo (`5%` a `95%`, diferença mínima de `10%`) ou escolher um perfil de cultura (Alface/Folhosas, Coentro, Tomate/Pimentão, Ervas, Cactos, Padrão `20%–85%`). O comando `soil_limits` sincroniza os limites diretamente na ESP32.
- **Válvula Solenoide 12V NF 1/2":** vazão padrão `VALVE_FLOW_LPM = 4.5f` (**4,5 L/min = 75 mL/s**, gravidade/caixa d'água ~0,2–0,5 bar). Calibre medindo 10 segundos em copo graduado (`L/min = litros_em_10s × 6`).

## 4. Contrato MQTT e Socket.io

| Sentido | Tópico | Payload |
|---|---|---|
| ESP32 → Backend | `hortia/<deviceId>/telemetry` | `{ deviceId, uptimeS, rssi, soil:{raw,pct,onPct,offPct,fault,faultReason}, air:{temp,hum,fault,source}, relay:{on,mode,remainingS,restS,totalMl,cycleMl,flowLpm,flowMlS,rainBlocked,rainIndex,rainProb}, solar:{angle,mode,left,right} }` |
| Backend → ESP32 | `hortia/commands` | `{ action, value?, on?, off?, deviceId?, issuedAt }` |
| Backend → ESP32 | `hortia/weather` (retain) | `{ rain, temp, hum, at }` |

Ações aceitas: `relay_on` (`1..300 s`), `relay_off`, `relay_auto`, `solar_set` (`20..160°`), `solar_auto`, `soil_limits` (`on`/`off` em `5..95%`, diferença ≥ `10%`).

## 5. Hardware e Pinagem (ESP32 DevKit)

| Componente | Pino ESP32 | Observação |
|---|---|---|
| Sensor resistivo solo YL-69 + LM393 (`A0`) | `GPIO34` | `VCC` no **`GPIO25`** (pulsado anti-corrosão!) ou `3V3`, `GND` comum, `D0` livre. Calibrar `SOIL_RAW_DRY` (~4095) e `SOIL_RAW_WET` (~1400) |
| Sensor DHT11 (`DATA`) | `GPIO27` | `VCC 3V3`, `GND` comum (pull-up `10 kΩ` se sensor nu de 4 pinos) |
| LDR esquerdo | `GPIO35` | Divisor: LDR de `3V3` ao pino; resistor `10 kΩ` do pino ao `GND` |
| LDR direito | `GPIO32` | Idem |
| Módulo Relé 3,3V (`IN`) | `GPIO26` | Chaveia a **válvula solenoide 12V** pelos contatos `COM`/`NA` |
| Servo SG90/MG995 (sinal) | `GPIO18` | **Fonte 5V 2A própria**, `GND` comum com a ESP32 |
| Válvula Solenoide 12V DC NF | Relé (`COM`/`NA`) | **Fonte 12V 2A isolada** + **diodo 1N4007** em antiparalelo na bobina (faixa prateada no `+12V`) |

## 6. Execução Local e Testes

```bash
cd backend
npm install
npm run check       # node --check server.js
npm test            # 11 testes automatizados (node:test)
ALLOWED_ORIGINS=http://127.0.0.1:8888,http://localhost:8888 npm start
```

Frontend local: abra com qualquer servidor estático na pasta `frontend/` (ex.: `npx serve frontend -l 8888`) e faça login com **`HORTA JN`** / **`HORTI.A`**.
