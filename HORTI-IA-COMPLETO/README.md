# HORTI.A (RAIZ TECH · HORTA JN) — Sistema Full-Stack com Banco de Dados

Sistema IoT completo de irrigação inteligente, rastreamento solar de 1 eixo, telemetria em tempo real, análise de custos mensais (energia elétrica e água) e **persistência em banco de dados PostgreSQL** (com fallback automático local em arquivo JSON).

## Arquitetura Completa

```
ESP32 (Wi-Fi + MQTT)
   │  broker.emqx.io (tópico seguro hortia-jn-9f4k7x2m8q3v/...)
   ▼
Backend Node.js (Render.com) ◄──► Banco de Dados PostgreSQL (Neon / Supabase / Render)
   │  REST API (/api/login, /api/bootstrap, /api/settings, /api/telemetry, /api/blocks, /api/commands)
   │  + WebSocket (Socket.io autenticado por HMAC-SHA256)
   ▼
Frontend PWA Estático (Netlify) — funciona em celular, tablet e PC
```

## O que é salvo no Banco de Dados (`backend/sql/schema.sql`)

| Tabela | O que persiste |
|---|---|
| `telemetry_samples` | Histórico completo de pacotes MQTT (solo, DHT11/Open-Meteo, válvula, ângulo solar, LDRs, kWh, chuva) |
| `unified_blocks` | Blocos Unificados de 125 amostras (médias de solo, temperatura, ar, energia mensal e água) |
| `daily_ledgers` | Acumulado diário de energia (`kWh`) e água (`L`) para janelas de 24h, 7 dias e 30 dias |
| `command_logs` | Auditoria completa dos comandos enviados (`relay_on`, `relay_off`, `relay_auto`, `solar_set`, `solar_auto`, `soil_limits`) |
| `app_settings` | Limites do solo, distribuidora de energia, bandeira tarifária, companhia de água, último clima e lote parcial |
| `login_guards` | Bloqueio persistente de segurança (8 tentativas inválidas → 40 minutos) |

## Credenciais Padrão

- **Acesso:** `HORTA JN`
- **Senha:** `HORTI.A`
- Configuráveis via variáveis de ambiente no backend: `AUTH_USER`, `AUTH_PASS`, `AUTH_SECRET`.

## Execução Local e Testes

```bash
cd backend
npm install
npm run check       # Valida sintaxe de server.js e db.js
npm test            # Executa todas as suítes (unitários + banco de dados + integração)
npm start           # Inicia backend em http://localhost:3000 (usa DATABASE_URL ou fallback local)
```

Para testar o frontend localmente conectado ao backend local:
1. Sirva `frontend/` em `http://127.0.0.1:8888` (`servidor-local.ps1` ou `Abrir-HORTI-A.bat`).
2. Abra `http://127.0.0.1:8888/?backend=http://127.0.0.1:3000`.

## Publicação na Nuvem (Resumo)

1. **Banco de Dados (Neon.tech ou Supabase):** crie um banco PostgreSQL gratuito e copie a string `DATABASE_URL` (`postgresql://...`). As tabelas são criadas automaticamente no primeiro boot (ou cole `backend/sql/schema.sql` no SQL Editor).
2. **Backend (Render.com):** conecte o repositório GitHub (ou use `render.yaml`), configure `Root Directory = backend` e preencha `DATABASE_URL`, `AUTH_SECRET` e demais variáveis de `backend/.env.example`.
3. **Frontend (Netlify):** edite `BACKEND_URL` em `frontend/config.js` com a URL do seu Render (`https://SEU-BACKEND.onrender.com`), depois faça upload da pasta `frontend/` (Netlify Drop ou GitHub). Atualize `ALLOWED_ORIGINS` no Render com a URL final do Netlify.
4. **ESP32 (Arduino IDE):** edite `WIFI_SSID` e `WIFI_PASS` em `firmware/horti_a_esp32/secrets.h`, mantenha `TOPIC_PREFIX = "hortia-jn-9f4k7x2m8q3v"` igual ao Render e envie o código `horti_a_esp32.ino`.
