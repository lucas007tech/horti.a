#pragma once
// Copie este arquivo para secrets.h (ignorado pelo Git) e preencha com seus dados.

#define WIFI_SSID      "NOME_DA_REDE"
#define WIFI_PASS      "SENHA_DA_REDE"

#define MQTT_HOST      "broker.emqx.io"
#define MQTT_PORT      1883
// Deixe vazio ("") para broker publico sem autenticacao, ou preencha em broker privado:
#define MQTT_USERNAME  ""
#define MQTT_PASSWORD  ""

#define DEVICE_ID      "esp32-001"
// Em broker publico, mantenha o mesmo prefixo configurado no backend (Render):
#define TOPIC_PREFIX   "hortia-jn-9f4k7x2m8q3v"
