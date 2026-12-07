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
// Em broker publico, troque por um prefixo unico (ex.: "hortia-jn-92x") e configure o mesmo no backend.
#define TOPIC_PREFIX   "hortia"
