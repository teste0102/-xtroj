#!/bin/bash
# Atalho "Ligar Escuta com ROOT": limpa cache, inicia servidor com root, ativa MODO MONITOR, e abre navegador
LOG="/tmp/ligar_escuta.log"
echo "$(date '+%F %T') limpando cache e matando servidor" >> "$LOG"
# limpa cache do navegador
rm -rf ~/.cache/google-chrome/Default/Cache/* 2>/dev/null
rm -rf ~/.cache/mozilla/firefox/*/cache2/* 2>/dev/null
# mata servidor antigo
pkill -f "analisador_escuta_server.py" 2>/dev/null
sleep 1
# inicia novo servidor COM ROOT
PASTA="/home/user/Área de trabalho/projeto_final"
cd "$PASTA" || exit 1
# ✅ Rodando com sudo para ter privilégios de root completos
setsid sudo -n python3 analisador_escuta_server.py --senha 123456 >> "$LOG" 2>&1 < /dev/null &
# aguarda servidor ficar pronto
SERVIDOR_PRONTO=0
for i in $(seq 1 30); do
  if curl -s -o /dev/null "http://127.0.0.1:8090/"; then
    SERVIDOR_PRONTO=1
    break
  fi
  sleep 1
done

# Se servidor está pronto, faz login e ativa MODO MONITOR automaticamente
if [ $SERVIDOR_PRONTO -eq 1 ]; then
  echo "$(date '+%F %T') Servidor pronto, ativando MODO MONITOR..." >> "$LOG"

  # 1. Faz login para obter token
  TOKEN=$(curl -s -X POST "http://127.0.0.1:8090/api/login" \
    -H "Content-Type: application/json" \
    -d '{"usuario":"admin","senha":"123456"}' | grep -o '"token":"[^"]*"' | cut -d'"' -f4)

  if [ -n "$TOKEN" ]; then
    echo "$(date '+%F %T') Token obtido: $TOKEN" >> "$LOG"

    # 2. Ativa MODO MONITOR em wlan0 (requer root)
    echo "$(date '+%F %T') Ativando MODO MONITOR em wlan0..." >> "$LOG"
    curl -s -X POST "http://127.0.0.1:8090/api/wifi_modo" \
      -H "Content-Type: application/json" \
      -H "Authorization: Bearer $TOKEN" \
      -d '{"interface":"wlan0","modo":"monitor"}' >> "$LOG" 2>&1

    echo "$(date '+%F %T') MODO MONITOR ativado!" >> "$LOG"
  else
    echo "$(date '+%F %T') Erro ao obter token" >> "$LOG"
  fi
fi

# abre navegador
xdg-open "http://127.0.0.1:8090/" >/dev/null 2>&1 &
echo "✅ Servidor iniciado COM ROOT + MODO MONITOR + navegador aberto" >> "$LOG"
