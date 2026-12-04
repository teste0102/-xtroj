#!/bin/bash
# Atalho "Ligar Escuta com ROOT": limpa cache, inicia servidor com root e abre navegador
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
for i in $(seq 1 30); do
  curl -s -o /dev/null "http://127.0.0.1:8090/" && break
  sleep 1
done
# abre navegador
xdg-open "http://127.0.0.1:8090/" >/dev/null 2>&1 &
echo "✅ Servidor iniciado COM ROOT e navegador aberto" >> "$LOG"
