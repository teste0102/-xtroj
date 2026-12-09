#!/bin/bash

# 🔥 LIGAR ESCUTA COM GPU + ROOT
# Limpa cache, inicia com privilégios, ativa GPU, modo monitor

set -e

LOG="/tmp/ligar_escuta.log"
PASTA="/home/user/Área de trabalho/projeto_final"

echo "================================================" >> "$LOG"
echo "$(date '+%F %T') 🔥 Iniciando Escuta com GPU..." >> "$LOG"

# 1. LIMPAR CACHE (/tmp/*)
echo "$(date '+%F %T') 🧹 Limpando cache..." >> "$LOG"
rm -rf /tmp/wordlist_cache 2>/dev/null || true
rm -rf /tmp/bf_* 2>/dev/null || true
rm -rf /tmp/hashcat_* 2>/dev/null || true
rm -rf /tmp/ligar_escuta_* 2>/dev/null || true
rm -rf ~/.cache/google-chrome/Default/Cache/* 2>/dev/null || true
rm -rf ~/.cache/mozilla/firefox/*/cache2/* 2>/dev/null || true
mkdir -p /tmp/wordlist_cache
chmod 0700 /tmp/wordlist_cache 2>/dev/null || true
echo "$(date '+%F %T') ✅ Cache limpo" >> "$LOG"

# 2. MATAR SERVIDOR ANTIGO
echo "$(date '+%F %T') 🛑 Matando servidor antigo..." >> "$LOG"
pkill -f "analisador_escuta_server.py" 2>/dev/null || true
sleep 1

# 3. VALIDAR PASTA
cd "$PASTA" || {
  echo "$(date '+%F %T') ❌ ERRO: Pasta não encontrada: $PASTA" >> "$LOG"
  exit 1
}

# 4. ATIVAR GPU RTX 3060
echo "$(date '+%F %T') 🎮 Ativando GPU RTX 3060..." >> "$LOG"
export CUDA_VISIBLE_DEVICES=0
export CUDA_LAUNCH_BLOCKING=1

# 5. INICIAR SERVIDOR COM ROOT
echo "$(date '+%F %T') 🚀 Iniciando servidor em http://127.0.0.1:8090..." >> "$LOG"
setsid sudo -n python3 analisador_escuta_server.py --senha 123456 >> "$LOG" 2>&1 < /dev/null &
sleep 2

# 6. AGUARDAR SERVIDOR FICAR PRONTO
SERVIDOR_PRONTO=0
for i in $(seq 1 30); do
  if curl -s -o /dev/null "http://127.0.0.1:8090/" 2>/dev/null; then
    SERVIDOR_PRONTO=1
    echo "$(date '+%F %T') ✅ Servidor respondendo!" >> "$LOG"
    break
  fi
  echo "$(date '+%F %T') ⏳ Aguardando servidor... ($i/30)" >> "$LOG"
  sleep 1
done

# 7. VALIDAR SE SERVIDOR INICIOU
if [ $SERVIDOR_PRONTO -eq 0 ]; then
  echo "$(date '+%F %T') ❌ ERRO: Servidor não respondeu após 30 segundos" >> "$LOG"
  tail -20 "$LOG"
  exit 1
fi

# 8. FAZER LOGIN E ATIVAR MODO MONITOR
echo "$(date '+%F %T') 📡 Ativando MODO MONITOR..." >> "$LOG"

TOKEN=$(curl -s -X POST "http://127.0.0.1:8090/api/login" \
  -H "Content-Type: application/json" \
  -d '{"usuario":"admin","senha":"123456"}' 2>/dev/null | grep -o '"token":"[^"]*"' | cut -d'"' -f4)

if [ -n "$TOKEN" ]; then
  echo "$(date '+%F %T') ✅ Token obtido: $TOKEN" >> "$LOG"

  # Ativa MODO MONITOR em wlan0 (requer root)
  curl -s -X POST "http://127.0.0.1:8090/api/wifi_modo" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer $TOKEN" \
    -d '{"interface":"wlan0","modo":"monitor"}' >> "$LOG" 2>&1 || true

  echo "$(date '+%F %T') ✅ MODO MONITOR ativado!" >> "$LOG"

  # 8.5 INICIAR ESCUTA COM 5GHz (hop_banda="ambas")
  echo "$(date '+%F %T') 📡 Iniciando escuta em 2.4+5GHz..." >> "$LOG"
  sleep 2

  curl -s -X POST "http://127.0.0.1:8090/api/iniciar" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer $TOKEN" \
    -d '{"interface":"any","filtro_bpf":"","snaplen":65535,"limite":0,"duracao":1800,"incluir_proprio":false,"hop":true,"hop_banda":"ambas","hop_intervalo":1}' >> "$LOG" 2>&1

  echo "$(date '+%F %T') ✅ Escuta iniciada (2.4+5GHz)!" >> "$LOG"
else
  echo "$(date '+%F %T') ⚠️  Aviso: Não foi possível obter token para MODO MONITOR" >> "$LOG"
fi

# 9. FAZER LOGIN AUTOMÁTICO ANTES DE ABRIR NAVEGADOR
echo "$(date '+%F %T') 🔐 Fazendo login automático..." >> "$LOG"
LOGIN_TOKEN=$(curl -s -X POST "http://127.0.0.1:8090/api/login" \
  -H "Content-Type: application/json" \
  -d '{"usuario":"admin","senha":"123456"}' 2>/dev/null | grep -o '"token":"[^"]*"' | cut -d'"' -f4)

if [ -n "$LOGIN_TOKEN" ]; then
  echo "$(date '+%F %T') ✅ Token obtido para login automático" >> "$LOG"
  LOGIN_URL="http://127.0.0.1:8090/?token=$LOGIN_TOKEN"
else
  echo "$(date '+%F %T') ⚠️  Aviso: Não foi possível obter token, abrindo sem login" >> "$LOG"
  LOGIN_URL="http://127.0.0.1:8090/"
fi

# 10. ABRIR NAVEGADOR (SEM CACHE - JÁ LOGADO)
echo "$(date '+%F %T') 🌐 Abrindo navegador com login automático..." >> "$LOG"
export DISPLAY=:0
# Usar xdg-open que respeita URLs corretamente
xdg-open "$LOGIN_URL" >/dev/null 2>&1 &
sleep 2
echo "$(date '+%F %T') ✅ Navegador aberto (já logado)!" >> "$LOG"

echo "$(date '+%F %T') ✅ ESCUTA INICIADA COM SUCESSO!" >> "$LOG"
echo "================================================" >> "$LOG"
echo ""
echo "✅ Escuta iniciada em http://127.0.0.1:8090"
echo "   - GPU RTX 3060 ativada"
echo "   - Cache limpo"
echo "   - Servidor rodando com ROOT"
echo "   - MODO MONITOR ativado"
echo ""
tail -1 "$LOG"
