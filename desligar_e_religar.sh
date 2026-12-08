#!/bin/bash

# 🔴 Script de DESLIGAR e RELIGAR COMPLETO — com verificação
# Desliga COMPLETAMENTE, limpa, e religa para voltar ao status NORMAL

echo "[$(date)] 🔴 DESLIGANDO servidor..."

# 1️⃣ Tentar parada gracioso PRIMEIRO (dar tempo para fechar conexões)
pkill -f "analisador_escuta_server" 2>/dev/null || true
sleep 1

# 2️⃣ Matar qualquer processo zumbi (força se ainda estiver rodando)
pkill -9 -f "analisador_escuta_server" 2>/dev/null || true

# 3️⃣ Aguardar SO fechar portas COMPLETAMENTE (importante!)
sleep 3

# 4️⃣ Limpar cache/files temporários
rm -f /tmp/escuta*.log 2>/dev/null || true

echo "[$(date)] 🟢 RELIGANDO servidor com ROOT + 5GHz..."

# 5️⃣ Reinicar servidor COMPLETAMENTE
bash "/home/user/Área de trabalho/projeto_final/ligar_escuta_root.sh" 2>&1 &

# 6️⃣ AGUARDAR servidor ficar pronto (verificar porta)
echo "[$(date)] ⏳ Esperando servidor ficar pronto..."
for i in {1..30}; do
  if nc -z 127.0.0.1 5000 2>/dev/null; then
    echo "[$(date)] ✅ SERVIDOR PRONTO na porta 5000!"
    exit 0
  fi
  echo "[$(date)] ⏳ Tentativa $i/30..."
  sleep 1
done

echo "[$(date)] ⚠️ TIMEOUT: Servidor não respondeu após 30s"
exit 1
