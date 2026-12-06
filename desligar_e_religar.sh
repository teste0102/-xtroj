#!/bin/bash

# 🔴 Script de DESLIGAR e RELIGAR automático — SUPER RÁPIDO
# Mata o servidor e religa IMEDIATAMENTE (sem espera)

# 1. Matar servidor (rápido)
pkill -9 -f "analisador_escuta_server" 2>/dev/null || true

# 2. Aguardar MÍNIMO (apenas 500ms para o SO fechar portas)
sleep 0.5

# 3. Reinicar servidor IMEDIATAMENTE
bash "/home/user/Área de trabalho/projeto_final/ligar_escuta_root.sh" 2>&1 &

exit 0
