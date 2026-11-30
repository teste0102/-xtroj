#!/bin/bash
echo "⏹️ Parando servidor..."
pkill -f "analisador_escuta_server.py"
sleep 1
if pgrep -f "analisador_escuta_server.py" > /dev/null; then
    echo "❌ Falha ao parar servidor"
    exit 1
else
    echo "✅ Servidor parado"
fi
