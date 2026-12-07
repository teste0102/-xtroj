#!/bin/bash
echo "⏹️ Parando servidor..."
sudo pkill -f "[a]nalisador_escuta_server.py"
sleep 1
if pgrep -f "analisador_escuta_server.py" > /dev/null; then
    echo "❌ Falha ao parar servidor"
    exit 1
else
    echo "✅ Servidor parado"
fi
