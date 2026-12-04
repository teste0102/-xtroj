#!/bin/bash
# ⚡ CONFIGURAR PRIVILÉGIOS PARA AIREPLAY-NG E TCPDUMP
# Execute UMA VEZ com: sudo bash CONFIGURAR_PRIVILÉGIOS.sh

echo "🔧 Configurando privilégios para aireplay-ng e tcpdump..."

# 1. aireplay-ng com setcap
echo ""
echo "1️⃣ Configurando aireplay-ng..."
AIREPLAY=$(which aireplay-ng)
if [ -z "$AIREPLAY" ]; then
    echo "❌ aireplay-ng não encontrado. Instale com: sudo apt install aircrack-ng"
    exit 1
fi

setcap cap_net_raw,cap_net_admin=eip "$AIREPLAY"
if getcap "$AIREPLAY" | grep -q "cap_net_raw,cap_net_admin"; then
    echo "✅ aireplay-ng configurado com setcap"
else
    echo "❌ Falha ao configurar aireplay-ng"
    exit 1
fi

# 2. tcpdump com setcap
echo ""
echo "2️⃣ Configurando tcpdump..."
TCPDUMP=$(which tcpdump)
if [ -z "$TCPDUMP" ]; then
    echo "⚠️ tcpdump não encontrado. Instale com: sudo apt install tcpdump"
else
    setcap cap_net_raw,cap_net_admin=eip "$TCPDUMP"
    if getcap "$TCPDUMP" | grep -q "cap_net_raw,cap_net_admin"; then
        echo "✅ tcpdump configurado com setcap"
    else
        echo "❌ Falha ao configurar tcpdump"
    fi
fi

# 3. iwconfig com setcap (para modo monitor)
echo ""
echo "3️⃣ Configurando iwconfig..."
IWCONFIG=$(which iwconfig)
if [ -z "$IWCONFIG" ]; then
    echo "⚠️ iwconfig não encontrado"
else
    # iwconfig geralmente não precisa setcap, mas tenta mesmo assim
    setcap cap_net_admin=eip "$IWCONFIG" 2>/dev/null || true
    echo "✅ iwconfig tentado"
fi

echo ""
echo "======================================"
echo "✅ CONFIGURAÇÃO COMPLETA!"
echo "======================================"
echo ""
echo "🎯 O servidor agora funcionará SEM sudo!"
echo "   Injeção e Desassoc funcionarão normalmente"
echo ""
echo "Para testar:"
echo "  python3 analisador_escuta_server.py"
echo ""
