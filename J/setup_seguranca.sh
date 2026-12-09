#!/bin/bash

#################################
# 🛡️  SETUP SEGURANÇA ANALISADOR
#################################

set -e

echo "╔════════════════════════════════════════════════════════════╗"
echo "║          🛡️  CONFIGURANDO PROTEÇÃO DE IDENTIDADE          ║"
echo "╚════════════════════════════════════════════════════════════╝"

# 1. Instalar dependências
echo "[*] Instalando dependências..."
sudo apt-get update -qq
sudo apt-get install -y tor privoxy proxychains4 macchanger wireguard wireguard-tools >/dev/null 2>&1

# 2. Configurar Tor
echo "[*] Configurando Tor..."
sudo systemctl stop tor 2>/dev/null || true
sudo systemctl enable tor >/dev/null 2>&1

# 3. Configurar Proxychains
echo "[*] Configurando Proxychains..."
sudo tee /etc/proxychains4.conf >/dev/null << 'EOF'
strict_chain
proxy_dns
tcp_read_time_out 15000
tcp_connect_time_out 8000

[ProxyList]
socks5  127.0.0.1 9050
EOF

# 4. Desabilitar IPv6
echo "[*] Desabilitando IPv6..."
echo "net.ipv6.conf.all.disable_ipv6 = 1" | sudo tee -a /etc/sysctl.conf >/dev/null 2>&1
sudo sysctl -p >/dev/null 2>&1

# 5. Criar script de limpeza
echo "[*] Criando script de limpeza..."
sudo tee /usr/local/bin/limpar_rastros.sh >/dev/null << 'EOF'
#!/bin/bash
# Limpar todos os rastros após operação

echo "🧹 Limpando rastros..."

# Histórico
history -c
cat /dev/null > ~/.bash_history

# Logs do sistema
sudo journalctl --vacuum=time=1d >/dev/null 2>&1

# ARP cache
sudo ip -s -s neigh flush all >/dev/null 2>&1

# DNS cache
sudo systemctl restart systemd-resolved >/dev/null 2>&1

# Temp files
rm -rf /tmp/* ~/.cache/* 2>/dev/null || true

echo "✅ Rastros limpos"
EOF
sudo chmod +x /usr/local/bin/limpar_rastros.sh

# 6. Criar script de inicialização segura
echo "[*] Criando script de inicialização segura..."
tee /home/user/Área\ de\ trabalho/projeto_final/inicia_seguro.sh >/dev/null << 'EOF'
#!/bin/bash

echo "🛡️  Iniciando Analisador em modo SEGURO..."

# 1. Spoofar MAC
echo "[*] Mudando MAC address..."
INTERFACE=$(nmcli device | grep wifi | awk '{print $1}')
if [ -z "$INTERFACE" ]; then INTERFACE="wlan0"; fi

sudo ifconfig "$INTERFACE" down 2>/dev/null || true
sudo macchanger -r "$INTERFACE" 2>/dev/null || sudo ip link set "$INTERFACE" address $(openssl rand -hex 6 | sed 's/\(..\)/\1:/g; s/.$//')
sudo ifconfig "$INTERFACE" up 2>/dev/null || true

# 2. Iniciar Tor
echo "[*] Iniciando Tor..."
sudo systemctl start tor
sleep 2

# 3. Verificar IP
echo "[*] Verificando IP mascarado..."
IP_ATUAL=$(curl -s https://ipinfo.io/json | jq -r '.ip // "ERRO"')
PAIS=$(curl -s https://ipinfo.io/json | jq -r '.country // "?"')
echo "   IP: $IP_ATUAL ($PAIS)"

# 4. Iniciar servidor
echo "[*] Iniciando Analisador Escuta..."
cd /home/user/Área\ de\ trabalho/projeto_final
python3 analisador_escuta_server.py

# 5. Limpeza ao sair
echo "[*] Limpando rastros..."
limpar_rastros.sh

echo "✅ Operação finalizada com segurança"
EOF
chmod +x /home/user/Área\ de\ trabalho/projeto_final/inicia_seguro.sh

echo ""
echo "╔════════════════════════════════════════════════════════════╗"
echo "║                 ✅ SETUP CONCLUÍDO                        ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""
echo "📍 Para usar:"
echo "   1. Iniciar seguro:"
echo "      ./inicia_seguro.sh"
echo ""
echo "   2. Verificar IP mascarado:"
echo "      curl https://ipinfo.io"
echo ""
echo "   3. Rotear app específico through Tor:"
echo "      proxychains4 <comando>"
echo ""
echo "   4. Limpar rastros manualmente:"
echo "      limpar_rastros.sh"
echo ""
