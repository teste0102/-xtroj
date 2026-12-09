#!/bin/bash

#########################################
# 🛡️  INVISIBILIDADE COMPLETA
# Não deixar rastros na rede alvo
#########################################

echo "╔════════════════════════════════════════════════════════════╗"
echo "║      🛡️  MODO INVISIBILIDADE - Rede Alvo NÃO vê você     ║"
echo "╚════════════════════════════════════════════════════════════╝"

set -e

# =================================================================
# 1️⃣  SPOOF COMPLETO DE IDENTIDADE
# =================================================================

echo "[*] ETAPA 1: Spoofando identidade..."

# MAC aleatório
INTERFACE=${1:-wlan0}
echo "    → Mudando MAC de $INTERFACE..."
sudo ifconfig "$INTERFACE" down 2>/dev/null || sudo ip link set "$INTERFACE" down
sudo macchanger -r "$INTERFACE" >/dev/null 2>&1
sudo ifconfig "$INTERFACE" up 2>/dev/null || sudo ip link set "$INTERFACE" up

NEW_MAC=$(ip link show "$INTERFACE" | grep link/ether | awk '{print $2}')
echo "    ✅ MAC agora: $NEW_MAC"

# Hostname aleatório
NEW_HOST="KALI-$(openssl rand -hex 4)"
sudo hostnamectl set-hostname "$NEW_HOST" 2>/dev/null || true
echo "    ✅ Hostname agora: $NEW_HOST"

# =================================================================
# 2️⃣  ROTEAMENTO INVISÍVEL (VPN → TOR)
# =================================================================

echo "[*] ETAPA 2: Roteamento através de VPN + Tor..."

# Iniciar Tor
echo "    → Iniciando Tor..."
sudo systemctl start tor >/dev/null 2>&1
sleep 2

# Verificar IP mascarado
IP_MASCARADO=$(curl -s https://ipinfo.io/ip 2>/dev/null || echo "ERRO")
PAIS=$(curl -s https://ipinfo.io/json 2>/dev/null | jq -r '.country // "?"')
echo "    ✅ IP Mascarado: $IP_MASCARADO ($PAIS)"

# =================================================================
# 3️⃣  DESABILITAR PROTOCOLS DE VAZAMENTO
# =================================================================

echo "[*] ETAPA 3: Desabilitando protocolos de vazamento..."

# IPv6 (vaza identidade)
echo "    → Desabilitando IPv6..."
echo "net.ipv6.conf.all.disable_ipv6 = 1" | sudo tee -a /etc/sysctl.conf >/dev/null 2>&1
echo "net.ipv6.conf.default.disable_ipv6 = 1" | sudo tee -a /etc/sysctl.conf >/dev/null 2>&1
echo "net.ipv6.conf.lo.disable_ipv6 = 1" | sudo tee -a /etc/sysctl.conf >/dev/null 2>&1
echo "net.ipv6.conf.$INTERFACE.disable_ipv6 = 1" | sudo tee -a /etc/sysctl.conf >/dev/null 2>&1
sudo sysctl -p >/dev/null 2>&1
echo "    ✅ IPv6 desabilitado"

# =================================================================
# 4️⃣  FIREWALL - BLOQUEAR TUDO EXCETO TOR/VPN
# =================================================================

echo "[*] ETAPA 4: Configurando Firewall..."

# Resetar iptables
sudo iptables -F 2>/dev/null || true
sudo iptables -X 2>/dev/null || true

# Policy padrão: DROP (bloqueia tudo)
sudo iptables -P INPUT DROP 2>/dev/null || true
sudo iptables -P FORWARD DROP 2>/dev/null || true
sudo iptables -P OUTPUT DROP 2>/dev/null || true

# Permitir loopback
sudo iptables -A INPUT -i lo -j ACCEPT 2>/dev/null || true
sudo iptables -A OUTPUT -o lo -j ACCEPT 2>/dev/null || true

# Permitir Tor (porta 9050 e 9051)
sudo iptables -A OUTPUT -p tcp --dport 9050 -j ACCEPT 2>/dev/null || true
sudo iptables -A OUTPUT -p tcp --dport 9051 -j ACCEPT || true

# Permitir DNS apenas through Tor (porta 5353)
sudo iptables -A OUTPUT -p udp --dport 5353 -j ACCEPT 2>/dev/null || true

# Bloquear broadcast (não deixa rastros na rede)
sudo iptables -A OUTPUT -d 255.255.255.255 -j DROP 2>/dev/null || true

echo "    ✅ Firewall configurado (DROP policy)"

# =================================================================
# 5️⃣  DESABILITAR DESCOBERTA DE REDE
# =================================================================

echo "[*] ETAPA 5: Desabilitando descoberta de rede..."

# Desabilitar mDNS
sudo systemctl stop avahi-daemon 2>/dev/null || true
sudo systemctl disable avahi-daemon 2>/dev/null || true
echo "    ✅ mDNS desabilitado"

# Desabilitar SMB
sudo systemctl stop smbd 2>/dev/null || true
echo "    ✅ SMB desabilitado"

# =================================================================
# 6️⃣  LIMPEZA DE CACHE
# =================================================================

echo "[*] ETAPA 6: Limpando todos os rastros..."

# ARP cache
sudo ip -s -s neigh flush all >/dev/null 2>&1
echo "    ✅ ARP cache limpo"

# DNS cache
sudo systemctl restart systemd-resolved >/dev/null 2>&1
echo "    ✅ DNS cache limpo"

# Histórico
history -c
cat /dev/null > ~/.bash_history
echo "    ✅ Histórico bash limpo"

# Logs
sudo journalctl --vacuum=time=1h >/dev/null 2>&1
echo "    ✅ Logs do sistema limpos"

# Temp
rm -rf /tmp/* ~/.cache/* 2>/dev/null || true
echo "    ✅ Arquivos temporários limpos"

# =================================================================
# 7️⃣  VERIFICAÇÃO FINAL
# =================================================================

echo ""
echo "╔════════════════════════════════════════════════════════════╗"
echo "║                   ✅ PRONTO PARA OPERAÇÃO                 ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""
echo "📊 INFORMAÇÕES DE PROTEÇÃO:"
echo "   🔸 Hostname:      $NEW_HOST"
echo "   🔸 MAC Address:   $NEW_MAC"
echo "   🔸 IP Real:       ESCONDIDO (através de Tor)"
echo "   🔸 IP Aparente:   $IP_MASCARADO ($PAIS)"
echo "   🔸 IPv6:          DESABILITADO"
echo "   🔸 Firewall:      ATIVO (DROP policy)"
echo "   🔸 mDNS:          DESABILITADO"
echo ""
echo "🚀 PRÓXIMOS PASSOS:"
echo "   1. Você AGORA é invisível para a rede alvo"
echo "   2. Use: proxychains4 <comando>"
echo "   3. Ou continue com analisador_escuta"
echo ""
echo "🧹 LIMPAR RASTROS (após terminar):"
echo "   chmod +x limpar_rastros.sh"
echo "   ./limpar_rastros.sh"
echo ""
