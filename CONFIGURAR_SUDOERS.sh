#!/bin/bash
# ⚡ CONFIGURAR SUDOERS PARA NOPASSWD - Permite execução sem senha

echo "🔧 Configurando sudoers para NOPASSWD..."
echo ""
echo "⚠️ ATENÇÃO: Será aberto o editor visudo. Adicione ESTAS LINHAS no final:"
echo ""
echo "# Analisador de Escuta - WiFi (sem senha)"
echo "Defaults env_keep += \"SUDO_USER\""
echo "%sudo ALL=(ALL) NOPASSWD: /usr/sbin/iw, /usr/sbin/airmon-ng, /usr/sbin/aireplay-ng, /usr/bin/tcpdump, /bin/ip, /usr/bin/rfkill, /usr/bin/nmcli"
echo ""
echo "Pressione ENTER para abrir o editor..."
read

sudo visudo

echo ""
echo "✅ Configuração completa!"
echo ""
echo "Para testar:"
echo "  sudo -n iw --help"
echo "Se não der erro de senha, está certo!"
