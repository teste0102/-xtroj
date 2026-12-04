#!/bin/bash
# ============================================================================
# SCRIPT DE INICIALIZAÇÃO - Analisador de Pacotes — Modo Escuta v1.1
# ============================================================================

PASTA_PROJETO="/home/user/Área de trabalho/projeto_final"
ARQUIVO_SERVIDOR="analisador_escuta_server.py"
ARQUIVO_HTML="analisador_escuta_interface.html"
PORTA=8090
SENHA="123456"

# Cores
VERDE='\033[0;32m'
VERMELHO='\033[0;31m'
AMARELO='\033[0;33m'
RESET='\033[0m'

echo -e "${AMARELO}======================================================================${RESET}"
echo -e "${AMARELO}  ANALISADOR DE PACOTES — MODO ESCUTA v1.1${RESET}"
echo -e "${AMARELO}======================================================================${RESET}"

# 1. Verificar se os arquivos existem
echo -e "\n${AMARELO}[1/4]${RESET} Verificando arquivos..."
if [ ! -f "$PASTA_PROJETO/$ARQUIVO_SERVIDOR" ]; then
    echo -e "${VERMELHO}❌ Erro: $ARQUIVO_SERVIDOR não encontrado${RESET}"
    exit 1
fi

if [ ! -f "$PASTA_PROJETO/$ARQUIVO_HTML" ]; then
    echo -e "${VERMELHO}❌ Erro: $ARQUIVO_HTML não encontrado${RESET}"
    exit 1
fi
echo -e "${VERDE}✅ Arquivos encontrados${RESET}"

# 2. Verificar sintaxe Python
echo -e "\n${AMARELO}[2/4]${RESET} Verificando sintaxe Python..."
python3 -m py_compile "$PASTA_PROJETO/$ARQUIVO_SERVIDOR" 2>/dev/null
if [ $? -ne 0 ]; then
    echo -e "${VERMELHO}❌ Erro de sintaxe no servidor${RESET}"
    exit 1
fi
echo -e "${VERDE}✅ Sintaxe OK${RESET}"

# 3. Pedir senha do sudo e parar servidor anterior (roda como root)
echo -e "\n${AMARELO}[3/4]${RESET} Limpando processos anteriores..."
sudo -v || { echo -e "${VERMELHO}❌ Senha do sudo incorreta ou sem permissão${RESET}"; exit 1; }
sudo pkill -f "[a]nalisador_escuta_server.py" 2>/dev/null
sleep 1
echo -e "${VERDE}✅ Pronto${RESET}"

# 4. Iniciar servidor
echo -e "\n${AMARELO}[4/4]${RESET} Iniciando servidor..."
cd "$PASTA_PROJETO"
sudo python3 "$ARQUIVO_SERVIDOR" --senha "$SENHA" 2>&1 &
sleep 2

# Verificar se servidor está rodando
if pgrep -f "$ARQUIVO_SERVIDOR" > /dev/null; then
    echo -e "${VERDE}✅ Servidor iniciado com sucesso${RESET}"
else
    echo -e "${VERMELHO}❌ Erro ao iniciar servidor${RESET}"
    exit 1
fi

# Exibir informações de acesso
echo -e "\n${VERDE}======================================================================${RESET}"
echo -e "${VERDE}  ✅ SERVIDOR RODANDO!${RESET}"
echo -e "${VERDE}======================================================================${RESET}"
echo -e "\n📱 ${AMARELO}Interface Web:${RESET} http://127.0.0.1:$PORTA"
echo -e "👤 ${AMARELO}Usuário:${RESET} admin"
echo -e "🔑 ${AMARELO}Senha:${RESET} $SENHA"
echo -e "📁 ${AMARELO}Pasta:${RESET} $PASTA_PROJETO"
echo -e "🌐 ${AMARELO}Aba 8:${RESET} ATAQUES (com iniciarAnalise)"
echo -e "\n${AMARELO}Pressione Ctrl+C para parar o servidor${RESET}"
echo -e "${VERDE}======================================================================${RESET}\n"

# Manter servidor rodando
wait

