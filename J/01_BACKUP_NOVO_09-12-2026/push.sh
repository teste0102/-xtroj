#!/bin/bash
# 🔐 Script seguro para fazer push ao GitHub
# Usa token do arquivo .env (não exponha em scripts)

set -e

# Verificar se .env existe
if [ ! -f .env ]; then
    echo "❌ Erro: arquivo .env não encontrado!"
    echo "   Crie um arquivo .env com: GITHUB_TOKEN=seu_token_aqui"
    exit 1
fi

# Carregar token do .env
source .env

if [ -z "$GITHUB_TOKEN" ]; then
    echo "❌ Erro: GITHUB_TOKEN não configurado em .env"
    exit 1
fi

echo "🚀 Fazendo push para GitHub..."
echo ""

# Fazer push com token do .env
git push "https://teste0102:${GITHUB_TOKEN}@github.com/teste0102/-xtroj.git" main

if [ $? -eq 0 ]; then
    echo ""
    echo "✅ Push concluído com sucesso!"
else
    echo ""
    echo "❌ Push falhou. Verifique se o token está correto."
    exit 1
fi
