#!/bin/bash

echo "🧹 Limpando tudo..."

# 1. FECHAR FIREFOX
echo "   ❌ Fechando Firefox..."
killall firefox firefox-esr 2>/dev/null || true
sleep 1

# 2. LIMPAR CACHE FIREFOX
echo "   🧹 Limpando cache Firefox..."
rm -rf ~/.cache/mozilla/firefox/*/cache2/* 2>/dev/null || true
rm -rf ~/.cache/mozilla/firefox/*/startupCache/* 2>/dev/null || true
rm -rf ~/.mozilla/firefox/*/cache2/* 2>/dev/null || true

# 3. LIMPAR LOCALSTORAGE E COOKIES (IMPORTANTE!)
echo "   🧹 Limpando localStorage e cookies..."
rm -rf ~/.mozilla/firefox/*/storage/default/* 2>/dev/null || true
rm -rf ~/.mozilla/firefox/*/cookies.sqlite* 2>/dev/null || true
rm -rf ~/.mozilla/firefox/*/*.sqlite* 2>/dev/null || true

# 4. LIMPAR CACHE CHROME
echo "   🧹 Limpando cache Chrome..."
rm -rf ~/.cache/google-chrome/Default/Cache/* 2>/dev/null || true
rm -rf ~/.cache/google-chrome/Default/Code\ Cache/* 2>/dev/null || true

# 5. LIMPAR TEMP
echo "   🧹 Limpando /tmp..."
rm -rf /tmp/wordlist_cache 2>/dev/null || true
rm -rf /tmp/bf_* 2>/dev/null || true
rm -rf /tmp/ligar_escuta_* 2>/dev/null || true

# 6. PARAR SERVIDOR
echo "⏹️ Parando servidor..."
pkill -f "[a]nalisador_escuta_server.py"
sleep 1

if pgrep -f "analisador_escuta_server.py" > /dev/null; then
    echo "❌ Falha ao parar servidor"
    exit 1
else
    echo "✅ Servidor parado"
    echo "✅ Cache Firefox limpo"
    echo "✅ LocalStorage limpo"
    echo "✅ Cookies limpos"
    echo "✅ Firefox fechado"
    echo "🎉 Tudo LIMPINHO!"
fi
