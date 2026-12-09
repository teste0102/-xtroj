#!/usr/bin/env bash
# Demo do fluxo de quebra WPA pela API do Analisador (ver FLUXO.md).
# Uso: ./demo_quebra_wpa.sh BSSID [sessao] [wordlist]
# Use somente com captura de rede própria ou teste autorizado.
set -euo pipefail

URL="${ANALISADOR_URL:-http://127.0.0.1:8090}"
USUARIO="${ANALISADOR_USUARIO:-admin}"
SENHA="${ANALISADOR_SENHA:-123456}"
BSSID="${1:?uso: $0 BSSID [sessao] [wordlist]}"
SESSAO="${2:-}"
WORDLIST="${3:-/usr/share/wordlists/rockyou.txt}"

json() { python3 -c 'import json,sys; print(json.load(sys.stdin).get(sys.argv[1], ""))' "$1"; }

echo "0) Login em $URL"
TOKEN=$(curl -s -X POST "$URL/api/login" -H 'Content-Type: application/json' \
  -d "{\"usuario\":\"$USUARIO\",\"senha\":\"$SENHA\"}" | json token)
[ -n "$TOKEN" ] || { echo "Login falhou"; exit 1; }
AUTH="Authorization: Bearer $TOKEN"

echo "1) Iniciando quebra para $BSSID (sessão: ${SESSAO:-mais recente})"
curl -s -X POST "$URL/api/quebrar_wpa" -H 'Content-Type: application/json' -H "$AUTH" \
  -d "{\"bssid\":\"$BSSID\",\"sessao\":\"$SESSAO\",\"wordlist\":\"$WORDLIST\"}"
echo

echo "2) Acompanhando o status"
while :; do
  S=$(curl -s "$URL/api/status_quebra?token=$TOKEN")
  echo "   estado: $(echo "$S" | json estado)"
  PRONTO=$(echo "$S" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("pronto"))')
  [ "$PRONTO" = "True" ] && break
  sleep 5
done

echo "3) Resultado"
echo "$S" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("senha:", d.get("senha") or "-", "| erro:", d.get("erro") or "-")'
