# Fluxo do Analisador de Pacotes — Modo Escuta

## Onde fica cada coisa

- `analisador_escuta_server.py` — servidor (Python 3.14, só biblioteca padrão)
- `analisador_escuta_interface.html` — interface web
- `iniciar.sh`, `ligar_escuta.sh`, `parar.sh` — scripts de controle
- `demo_quebra_wpa.sh` — demo do fluxo de quebra WPA pela API
- `README.txt` — uso básico
- Saída das capturas: `~/Área de trabalho/ESCUTA_<data>_<interface>/captura.pcap`
- Resultado de quebra WPA: `~/Área de trabalho/ESCUTA_<...>/quebra_<bssid>.txt`
- Logs: `ligar_escuta.log` (atalho) e `servidor_root.log` (início manual)

## Atalhos

A área de trabalho (`Ligar Escuta.desktop`, `Desligar Escuta.desktop`) e o menu (`~/.local/share/applications/`) apontam para `ligar_escuta.sh` e `parar.sh`.
Cópias antigas em `Área de trabalho/backup/` e `ful 30.11.26/` e a interface antiga `analisador_escuta_interface2.html` não são usadas.

## Permissões

`/etc/sudoers.d/analisador` libera sem senha, para o usuário, apenas `python3`, `pkill` e `fuser`.

## Dependências

Comandos externos:

| Comando | Para que serve |
|---|---|
| tcpdump | captura de pacotes |
| iw | modo monitor e canais |
| ip | interfaces de rede |
| nmcli | desligar o NetworkManager da placa |
| rfkill | liberar o Wi-Fi |
| getcap | checar capacidades do tcpdump |
| sudo | rodar como root |
| pkill | parar o servidor anterior |
| curl | aguardar a porta responder |
| xdg-open | abrir o navegador |
| hcxpcapngtool (hcxtools) | extrair handshakes/PMKID da captura para a quebra WPA |
| hashcat | quebra offline (modo 22000) |
| aircrack-ng | quebra offline alternativa, se o hashcat não estiver presente |

O hcxtools é procurado no PATH e, se não estiver, em `~/hcxtools-local/usr/bin`.

## Requisições da API

Todas exigem token (`Authorization: Bearer <token>` ou `?token=` na URL), exceto `/api/login`.

| Método | Rota | Função |
|---|---|---|
| POST | `/api/login` | `{usuario, senha}` → `{token}` |
| POST | `/api/iniciar` / `/api/parar` | inicia/para a escuta |
| GET | `/api/status` | estado geral |
| POST | `/api/quebrar_wpa` | `{bssid, sessao?, wordlist?}` → inicia a quebra em segundo plano |
| GET | `/api/status_quebra` | `{estado, log, senha, pronto, erro, bssid, ativo}` |
| POST | `/api/parar_quebra` | interrompe a quebra em andamento |

## Fluxo de quebra WPA

1. Grave uma sessão de escuta que capture o handshake da rede (ou PMKID).
2. `POST /api/quebrar_wpa` com o BSSID. Sem `sessao`, usa a captura mais recente.
3. O servidor roda `hcxpcapngtool` e filtra as linhas `WPA*` do BSSID alvo.
   Se não houver handshake/PMKID, o estado vira `erro`.
4. Roda `hashcat -m 22000` com a wordlist (padrão `/usr/share/wordlists/rockyou.txt`).
   Sem hashcat, usa `aircrack-ng`.
5. Quando a quebra termina (achou ou não), grava `quebra_<bssid>.txt` na pasta da sessão e atualiza o status. Erros antes disso (ex.: sem handshake) aparecem só no status.
   Estados: `convertendo`, `quebrando`, `encontrada`, `nao_encontrada`, `erro`.
6. Só uma quebra roda por vez (409 se já houver uma).

Uso apenas com captura de rede própria ou teste autorizado. O app não faz deauth nem injeção. As rotas `enviar_deauth` e `detectar_wps` foram removidas por não terem uso na interface.

## Demo

```bash
./demo_quebra_wpa.sh AA:BB:CC:DD:EE:FF
./demo_quebra_wpa.sh AA:BB:CC:DD:EE:FF ESCUTA_2026-11-30_19-53-30_wlan0mon /caminho/wordlist.txt
```

Variáveis opcionais: `ANALISADOR_URL`, `ANALISADOR_USUARIO`, `ANALISADOR_SENHA` (padrão `123456`, o mesmo de `iniciar.sh`).

## Pontos a revisar

- Os scripts têm o caminho `/home/user/Área de trabalho/projeto_final` fixo.
- A senha `123456` está em texto puro em `iniciar.sh`, `ligar_escuta.sh` e no padrão do servidor.
