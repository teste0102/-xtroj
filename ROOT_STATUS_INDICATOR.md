# 🔒 Indicador de ROOT Status

## O que é?

Um indicador visual **fixado no header** da aplicação que mostra se o servidor está rodando com privilégios de ROOT.

## Como funciona?

- **● ROOT ON** (verde): Servidor rodando com privilégios de ROOT ✔
- **● ROOT OFF** (vermelho): Servidor rodando como usuário comum ⚠️
- Atualiza automaticamente a cada **1 minuto**

## Como usar?

### Opção 1: Iniciar SEM ROOT (usando setcap)

Use o script padrão:
```bash
./ligar_escuta.sh
```

**Resultado**: Mostra "● ROOT OFF" em vermelho
- As ferramentas (aireplay-ng, tcpdump) têm setcap configurado
- Funciona sem necessidade de senha

### Opção 2: Iniciar COM ROOT (usando sudo)

Use o novo script:
```bash
./ligar_escuta_root.sh
```

**Resultado**: Mostra "● ROOT ON" em verde
- Requer sudo NOPASSWD configurado
- Privilégios completos de root

## Requisitos

Para usar `ligar_escuta_root.sh`, configure:

```bash
# Adicionar ao sudoers:
sudo visudo -f /etc/sudoers.d/analisador-escuta
```

E adicione esta linha:
```
%sudo ALL=(ALL) NOPASSWD: /usr/bin/python3 /home/user/Área\ de\ trabalho/projeto_final/analisador_escuta_server.py
```

Ou execute:
```bash
echo '%sudo ALL=(ALL) NOPASSWD: /usr/bin/python3 /home/user/Área\ de\ trabalho/projeto_final/analisador_escuta_server.py' | sudo tee -a /etc/sudoers.d/analisador-escuta
```

## Verificação

Abra a aplicação e observe o indicador no canto superior direito do header:

```
┌─────────────────────────────┐
│ [verde]  ● ROOT ON          │  ✅ Com root
│ [vermelho] ● ROOT OFF       │  ⚠️ Sem root
└─────────────────────────────┘
```

## Arquitetura

- **Backend**: O endpoint `/api/wifi_modo` retorna o status de root
- **Frontend**: JavaScript verifica a cada 60 segundos se o status mudou
- **CSS**: Cores com rgba para theme claro/escuro
- **Título**: Hover mostra mensagem descritiva
