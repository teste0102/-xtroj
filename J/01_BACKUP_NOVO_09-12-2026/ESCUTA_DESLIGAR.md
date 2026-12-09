# Script: escuta-desligar

## O que faz

Script robusto para **desligar completamente** o servidor Analisador de Escuta e limpar cache:

```bash
escuta-desligar
```

## Funcionalidades

✅ **Para o servidor**
  - Tenta parar gracefully com SIGTERM
  - Se não funcionar, mata forcefully com SIGKILL
  - Funciona mesmo rodando com sudo

✅ **Mata processos orphans**
  - hashcat (ataques de força bruta)
  - tcpdump (captura de pacotes)
  - john (password cracking)
  - airmon-ng (modo monitor)

✅ **Limpa cache acumulado em /tmp**
  - `/tmp/wordlist_cache/` - wordlists em cache
  - `/tmp/bf_*` - checkpoints de brute force
  - `/tmp/hashcat_*` - sessões hashcat
  - `/tmp/escuta_*` - arquivos temp da escuta
  - `/tmp/*.log` - logs antigos

✅ **Desativa modo monitor**
  - Se airmon-ng está ativo, para a interface

✅ **Restaura permissões /tmp**
  - Garante que /tmp tem permissões 1777

## Uso

Simplesmente execute:

```bash
escuta-desligar
```

Saída esperada:

```
🛑 Desligando Analisador de Escuta...
⏹️ Parando servidor...
🔪 Matando servidor forcefully (sudo)...
✅ Servidor desligado com sucesso
🔪 Matando processos restantes...
🔌 Desativando modo monitor se ativo...
🧹 Limpando cache...
✅ Cache limpo
🔐 Restaurando permissões /tmp...
✅ Escuta desligada completamente!
```

## Localização do script

- **Principal**: `/home/user/Área de trabalho/projeto_final/escuta-desligar`
- **Symlink em PATH**: `/usr/local/bin/escuta-desligar`
- **Backup/referência**: `/home/user/Área de trabalho/AnalisadorEscuta/abrir_parar.sh`

## Verifica sempre

Este script:
- ✅ Funciona com ou sem privilégios de sudo
- ✅ Não deixa processos zumbis
- ✅ Limpa cache completamente
- ✅ Pode ser chamado múltiplas vezes sem erro
- ✅ Restaura estado do sistema para reutilização

## Se precisar atualizar o symlink

```bash
sudo rm -f /usr/local/bin/escuta-desligar
sudo ln -s /home/user/Área\ de\ trabalho/projeto_final/escuta-desligar /usr/local/bin/escuta-desligar
```
