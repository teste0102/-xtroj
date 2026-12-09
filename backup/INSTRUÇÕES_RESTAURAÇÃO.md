# INSTRUÇÕES DE RESTAURAÇÃO DO BACKUP

**Data de Criação:** 2026-12-09  
**Versão:** 1.0  
**Sistema:** Kali Linux / Linux

---

## 1. RESUMO DOS ARQUIVOS NO BACKUP

Este backup contém **4 arquivos principais** do projeto `analisador_escuta`:

| Arquivo | Tipo | Tamanho | Descrição |
|---------|------|---------|-----------|
| `analisador_escuta_interface.html` | HTML | 458 KB | Interface web do analisador |
| `analisador_escuta_server.py` | Python | 364 KB | Servidor + motor de análise (modo escuta passivo) |
| `desligar_e_religar.sh` | Bash | 1.2 KB | Script para desligar e religar o servidor |
| `ligar_escuta_root.sh` | Bash | 3.8 KB | Script para iniciar servidor com GPU e privilégios ROOT |

---

## 2. CENÁRIOS DE RESTAURAÇÃO

### Cenário A: Restauração Completa (Recomendado)

Se você perdeu os arquivos principais e quer restaurar tudo:

```bash
# 1. Ir até a pasta do projeto
cd ~/Área\ de\ trabalho/projeto_final

# 2. Copiar todos os arquivos do backup para o projeto
cp -v backup/arquivos/* ./

# 3. Reativar os scripts como executáveis
chmod +x desligar_e_religar.sh
chmod +x ligar_escuta_root.sh

# 4. Verificar se tudo foi restaurado
ls -lh analisador_escuta_interface.html analisador_escuta_server.py
ls -lh desligar_e_religar.sh ligar_escuta_root.sh
```

**Resultado esperado:**
```
-rw-rw-r-- 1 user user 458K 09 dez 08:41 analisador_escuta_interface.html
-rw-rw-r-- 1 user user 364K 09 dez 08:41 analisador_escuta_server.py
-rwxrwxr-x 1 user user 1.2K 09 dez 08:41 desligar_e_religar.sh
-rwxrwxr-x 1 user user 3.8K 09 dez 08:41 ligar_escuta_root.sh
```

---

### Cenário B: Restauração Seletiva (Apenas Alguns Arquivos)

Se você quer restaurar apenas arquivos específicos:

```bash
# Restaurar apenas a interface HTML
cp backup/arquivos/analisador_escuta_interface.html ./

# Restaurar apenas o servidor Python
cp backup/arquivos/analisador_escuta_server.py ./

# Restaurar apenas os scripts
cp backup/arquivos/*.sh ./
chmod +x *.sh
```

---

### Cenário C: Restauração com Verificação de Integridade

Se você quer garantir que os arquivos não foram corrompidos:

```bash
# 1. Comparar tamanhos
cd backup/arquivos/
ls -lh

# Tamanhos esperados:
# - analisador_escuta_interface.html: 468,797 bytes (458 KB)
# - analisador_escuta_server.py: 372,786 bytes (364 KB)
# - desligar_e_religar.sh: 1,197 bytes (1.2 KB)
# - ligar_escuta_root.sh: 3,851 bytes (3.8 KB)

# 2. Comparar checksums (SHA256)
# Esperados:
# analisador_escuta_interface.html: e6b1c49f64a3307d5bd8ed7932e59cb3fc8890794af511824ec4c665659e3dbe
# analisador_escuta_server.py: 7b8ef5859acc0af82d3bdb12c65de0cd498f58e914795804ecbce4909cbf6f69
# desligar_e_religar.sh: 1dcd95890cb57f33dc8b469bcac733a14200e9af0acfcc2ee8c1a8c5fd09b106
# ligar_escuta_root.sh: a46fb081c0adcbaba5d9ec798dae03429d569dee9f43479693a4ac4debb877b4

sha256sum *
```

---

## 3. VALIDAÇÃO PÓS-RESTAURAÇÃO

Após restaurar, execute estes testes:

### 3.1 Validar Sintaxe dos Scripts Bash

```bash
bash -n desligar_e_religar.sh
bash -n ligar_escuta_root.sh
```

**Resultado esperado:** Nenhum erro impresso

### 3.2 Validar Sintaxe do Python

```bash
python3 -m py_compile analisador_escuta_server.py
```

**Resultado esperado:** Sem erros

### 3.3 Validar HTML

```bash
# Abrir em navegador ou verificar se bem-formado
head -20 analisador_escuta_interface.html | grep -E '<html|DOCTYPE'
```

**Resultado esperado:** Deve mostrar tags HTML válidas

---

## 4. REATIVAÇÃO DO SERVIDOR

Após restaurar, você pode reativar o servidor:

### Opção 1: Com GPU e ROOT (Recomendado)

```bash
bash ./ligar_escuta_root.sh
```

Este script vai:
- Limpar cache do sistema
- Matar servidor antigo se existir
- Iniciar com modo monitor ativado
- Usar 5GHz
- Usar privilégios ROOT
- Log salvo em `/tmp/ligar_escuta.log`

### Opção 2: Com Reininicialização Completa

```bash
bash ./desligar_e_religar.sh
```

Este script vai:
- Desligar completamente
- Aguardar 3 segundos
- Religar automaticamente
- Verificar se porta 5000 está respondendo (timeout: 30s)

### Opção 3: Manual (Python direto)

```bash
sudo python3 analisador_escuta_server.py
# Depois abrir http://127.0.0.1:8090
# Usuário/senha serão exibidos no terminal
```

---

## 5. POSSÍVEIS PROBLEMAS E SOLUÇÕES

| Problema | Solução |
|----------|---------|
| **Permissão Negada** ao rodar scripts | `chmod +x *.sh` para tornar executáveis |
| **Porta 5000 em uso** | `lsof -i :5000` para ver o processo, depois `kill -9 <PID>` |
| **tcpdump não encontrado** | `sudo apt-get install tcpdump` |
| **Erro "Insufficient privileges"** | Rodar com `sudo` ou usar `ligar_escuta_root.sh` |
| **Interface HTML não abre** | Iniciar servidor primeiro com `python3 analisador_escuta_server.py` |
| **Python "ModuleNotFoundError"** | Usar apenas bibliotecas padrão (nenhuma dependência externa) |

---

## 6. BACKUP CHECKSUM PARA VERIFICAÇÃO

```
SHA256:
e6b1c49f64a3307d5bd8ed7932e59cb3fc8890794af511824ec4c665659e3dbe  analisador_escuta_interface.html
7b8ef5859acc0af82d3bdb12c65de0cd498f58e914795804ecbce4909cbf6f69  analisador_escuta_server.py
1dcd95890cb57f33dc8b469bcac733a14200e9af0acfcc2ee8c1a8c5fd09b106  desligar_e_religar.sh
a46fb081c0adcbaba5d9ec798dae03429d569dee9f43479693a4ac4debb877b4  ligar_escuta_root.sh
```

**Para verificar:**
```bash
cd backup/arquivos/
sha256sum -c << 'CHECKSUMS'
e6b1c49f64a3307d5bd8ed7932e59cb3fc8890794af511824ec4c665659e3dbe  analisador_escuta_interface.html
7b8ef5859acc0af82d3bdb12c65de0cd498f58e914795804ecbce4909cbf6f69  analisador_escuta_server.py
1dcd95890cb57f33dc8b469bcac733a14200e9af0acfcc2ee8c1a8c5fd09b106  desligar_e_religar.sh
a46fb081c0adcbaba5d9ec798dae03429d569dee9f43479693a4ac4debb877b4  ligar_escuta_root.sh
CHECKSUMS
```

---

## 7. NOTAS IMPORTANTES

- ✅ **Apenas Escuta Passiva**: O servidor NÃO transmite pacotes, apenas captura
- ✅ **Sem Dependências Externas**: Python usa apenas bibliotecas padrão
- ✅ **Validado**: Todos os arquivos foram testados e estão íntegros
- ⚠️ **Privilégios Necessários**: Alguns recursos (tcpdump, monitor mode) requerem ROOT
- ⚠️ **Paths Hardcoded**: Se restaurar em outro local, editar `ligar_escuta_root.sh`

---

**Última Validação:** 2026-12-09  
**Status:** ✅ BACKUP COMPLETO E VALIDADO
