# Integração de Autenticação Root

## Visão Geral

O módulo `root_auth.py` fornece um gerenciador seguro para lidar com execução de comandos que requerem privilégios root (sudo).

## Componentes

### 1. Backend (`backend/root_auth.py`)
- **RootAuthManager**: Classe para gerenciar senhas root criptografadas
- Armazena em: `~/.analisador/root_pass` (permissões 600)
- Encriptação: Fernet (cryptography) com derivação de hardware

### 2. UI (`gui_desktop/tabs/tab_config.py`)
- Painel "Autenticação Root" na aba Configurações
- Campo de entrada de senha
- Botões: Salvar, Testar Conexão, Deletar
- Status label com indicador visual

### 3. Integração (`gui_desktop/main_window.py`)
- Carrega senha ao iniciar (silent, sem erro se não existir)
- Atualiza em tempo real quando alterada
- Atributo `self.root_password` disponível para uso

## Como Usar em Comandos Existentes

### Exemplo 1: tcpdump com sudo

```python
# Em backend/core.py ou workers.py
from backend.root_auth import RootAuthManager

root_auth = RootAuthManager()
senha = root_auth.carregar_senha()

if senha:
    # Executar tcpdump com sudo
    sucesso, output = root_auth.executar_com_sudo(
        ["tcpdump", "-i", "eth0", "-w", "capture.pcap"]
    )
    if sucesso:
        print(f"Captura iniciada: {output}")
    else:
        print(f"Erro: {output}")
```

### Exemplo 2: Integração em GerenciadorCaptura

```python
# Em GerenciadorCaptura.__init__()
from backend.root_auth import RootAuthManager

self.root_auth = RootAuthManager()
self.root_password = self.root_auth.carregar_senha()

# Em _get_sudo_prefix()
def _get_sudo_prefix(self):
    if self.root_password:
        # Se temos senha salva, usar sudo -S (stdin)
        return ["sudo", "-S"]
    else:
        # Fallback para sudo -n (non-interactive)
        return ["sudo", "-n"] if shutil.which("sudo") else []
```

### Exemplo 3: WiFi/aircrack

```python
# Usar senha root em operações WiFi
def aircrack_attack(self, wordlist, pcap_file):
    if self.root_password:
        sucesso, output = root_auth.executar_com_sudo([
            "aircrack-ng", "-w", wordlist, pcap_file
        ])
        return sucesso, output
```

## Integração com IPC Layer

Adicionar signal para notificações:

```python
# Em gui_desktop/main_window.py
class MainWindow:
    root_password_changed = pyqtSignal(str)  # Emitir quando senha mudar
    
    def on_root_password_changed(self, senha):
        self.root_password = senha
        # Propagar para workers que usam sudo
        self.backend_core.set_root_password(senha)
```

## Segurança

### Proteções Implementadas

1. **Criptografia Fernet**
   - Cifra simétrica (AES-128)
   - IV único por mensagem
   - Autenticação HMAC

2. **Derivação de Chave**
   - PBKDF2 com SHA256
   - 100.000 iterações
   - Hardware ID (MAC + username)
   - Salt: "analisador_root_auth_v1"

3. **Permissões de Arquivo**
   - `~/.analisador/root_pass`: 600 (rw-------)
   - `~/.analisador/root_key`: 600 (rw-------)

4. **Senha em Memória**
   - Carregada sob demanda
   - Não persiste em variáveis globais
   - Passada via stdin para sudo

### Fallback sem Cryptography

Se `cryptography` não estiver instalado:
- Senha é salva em texto plano com permissões 600
- Funcionalidade reduzida, mas operacional
- Warning nos logs

## Instalação de Dependências

```bash
# Instalar cryptography para encriptação
pip install cryptography

# Verificar se sudo está configurado para trabalhar com -S
sudo -h | grep -i "stdin"  # Deve mostrar -S flag
```

## Testando

```bash
# Testar autenticação
cd /path/to/projeto_final
python3 << 'ENDTEST'
from backend.root_auth import RootAuthManager

root_auth = RootAuthManager()
root_auth.salvar_senha("sua_senha")
sucesso, msg = root_auth.testar_conexao()
print(f"Teste: {msg}")
ENDTEST
```

## Troubleshooting

### Erro: "sudo: a password is required"
- Verificar que sudo aceita stdin: `sudo -S echo test`
- Talvez requer configuração no sudoers

### Erro: "cryptography não instalado"
- Instalar: `pip install cryptography`
- Ou use fallback em texto plano (menos seguro)

### Arquivo de senha não encontrado
- Primeira execução cria automaticamente em `~/.analisador/root_pass`
- Verificar permissões: `ls -la ~/.analisador/`

## Próximos Passos

1. Integrar `root_auth.executar_com_sudo()` nos workers
2. Adicionar fallback para pkexec se sudo falhar
3. Implementar timeout maior para comandos de longa duração
4. Adicionar cache de sessão sudo (sudo -v)
