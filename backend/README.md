# Backend Python - IPC Layer + Analysis + Workers

Backend refatorado removendo HTTP server e implementando PyQt6 signals/slots para comunicação com GUI.

## Arquitetura

```
┌─────────────────────────────────────┐
│   GUI PyQt6 (gui_desktop/)          │
│                                     │
│  - Connect to backend.signals.*     │
│  - Call backend.fazer_login()       │
│  - Call backend.iniciar_escuta()    │
│  - etc                              │
└──────────────┬──────────────────────┘
               │ PyQt6 Signals/Slots
               ↓ (IPC Layer)
┌──────────────────────────────────────────────────────────┐
│   BackendCore (backend/core.py)                          │
│                                                          │
│  - fazer_login(usuario, senha)                           │
│  - iniciar_escuta(interface, filtro, hop)               │
│  - parar_escuta()                                        │
│  - analisar_pcap(arquivo)                               │
│  - iniciar_cracking(pcap, wordlist)                     │
│  - obter_pacotes(offset, limite)                        │
│  - obter_status()                                        │
└────────┬─────────────────────────────┬──────────────────┘
         │                             │
         ↓ (Workers em threads)        ↓ (Lógica análise)
┌────────────────────────┐  ┌──────────────────────────────┐
│  WorkerPool            │  │  Analisador (backend/)       │
│                        │  │  GerenciadorCaptura          │
│  - CaptureWorker       │  │  Decodificador               │
│  - AnalysisWorker      │  │  Detector                    │
│  - CrackingWorker      │  │  Autenticacao                │
└────────────────────────┘  │  ParallelWordlistCracker     │
                            └──────────────────────────────┘
```

## Estrutura de Arquivos

### Core Files

```
backend/
├── __init__.py                 # Package exports
├── analisador_core.py          # Backend refatorado (sem HTTP)
├── ipc_layer.py               # Signals/Slots para GUI
├── workers.py                 # Worker threads (não-bloqueantes)
├── core.py                    # BackendCore (integração tudo)
├── EXEMPLO_USO_GUI.py         # Exemplo de uso pela GUI
└── README.md                  # Este arquivo
```

## Componentes

### 1. BackendSignals (ipc_layer.py)

Signals emitidos pelo backend para a GUI:

```python
signals = BackendSignals()

# Autenticação
signals.autenticacao_resultado(sucesso: bool, mensagem: str)

# Captura
signals.captura_iniciada(dados: dict)
signals.captura_parada(motivo: str)
signals.pacotes_recebidos(pacotes: list)
signals.status_atualizado(dados: dict)
signals.interface_listada(interfaces: list)

# Análise
signals.analise_concluida(dados: dict)

# GPU Cracking
signals.cracking_progresso(dados: dict)  # {pct, eta, estado}
signals.cracking_concluido(dados: dict)  # {sucesso, senha, tempo}

# Alertas/Erros
signals.alerta(nivel: str, mensagem: str)
signals.erro(mensagem: str)
signals.log_atualizado(categoria: str, mensagem: str)
```

### 2. BackendCore (core.py)

Interface principal que a GUI usa:

```python
backend = BackendCore(pasta_base=None, verbose=False)

# Autenticação
backend.fazer_login(usuario, senha)
backend.definir_autenticacao(usuario, senha)

# Captura
backend.iniciar_escuta(interface="any", filtro="", hop=False)
backend.parar_escuta()
backend.listar_interfaces()

# Análise
backend.analisar_pcap(caminho_arquivo)

# GPU Cracking
backend.iniciar_cracking(pcap_arquivo, wordlist_arquivo)
backend.parar_cracking()

# Consultas (síncronas)
pacotes = backend.obter_pacotes(offset=0, limite=100)
status = backend.obter_status()

# Limpeza
backend.encerrar()
```

### 3. Workers (workers.py)

Executam operações pesadas em threads separadas:

- **CaptureWorker**: Captura passiva (não bloqueia GUI)
- **AnalysisWorker**: Análise de pacotes em background
- **CrackingWorker**: GPU cracking com hashcat/aircrack

Cada worker emite signals de progresso/conclusão.

### 4. analisador_core.py

Código refatorado do `analisador_escuta_server.py`:

**Mantido intacto:**
- GerenciadorCaptura
- Decodificador
- Analisador
- Detector
- ParallelWordlistCracker
- Autenticacao
- FiltroExibicao
- Estatisticas
- LeitorPcap
- Todas as funções de análise

**Removido:**
- Classe App (HTTP server)
- Classe Handler (HTTP routing)
- Imports de BaseHTTPRequestHandler, ThreadingHTTPServer
- Função main()
- if __name__ == "__main__"

## Uso pela GUI

### 1. Inicializar Backend

```python
from backend import BackendCore

backend = BackendCore(verbose=False)
```

### 2. Conectar Signals

```python
# Autenticação
backend.signals.autenticacao_resultado.connect(gui.on_login_result)

# Captura
backend.signals.captura_iniciada.connect(gui.on_capture_started)
backend.signals.captura_parada.connect(gui.on_capture_stopped)
backend.signals.status_atualizado.connect(gui.on_status_updated)
backend.signals.pacotes_recebidos.connect(gui.on_packets_received)

# Cracking
backend.signals.cracking_progresso.connect(gui.on_cracking_progress)
backend.signals.cracking_concluido.connect(gui.on_cracking_done)

# Erros
backend.signals.erro.connect(gui.on_error)
backend.signals.alerta.connect(gui.on_alert)
```

### 3. Chamar Slots (GUI → Backend)

```python
# Login
backend.fazer_login("admin", "senha123")

# Captura
backend.iniciar_escuta(interface="eth0", filtro="tcp port 80")
backend.parar_escuta()

# Análise
backend.analisar_pcap("captura.pcap")

# Cracking
backend.iniciar_cracking("captura.pcapng", "wordlist.txt")

# Status
status = backend.obter_status()
pacotes = backend.obter_pacotes(offset=0, limite=50)
```

### 4. Cleanup

```python
# Ao fechar a GUI
backend.encerrar()
```

## Signal Flow (Exemplo: Login)

```
GUI: usuario clica "Login"
  ↓
GUI: backend.fazer_login("admin", "senha123")  # pyqtSlot
  ↓
BackendCore: autentica com Autenticacao.login()
  ↓
BackendCore: emite signals.autenticacao_resultado(True, "Bem-vindo")
  ↓
GUI: recebe signal e atualiza UI
```

## Signal Flow (Exemplo: Captura)

```
GUI: usuario clica "Iniciar Captura"
  ↓
GUI: backend.iniciar_escuta("eth0", "tcp port 80")  # pyqtSlot
  ↓
BackendCore: cria CaptureWorker em thread separada
  ↓
CaptureWorker.run(): executa GerenciadorCaptura.iniciar()
  ↓
CaptureWorker emite: captura_iniciada(dados)
  ↓
GUI: atualiza UI (habilita "Parar", etc)
  ↓
CaptureWorker (loop): monitora novos pacotes
  ↓
CaptureWorker emite: status_atualizado() a cada 500ms
  ↓
GUI: atualiza barra de progresso, tabela, etc
  ↓
Usuário clica "Parar"
  ↓
GUI: backend.parar_escuta()  # pyqtSlot
  ↓
BackendCore: GerenciadorCaptura.parar()
  ↓
CaptureWorker emite: captura_parada(motivo)
  ↓
GUI: atualiza UI (desabilita "Parar", etc)
```

## Dependências Novo

```
pyqt6==6.6.0              # GUI framework
```

**Sem dependências externas para o backend** (Python stdlib + codigo existente)

## Próximos Passos

A integração com GUI PyQt6 (Agente C) fará:

1. **GUI Layer** (`gui_desktop/`):
   - LoginWindow
   - MainWindow com tabs
   - Widgets customizados
   - Temas dark/light

2. **Integração**:
   - Conectar signals BackendCore → GUI
   - Chamar slots BackendCore ← GUI
   - Exibir dados em tempo real

3. **Testing**:
   - Validar signals/slots
   - Performance (sem lag na GUI)
   - Memory leaks

## Troubleshooting

### "Não autenticado. Faça login primeiro."
- Certifique que `fazer_login()` foi chamado e retornou sucesso

### "Captura já em andamento"
- Chame `parar_escuta()` antes de iniciar nova captura

### GUI congela durante captura
- Verificar se workers estão sendo usados (não bloqueios síncronos)
- Validar signal connections (usar `@pyqtSlot()` decorators)

### Signals não chegam na GUI
- Certifique que `signals` foram conectados ANTES de chamar métodos
- Verificar que callbacks têm `@pyqtSlot()` decorators
- Checar logs: `backend.logger`

## Logging

```python
backend.logger.debug("mensagem debug")
backend.logger.info("mensagem info")
backend.logger.warning("mensagem aviso")
backend.logger.error("mensagem erro")
```

Logs salvos em: `~/Área de trabalho/ESCUTA_logs_backend/`

## Notas Importantes

1. **Thread Safety**: Todos os signals e slots são thread-safe (PyQt6 handles)
2. **Non-blocking**: Workers rodam em threads, GUI nunca fica bloqueada
3. **IPC**: Sem HTTP, sem JSON, apenas Python objects via signals
4. **Reutilização**: 100% do código de análise é reutilizado
5. **Expandibilidade**: Fácil adicionar novos workers/signals

## Documentação

- `analisador_core.py`: Documentação das classes de análise
- `ipc_layer.py`: Documentação de signals/slots
- `workers.py`: Documentação de workers
- `core.py`: Documentação de BackendCore
- `EXEMPLO_USO_GUI.py`: Exemplo completo de uso
