# Componentes Complexos de PyQt6

## Visão Geral

Este módulo contém componentes reutilizáveis e otimizados para PyQt6, projetados para a aplicação de análise de tráfego de rede.

## Componentes

### 1. **VirtualTableWidget** (`virtual_table.py`)

Tabela com virtual scrolling otimizada para grande volume de dados (50k+).

**Características:**
- Renderiza apenas itens visíveis (performance critical)
- Scroll suave sem lag
- Busca + filtro em tempo real
- Context menu (copiar, exportar JSON/CSV/TXT, deletar)
- Double-click para expandir detalhes
- Suporta ordenação por coluna

**Uso:**
```python
table = VirtualTableWidget()
table.set_columns(['Nº', 'Protocolo', 'Src', 'Dst', 'Info'])
table.add_row(['1', 'TCP', '192.168.1.1', '8.8.8.8', 'HTTP GET /'])
table.apply_filter('TCP')  # Filtra
table.sort_by_column(1)  # Ordena por protocolo
table.row_double_clicked.connect(on_detail)
```

**Signals:**
- `row_double_clicked(int, dict)` - Linha selecionada
- `row_deleted(int)` - Linha deletada
- `rows_exported(str, int)` - Exportação completada

---

### 2. **GraphicsPanel** (`graphics_panel.py`)

Painel com 3 gráficos simultâneos usando Matplotlib integrado.

**Características:**
- Bar chart: Top 10 protocolos
- Pie chart: Top 10 IPs
- Line chart: Taxa pacotes/seg (realtime)
- Auto-atualizar a cada 500ms
- Dark theme compatible
- Responsivo

**Uso:**
```python
panel = GraphicsPanel(dark_mode=True)
panel.update_protocols({'TCP': 150, 'UDP': 200})
panel.update_ips({'192.168.1.1': 100, '8.8.8.8': 150})
panel.start_auto_update()

# Simular taxa em tempo real
timer = QTimer()
timer.timeout.connect(lambda: panel.add_packet_rate(1234))
timer.start(500)
```

**Methods:**
- `update_protocols(dict)` - Atualiza top protocolos
- `update_ips(dict)` - Atualiza top IPs
- `add_packet_rate(float)` - Adiciona taxa de pacotes
- `start_auto_update()` - Inicia atualização automática
- `stop_auto_update()` - Para atualização
- `set_dark_mode(bool)` - Alterna tema

---

### 3. **AppStatusBar** (`status_bar.py`)

Barra de status customizada com contadores e uptime.

**Componentes:**
- Pacotes: contador de pacotes capturados
- Bytes: tráfego total (auto-conversão KB/MB/GB)
- Protocolos: protocolos detectados
- Alertas: contador com alerta visual (vermelho)
- Uptime: tempo desde início (atualiza a cada 1s)
- Status indicator: LED de conexão

**Uso:**
```python
status_bar = AppStatusBar()
window.setStatusBar(status_bar)

status_bar.atualizar_stats({
    'pacotes': 1234,
    'bytes': 567890,
    'protocolos': 5,
    'alertas': 0
})

status_bar.set_connection_status(True)  # Verde
status_bar.reset_stats()  # Zera contadores
```

---

### 4. **KPI Cards & Panel** (`kpi.py`)

Cards métricos para exibição de KPIs principais.

#### **KPICard** (individual)
```python
card = KPICard("1.234", "Pacotes/seg", trend="+12%", color="#2196F3")
# Exibe:
#   1.234
#   +12%
#   Pacotes/seg
```

#### **KPIPanel** (múltiplos cards)
```python
panel = KPIPanel(dark_mode=True)
panel.add_kpi("Pacotes/s", "1.234", trend="+12%", color="#2196F3")
panel.add_kpi("Bytes/s", "56.7 MB", trend="+8%", color="#4CAF50")
panel.update_kpi("Pacotes/s", "2.345", trend="+5%")
```

#### **CompactKPIPanel** (linha única)
```python
panel = CompactKPIPanel()
panel.add_kpi("Online", "1")
panel.add_kpi("Taxa", "1.2K pps")
panel.update_kpi("Taxa", "2.5K pps")
```

---

### 5. **PacketDetailsDialog** (`packet_details.py`)

Dialog modal para visualizar detalhes completos de pacote.

**Tabs:**
- **L2 (Link):** MAC addresses, Ethernet type
- **L3 (Network):** IP origin/destination, TTL, etc
- **L4 (Transport):** Portas, TCP flags, UDP info
- **L7 (Application):** Protocolo de aplicação, payload
- **Raw Hex:** Hex dump do pacote

**Uso:**
```python
packet_data = {
    'src_mac': '00:11:22:33:44:55',
    'dst_ip': '8.8.8.8',
    'protocol': 'TCP',
    'src_port': 54321,
    # ... mais campos
}

dialog = PacketDetailsDialog(packet_data, parent=window)
dialog.exec()  # Modal
```

---

### 6. **Custom Widgets** (`custom_widgets.py`)

#### **LEDIndicator**
Indicador visual piscante (verde=parado, vermelho=ao-vivo).
```python
led = LEDIndicator(state=False)  # Piscando (ao-vivo)
led.set_state(True)  # Fixo (parado)
```

#### **ModernButton**
Botão estilo moderno com cores customizáveis.
```python
btn = ModernButton("Clique aqui")
btn.set_color("#FF5722")  # Orange
btn.clicked.connect(callback)
```

#### **RoundedLabel**
Label com bordas arredondadas e fundo colorido.
```python
label = RoundedLabel("Status: OK")
label.set_colors(QColor(76, 175, 80), QColor(255, 255, 255))
```

#### **FilterInput**
Input com validator BPF e validação visual.
```python
filter_input = FilterInput()
filter_input.filter_changed.connect(on_filter_change)
# Valida: tcp port 80, udp host 192.168.1.1, etc
```

#### **StatCard**
Card simples para exibir uma estatística.
```python
card = StatCard("Total Pacotes", "12.345")
card.update_value("15.000", "pps")
```

---

## Integração

### Exemplo Completo

```python
from PyQt6.QtWidgets import QMainWindow, QWidget, QVBoxLayout
from gui_desktop.widgets import (
    VirtualTableWidget, GraphicsPanel, AppStatusBar,
    KPIPanel, FilterInput
)

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        
        # Setup widgets
        self.table = VirtualTableWidget()
        self.graphics = GraphicsPanel()
        self.kpi_panel = KPIPanel()
        
        # Layout
        central = QWidget()
        layout = QVBoxLayout(central)
        layout.addWidget(self.table)
        layout.addWidget(self.graphics)
        layout.addWidget(self.kpi_panel)
        self.setCentralWidget(central)
        
        # Status bar
        status_bar = AppStatusBar()
        self.setStatusBar(status_bar)
        
        # Conecta signals
        self.table.row_double_clicked.connect(self.on_packet_selected)
        self.graphics.update_requested.connect(self.on_update_graphics)
```

---

## Performance

### Virtual Table
- **Renderização:** Lazy load - renderiza apenas itens visíveis
- **Capacidade:** 50k+ linhas sem lag
- **Scroll:** Suave (60+ FPS)
- **Busca:** Tempo real O(n)

### Graphics Panel
- **Atualização:** 500ms (configurável)
- **Matplotlib:** Integrado sem popup
- **Cores:** Gradiente automático
- **Responsividade:** Redimensionável

### Status Bar
- **Uptime:** Atualização a cada 1s
- **Formato:** Auto-conversão bytes (KB/MB/GB)
- **Estilo:** Customizável via CSS

---

## Dark Mode

Todos os componentes suportam tema dark/light:

```python
panel = GraphicsPanel(dark_mode=True)
panel.set_dark_mode(False)  # Switch para light

kpi = KPIPanel(dark_mode=True)
kpi.set_dark_mode(False)
```

---

## Demo

Para testar todos os componentes:

```bash
cd gui_desktop/widgets
python demo.py
```

---

## Dependências

```
PyQt6>=6.6.0
matplotlib>=3.8.0
```

---

## Próximas Fases

Componentes ainda a implementar:
- [ ] Tab Escuta (seletor interface, BPF)
- [ ] Tab Análise (integração com tabela virtual)
- [ ] Tab WiFi (lista redes, modo monitor)
- [ ] Tab GPU Cracking (progresso, stats)
- [ ] Dashboard Builder (drag-drop)
- [ ] Login Window
- [ ] Main Application (integração)

---

## Autor

Claude Haiku 4.5 - Componentes para GUI Desktop PyQt6

