"""
Custom widgets reutilizáveis para a aplicação
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, 
    QPushButton, QFrame, QScrollArea
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont


class StatusIndicator(QWidget):
    """
    Indicador de status com LED colorido.
    
    Estados:
    - "stopped": vermelho
    - "running": verde
    - "paused": amarelo
    - "error": vermelho piscando
    """
    
    def __init__(self, status: str = "stopped", label: str = "Status"):
        """
        Inicializa o indicador de status.
        
        Args:
            status: estado inicial (stopped, running, paused, error)
            label: texto do rótulo
        """
        super().__init__()
        self.status = status
        self.label_text = label
        self.init_ui()
    
    def init_ui(self):
        """Inicializa a interface."""
        layout = QHBoxLayout()
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        
        # LED (círculo colorido)
        self.led = QFrame()
        self.led.setFixedSize(16, 16)
        self.led.setStyleSheet("border-radius: 8px;")
        self.update_led_color()
        
        layout.addWidget(self.led)
        
        # Label
        self.label = QLabel(self.label_text)
        self.label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        
        layout.addWidget(self.label)
        layout.addStretch()
        
        self.setLayout(layout)
    
    def set_status(self, status: str):
        """
        Define o status.
        
        Args:
            status: novo status
        """
        self.status = status
        self.update_led_color()
    
    def update_led_color(self):
        """Atualiza a cor do LED baseado no status."""
        color_map = {
            "stopped": "#ff4444",      # Vermelho
            "running": "#27ae60",      # Verde
            "paused": "#ffcc00",       # Amarelo
            "error": "#ff0000",        # Vermelho intenso
        }
        
        color = color_map.get(self.status, "#666666")
        self.led.setStyleSheet(f"border-radius: 8px; background-color: {color};")


class MetricCard(QFrame):
    """
    Card para exibir uma métrica com rótulo e valor.
    
    Exemplo:
        card = MetricCard("Pacotes/s", "1.234")
    """
    
    def __init__(self, label: str, value: str = "0"):
        """
        Inicializa o card de métrica.
        
        Args:
            label: rótulo da métrica
            value: valor inicial
        """
        super().__init__()
        self.label_text = label
        self.value_text = value
        self.init_ui()
    
    def init_ui(self):
        """Inicializa a interface."""
        self.setStyleSheet(
            "QFrame { "
            "border: 1px solid #27ae60; "
            "border-radius: 8px; "
            "padding: 15px; "
            "background-color: rgba(43, 255, 136, 0.05); "
            "}"
        )
        
        layout = QVBoxLayout()
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)
        
        # Rótulo
        label = QLabel(self.label_text)
        label_font = QFont()
        label_font.setPointSize(10)
        label.setFont(label_font)
        label.setStyleSheet("color: #999;")
        
        layout.addWidget(label)
        
        # Valor
        self.value_label = QLabel(self.value_text)
        value_font = QFont()
        value_font.setPointSize(14)
        value_font.setBold(True)
        self.value_label.setFont(value_font)
        self.value_label.setStyleSheet("color: #27ae60;")
        
        layout.addWidget(self.value_label)
        
        self.setLayout(layout)
        self.setMinimumWidth(150)
        self.setMinimumHeight(100)
    
    def set_value(self, value: str):
        """
        Atualiza o valor da métrica.
        
        Args:
            value: novo valor
        """
        self.value_text = value
        self.value_label.setText(value)


class CollapsiblePanel(QWidget):
    """
    Painel colapsável para agrupar conteúdo.
    
    Exemplo:
        panel = CollapsiblePanel("Título")
        panel.set_content(QLabel("Conteúdo aqui"))
    """
    
    toggled = pyqtSignal(bool)
    
    def __init__(self, title: str, collapsed: bool = False):
        """
        Inicializa o painel colapsável.
        
        Args:
            title: título do painel
            collapsed: se inicia colapsado
        """
        super().__init__()
        self.title_text = title
        self.is_collapsed = collapsed
        self.content_widget = None
        self.init_ui()
    
    def init_ui(self):
        """Inicializa a interface."""
        layout = QVBoxLayout()
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        
        # Header (botão de toggle)
        header_layout = QHBoxLayout()
        header_layout.setContentsMargins(10, 10, 10, 10)
        
        # Seta/ícone
        self.toggle_btn = QPushButton()
        self.toggle_btn.setMaximumWidth(30)
        self.toggle_btn.setMaximumHeight(30)
        self.toggle_btn.setText("▼" if not self.is_collapsed else "▶")
        self.toggle_btn.setStyleSheet(
            "QPushButton { "
            "border: none; "
            "background-color: transparent; "
            "color: #27ae60; "
            "font-size: 12px; "
            "}"
        )
        self.toggle_btn.clicked.connect(self.toggle)
        
        header_layout.addWidget(self.toggle_btn)
        
        # Título
        title_label = QLabel(self.title_text)
        title_font = QFont()
        title_font.setPointSize(11)
        title_font.setBold(True)
        title_label.setFont(title_font)
        
        header_layout.addWidget(title_label)
        header_layout.addStretch()
        
        header_frame = QFrame()
        header_frame.setStyleSheet(
            "QFrame { "
            "border-bottom: 1px solid #27ae60; "
            "}"
        )
        header_frame.setLayout(header_layout)
        
        layout.addWidget(header_frame)
        
        # Content area
        self.content_scroll = QScrollArea()
        self.content_scroll.setWidgetResizable(True)
        self.content_scroll.setStyleSheet(
            "QScrollArea { border: none; background-color: transparent; }"
        )
        
        # Container
        self.container = QWidget()
        self.container_layout = QVBoxLayout()
        self.container_layout.setContentsMargins(10, 10, 10, 10)
        self.container.setLayout(self.container_layout)
        
        self.content_scroll.setWidget(self.container)
        
        if self.is_collapsed:
            self.content_scroll.hide()
        
        layout.addWidget(self.content_scroll)
        
        self.setLayout(layout)
    
    def set_content(self, widget: QWidget):
        """
        Define o conteúdo do painel.
        
        Args:
            widget: widget a ser adicionado
        """
        self.content_widget = widget
        self.container_layout.addWidget(widget)
    
    def toggle(self):
        """Alterna entre colapsado e expandido."""
        self.is_collapsed = not self.is_collapsed
        
        if self.is_collapsed:
            self.content_scroll.hide()
            self.toggle_btn.setText("▶")
        else:
            self.content_scroll.show()
            self.toggle_btn.setText("▼")
        
        self.toggled.emit(not self.is_collapsed)


class AppStatusBar(QFrame):
    """
    Status bar customizado com múltiplas métricas.
    """
    
    def __init__(self):
        """Inicializa a status bar."""
        super().__init__()
        self.init_ui()
    
    def init_ui(self):
        """Inicializa a interface."""
        self.setStyleSheet(
            "QFrame { "
            "border-top: 1px solid #27ae60; "
            "background-color: #0a0e14; "
            "padding: 8px; "
            "}"
        )
        
        layout = QHBoxLayout()
        layout.setContentsMargins(10, 5, 10, 5)
        layout.setSpacing(20)
        
        # Status indicador
        self.status_indicator = StatusIndicator("running", "Status")
        layout.addWidget(self.status_indicator)
        
        # Separador
        sep = QFrame()
        sep.setStyleSheet("border-left: 1px solid #27ae60;")
        sep.setMaximumWidth(1)
        layout.addWidget(sep)
        
        # Métrica de pacotes
        self.packets_label = QLabel("Pacotes: 0")
        self.packets_label.setStyleSheet("color: #e0e0e0; font-size: 11px;")
        layout.addWidget(self.packets_label)
        
        # Métrica de bytes
        self.bytes_label = QLabel("Bytes: 0")
        self.bytes_label.setStyleSheet("color: #e0e0e0; font-size: 11px;")
        layout.addWidget(self.bytes_label)
        
        # Uptime
        self.uptime_label = QLabel("Uptime: 00:00:00")
        self.uptime_label.setStyleSheet("color: #e0e0e0; font-size: 11px;")
        layout.addWidget(self.uptime_label)
        
        layout.addStretch()
        
        self.setLayout(layout)
    
    def update_status(self, status: str):
        """Atualiza o status."""
        self.status_indicator.set_status(status)
    
    def update_packets(self, count: int):
        """Atualiza o contador de pacotes."""
        self.packets_label.setText(f"Pacotes: {count:,}")
    
    def update_bytes(self, count: int):
        """Atualiza o contador de bytes."""
        self.bytes_label.setText(f"Bytes: {count:,}")
    
    def update_uptime(self, uptime_str: str):
        """Atualiza o uptime."""
        self.uptime_label.setText(f"Uptime: {uptime_str}")
