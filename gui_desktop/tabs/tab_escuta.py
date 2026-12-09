from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QComboBox, QGroupBox, QGridLayout
)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QFont, QColor
from PyQt6.QtCore import QSize
from PyQt6.QtWidgets import QFrame


class StatusLED(QFrame):
    """LED indicador de status com animação de pulso."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(QSize(20, 20))
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.is_live = False
        self.blink_state = False

        # Timer para animação de pulso
        self.blink_timer = QTimer()
        self.blink_timer.timeout.connect(self.toggle_blink)

    def __del__(self):
        """Cleanup do timer."""
        try:
            if self.blink_timer:
                self.blink_timer.stop()
                self.blink_timer.timeout.disconnect()
        except RuntimeError:
            # Widget pode ter sido deletado já
            pass
        
    def set_live(self, live: bool):
        """Ativa/desativa o LED."""
        self.is_live = live
        if live:
            self.blink_timer.start(500)  # Pulsa a cada 500ms
        else:
            self.blink_timer.stop()
            self.blink_state = False
            self.update()
    
    def toggle_blink(self):
        """Alterna estado de blink."""
        self.blink_state = not self.blink_state
        self.update()
    
    def paintEvent(self, event):
        """Desenha o LED."""
        from PyQt6.QtGui import QPainter, QBrush
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        # Cor baseada em estado
        if self.is_live:
            color = QColor(0, 255, 0) if self.blink_state else QColor(0, 150, 0)
        else:
            color = QColor(100, 100, 100)

        # Preenche círculo corretamente com brush
        painter.setBrush(QBrush(color))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(2, 2, 16, 16)


class TabEscuta(QWidget):
    """Tab de captura de pacotes com filtros BPF."""

    # Signals para comunicação com backend
    capture_started = pyqtSignal(str, str)  # interface, bpf_filter
    capture_stopped = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.init_ui()

    def __del__(self):
        """Cleanup de signals e timers."""
        try:
            self.btn_start.clicked.disconnect()
            self.btn_stop.clicked.disconnect()
            if hasattr(self, 'led_status') and self.led_status:
                if self.led_status.blink_timer:
                    self.led_status.blink_timer.stop()
        except RuntimeError:
            pass
        
    def init_ui(self):
        """Inicializa a interface."""
        layout = QVBoxLayout(self)
        layout.setSpacing(15)
        layout.setContentsMargins(20, 20, 20, 20)
        
        # Título
        title = QLabel("Captura de Pacotes")
        title_font = QFont()
        title_font.setPointSize(14)
        title_font.setBold(True)
        title.setFont(title_font)
        layout.addWidget(title)
        
        # Grupo: Configurações de captura
        config_group = QGroupBox("Configurações")
        config_layout = QGridLayout(config_group)
        config_layout.setSpacing(10)
        
        # Seletor de interface
        config_layout.addWidget(QLabel("Interface de Rede:"), 0, 0)
        self.interface_combo = QComboBox()
        self.interface_combo.addItems([
            "eth0", "wlan0", "wlan1", "docker0", "lo",
            "virbr0", "tun0", "tap0"
        ])
        config_layout.addWidget(self.interface_combo, 0, 1)
        
        # Filtro BPF
        config_layout.addWidget(QLabel("Filtro BPF:"), 1, 0)
        self.bpf_filter = QLineEdit()
        self.bpf_filter.setPlaceholderText("Ex: tcp port 80 or udp port 53")
        self.bpf_filter.setText("")
        config_layout.addWidget(self.bpf_filter, 1, 1)
        
        layout.addWidget(config_group)
        
        # Grupo: Controles
        control_group = QGroupBox("Controles")
        control_layout = QHBoxLayout(control_group)
        control_layout.setSpacing(10)
        
        # Botão Iniciar (verde)
        self.btn_start = QPushButton("▶ INICIAR CAPTURA")
        self.btn_start.setStyleSheet("""
            QPushButton {
                background-color: #2ecc71;
                color: white;
                font-weight: bold;
                padding: 10px;
                border-radius: 5px;
                border: none;
            }
            QPushButton:hover {
                background-color: #27ae60;
            }
            QPushButton:pressed {
                background-color: #229954;
            }
        """)
        self.btn_start.clicked.connect(self.on_start_capture)
        control_layout.addWidget(self.btn_start)
        
        # Botão Parar (vermelho)
        self.btn_stop = QPushButton("⏹ PARAR CAPTURA")
        self.btn_stop.setStyleSheet("""
            QPushButton {
                background-color: #e74c3c;
                color: white;
                font-weight: bold;
                padding: 10px;
                border-radius: 5px;
                border: none;
            }
            QPushButton:hover {
                background-color: #c0392b;
            }
            QPushButton:pressed {
                background-color: #a93226;
            }
        """)
        self.btn_stop.clicked.connect(self.on_stop_capture)
        self.btn_stop.setEnabled(False)
        control_layout.addWidget(self.btn_stop)
        
        layout.addWidget(control_group)
        
        # Grupo: Status
        status_group = QGroupBox("Status")
        status_layout = QGridLayout(status_group)
        status_layout.setSpacing(10)
        
        # LED status
        status_layout.addWidget(QLabel("Estado:"), 0, 0)
        status_h_layout = QHBoxLayout()
        self.led_status = StatusLED()
        status_h_layout.addWidget(self.led_status)
        self.status_label = QLabel("Parado")
        status_font = QFont()
        status_font.setPointSize(11)
        status_font.setBold(True)
        self.status_label.setFont(status_font)
        status_h_layout.addWidget(self.status_label)
        status_h_layout.addStretch()
        status_layout.addLayout(status_h_layout, 0, 1)
        
        # Métricas
        status_layout.addWidget(QLabel("Pacotes/seg:"), 1, 0)
        self.packets_per_sec = QLabel("0")
        self.packets_per_sec.setFont(status_font)
        status_layout.addWidget(self.packets_per_sec, 1, 1)
        
        status_layout.addWidget(QLabel("Bytes/seg:"), 2, 0)
        self.bytes_per_sec = QLabel("0 B/s")
        self.bytes_per_sec.setFont(status_font)
        status_layout.addWidget(self.bytes_per_sec, 2, 1)
        
        status_layout.addWidget(QLabel("Total de pacotes:"), 3, 0)
        self.total_packets = QLabel("0")
        self.total_packets.setFont(status_font)
        status_layout.addWidget(self.total_packets, 3, 1)
        
        layout.addWidget(status_group)
        
        # Stretch para preencher espaço vazio
        layout.addStretch()
    
    def on_start_capture(self):
        """Inicia a captura."""
        interface = self.interface_combo.currentText()
        bpf_filter = self.bpf_filter.text()
        
        # Atualiza UI
        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self.interface_combo.setEnabled(False)
        self.bpf_filter.setEnabled(False)
        
        # Atualiza status
        self.led_status.set_live(True)
        self.status_label.setText("Ao vivo - Capturando...")
        self.status_label.setStyleSheet("color: #2ecc71;")
        
        # Emite signal
        self.capture_started.emit(interface, bpf_filter)
    
    def on_stop_capture(self):
        """Para a captura."""
        # Atualiza UI
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.interface_combo.setEnabled(True)
        self.bpf_filter.setEnabled(True)
        
        # Atualiza status
        self.led_status.set_live(False)
        self.status_label.setText("Parado")
        self.status_label.setStyleSheet("color: #e74c3c;")
        
        # Emite signal
        self.capture_stopped.emit()
    
    def update_metrics(self, packets_sec: int, bytes_sec: int, total: int):
        """Atualiza métricas em tempo real."""
        self.packets_per_sec.setText(str(packets_sec))
        
        # Formata bytes
        if bytes_sec < 1024:
            bytes_str = f"{bytes_sec} B/s"
        elif bytes_sec < 1024 * 1024:
            bytes_str = f"{bytes_sec / 1024:.2f} KB/s"
        else:
            bytes_str = f"{bytes_sec / (1024 * 1024):.2f} MB/s"
        
        self.bytes_per_sec.setText(bytes_str)
        self.total_packets.setText(str(total))
