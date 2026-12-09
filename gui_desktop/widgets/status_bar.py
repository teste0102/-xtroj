"""
Status Bar Customizado com Contadores e Uptime.

Características:
- Labels para pacotes, bytes, protocolos, alertas, uptime
- Atualização via signals
- Separadores e estilo moderno
"""

from PyQt6.QtWidgets import QStatusBar, QLabel, QWidget, QHBoxLayout, QProgressBar
from PyQt6.QtCore import Qt, QTimer, QSize
from PyQt6.QtGui import QIcon, QFont, QColor
from datetime import timedelta, datetime


class AppStatusBar(QStatusBar):
    """
    Status bar customizado com múltiplos widgets informativos.

    Contadores:
    - Pacotes capturados
    - Bytes trafegados
    - Protocolos detectados
    - Alertas
    - Uptime

    Uso:
        status_bar = AppStatusBar()
        status_bar.atualizar_stats({
            'pacotes': 1234,
            'bytes': 567890,
            'protocolos': 5,
            'alertas': 0
        })
    """

    def __init__(self, parent=None):
        super().__init__(parent)

        # Timestamps para uptime
        self.start_time = datetime.now()

        # Cria widgets
        self.setup_widgets()

        # Timer para uptime
        self.uptime_timer = QTimer()
        self.uptime_timer.timeout.connect(self._update_uptime)
        self.uptime_timer.start(1000)  # Atualiza a cada 1s

        # Estilo
        self.setup_style()

    def setup_widgets(self):
        """Cria widgets da status bar"""

        # Pacotes
        self.pacotes_label = QLabel("Pacotes: 0")
        self.pacotes_label.setMinimumWidth(120)
        self.addWidget(self.pacotes_label)

        self.addSeparator()

        # Bytes
        self.bytes_label = QLabel("Bytes: 0 KB")
        self.bytes_label.setMinimumWidth(130)
        self.addWidget(self.bytes_label)

        self.addSeparator()

        # Protocolos
        self.protocolos_label = QLabel("Protocolos: 0")
        self.protocolos_label.setMinimumWidth(140)
        self.addWidget(self.protocolos_label)

        self.addSeparator()

        # Alertas
        self.alertas_label = QLabel("Alertas: 0")
        self.alertas_label.setMinimumWidth(100)
        self.alertas_label.setStyleSheet("color: #FF9800;")  # Orange
        self.addWidget(self.alertas_label)

        self.addSeparator()

        # Uptime
        self.uptime_label = QLabel("Uptime: 00:00:00")
        self.uptime_label.setMinimumWidth(140)
        self.addWidget(self.uptime_label)

        self.addStretch()

        # Status de conexão (LED)
        self.status_indicator = StatusIndicator()
        self.addPermanentWidget(self.status_indicator)

    def setup_style(self):
        """Configura estilo da status bar"""
        self.setStyleSheet("""
            QStatusBar {
                background-color: #F5F5F5;
                border-top: 1px solid #BDBDBD;
            }
            QStatusBar::item {
                border: none;
            }
            QLabel {
                color: #333333;
                font-size: 11px;
                padding: 2px 4px;
            }
        """)

    def atualizar_stats(self, stats_dict: dict):
        """
        Atualiza estatísticas.

        Args:
            stats_dict: Dict com keys:
                - pacotes: int
                - bytes: int
                - protocolos: int
                - alertas: int
        """

        if 'pacotes' in stats_dict:
            pacotes = stats_dict['pacotes']
            self.pacotes_label.setText(f"Pacotes: {pacotes:,}")

        if 'bytes' in stats_dict:
            bytes_val = stats_dict['bytes']
            if bytes_val < 1024:
                bytes_text = f"Bytes: {bytes_val} B"
            elif bytes_val < 1024 * 1024:
                bytes_text = f"Bytes: {bytes_val / 1024:.1f} KB"
            elif bytes_val < 1024 * 1024 * 1024:
                bytes_text = f"Bytes: {bytes_val / (1024 * 1024):.1f} MB"
            else:
                bytes_text = f"Bytes: {bytes_val / (1024 * 1024 * 1024):.1f} GB"
            self.bytes_label.setText(bytes_text)

        if 'protocolos' in stats_dict:
            protocolos = stats_dict['protocolos']
            self.protocolos_label.setText(f"Protocolos: {protocolos}")

        if 'alertas' in stats_dict:
            alertas = stats_dict['alertas']
            self.alertas_label.setText(f"Alertas: {alertas}")

            # Muda cor baseado em alertas
            if alertas > 0:
                self.alertas_label.setStyleSheet("color: #F44336; font-weight: bold;")  # Red
            elif alertas == 0:
                self.alertas_label.setStyleSheet("color: #4CAF50;")  # Green

    def _update_uptime(self):
        """Atualiza uptime a cada segundo"""
        elapsed = datetime.now() - self.start_time
        hours = elapsed.seconds // 3600
        minutes = (elapsed.seconds % 3600) // 60
        seconds = elapsed.seconds % 60

        uptime_text = f"Uptime: {hours:02d}:{minutes:02d}:{seconds:02d}"
        self.uptime_label.setText(uptime_text)

    def reset_stats(self):
        """Reseta all counters"""
        self.atualizar_stats({
            'pacotes': 0,
            'bytes': 0,
            'protocolos': 0,
            'alertas': 0
        })
        self.start_time = datetime.now()

    def set_connection_status(self, connected: bool):
        """Define status de conexão"""
        self.status_indicator.set_connected(connected)


class StatusIndicator(QWidget):
    """
    Indicador de status visual (LED + texto).
    """

    def __init__(self, parent=None):
        super().__init__(parent)
        self.connected = False
        self.setup_ui()

    def setup_ui(self):
        """Setup UI"""
        layout = QHBoxLayout(self)
        layout.setContentsMargins(4, 2, 8, 2)
        layout.setSpacing(4)

        self.led_label = QLabel("●")
        self.led_label.setStyleSheet("color: #4CAF50; font-size: 12px;")

        self.status_label = QLabel("Conectado")
        self.status_label.setStyleSheet("color: #4CAF50; font-size: 11px;")

        layout.addWidget(self.led_label)
        layout.addWidget(self.status_label)

    def set_connected(self, connected: bool):
        """Define status de conexão"""
        self.connected = connected

        if connected:
            self.led_label.setStyleSheet("color: #4CAF50; font-size: 12px;")
            self.status_label.setText("Conectado")
            self.status_label.setStyleSheet("color: #4CAF50; font-size: 11px;")
        else:
            self.led_label.setStyleSheet("color: #F44336; font-size: 12px;")
            self.status_label.setText("Desconectado")
            self.status_label.setStyleSheet("color: #F44336; font-size: 11px;")


if __name__ == "__main__":
    from PyQt6.QtWidgets import QApplication, QMainWindow, QLabel, QVBoxLayout

    app = QApplication([])

    window = QMainWindow()
    window.setWindowTitle("Status Bar Demo")

    # Main content
    central = QLabel("Main Window")
    central.setAlignment(Qt.AlignmentFlag.AlignCenter)
    window.setCentralWidget(central)

    # Status bar
    status_bar = AppStatusBar()
    window.setStatusBar(status_bar)

    # Simula atualizações
    from PyQt6.QtCore import QTimer

    counter = 0
    def update_stats():
        global counter
        counter += 1
        status_bar.atualizar_stats({
            'pacotes': counter * 100,
            'bytes': counter * 50000,
            'protocolos': (counter % 10) + 1,
            'alertas': (counter % 20) // 5
        })

    timer = QTimer()
    timer.timeout.connect(update_stats)
    timer.start(500)

    window.resize(600, 400)
    window.show()

    app.exec()
