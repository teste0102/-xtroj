from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QTableWidget, QTableWidgetItem, QGroupBox, QGridLayout,
    QSlider, QCheckBox, QHeaderView, QSpinBox, QMessageBox, QApplication
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont, QColor


class ToggleSwitch(QCheckBox):
    """Toggle switch customizado."""
    
    def __init__(self, text="", parent=None):
        super().__init__(text, parent)
        self.setStyleSheet("""
            QCheckBox {
                spacing: 8px;
            }
            QCheckBox::indicator {
                width: 40px;
                height: 20px;
            }
            QCheckBox::indicator:unchecked {
                background-color: #bdc3c7;
                border-radius: 10px;
                border: 1px solid #95a5a6;
            }
            QCheckBox::indicator:checked {
                background-color: #2ecc71;
                border-radius: 10px;
                border: 1px solid #27ae60;
            }
        """)


class TabWiFi(QWidget):
    """Tab de gestão e análise WiFi."""

    # Signals
    monitor_mode_toggled = pyqtSignal(bool)
    channel_hopping_toggled = pyqtSignal(bool)
    channel_changed = pyqtSignal(int)
    scan_requested = pyqtSignal()
    deauth_requested = pyqtSignal(str)  # BSSID
    evil_twin_requested = pyqtSignal(str)  # SSID

    def __init__(self, parent=None):
        super().__init__(parent)
        self.init_ui()

    def __del__(self):
        """Cleanup de signals."""
        try:
            self.networks_table.clicked.disconnect()
            self.toggle_monitor.toggled.disconnect()
            self.toggle_hopping.toggled.disconnect()
            self.channel_slider.valueChanged.disconnect()
        except RuntimeError:
            pass
        
    def init_ui(self):
        """Inicializa a interface."""
        layout = QVBoxLayout(self)
        layout.setSpacing(15)
        layout.setContentsMargins(20, 20, 20, 20)
        
        # Título
        title = QLabel("WiFi & Redes Sem Fio")
        title_font = QFont()
        title_font.setPointSize(14)
        title_font.setBold(True)
        title.setFont(title_font)
        layout.addWidget(title)
        
        # Grupo: Tabela de Redes WiFi
        networks_group = QGroupBox("Redes Detectadas")
        networks_layout = QVBoxLayout(networks_group)
        
        self.networks_table = QTableWidget()
        self.networks_table.setColumnCount(5)
        self.networks_table.setHorizontalHeaderLabels([
            "SSID", "BSSID", "Canal", "Força (dBm)", "Segurança"
        ])
        self.networks_table.setRowCount(0)
        self.networks_table.horizontalHeader().setStretchLastSection(True)
        self.networks_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.networks_table.setAlternatingRowColors(True)
        self.networks_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        
        self.networks_table.clicked.connect(self.on_network_selected)
        networks_layout.addWidget(self.networks_table)
        
        layout.addWidget(networks_group)
        
        # Grupo: Controles
        controls_group = QGroupBox("Controles de Captura")
        controls_layout = QGridLayout(controls_group)
        controls_layout.setSpacing(15)
        
        # Monitor Mode Toggle
        controls_layout.addWidget(QLabel("Modo Monitor:"), 0, 0)
        self.toggle_monitor = ToggleSwitch()
        self.toggle_monitor.toggled.connect(self.on_monitor_mode_toggled)
        controls_layout.addWidget(self.toggle_monitor, 0, 1)
        
        # Channel Hopping Toggle
        controls_layout.addWidget(QLabel("Channel Hopping:"), 1, 0)
        self.toggle_hopping = ToggleSwitch()
        self.toggle_hopping.toggled.connect(self.on_channel_hopping_toggled)
        controls_layout.addWidget(self.toggle_hopping, 1, 1)
        
        # Controle de Canal
        controls_layout.addWidget(QLabel("Canal (1-14):"), 2, 0)
        h_channel = QHBoxLayout()
        self.channel_slider = QSlider(Qt.Orientation.Horizontal)
        self.channel_slider.setMinimum(1)
        self.channel_slider.setMaximum(14)
        self.channel_slider.setValue(6)
        self.channel_slider.setTickPosition(QSlider.TickPosition.TicksBelow)
        self.channel_slider.setTickInterval(1)
        self.channel_slider.valueChanged.connect(self.on_channel_changed)
        h_channel.addWidget(self.channel_slider)
        
        self.channel_spinbox = QSpinBox()
        self.channel_spinbox.setMinimum(1)
        self.channel_spinbox.setMaximum(14)
        self.channel_spinbox.setValue(6)
        self.channel_spinbox.setMaximumWidth(50)
        self.channel_spinbox.valueChanged.connect(self.channel_slider.setValue)
        self.channel_slider.valueChanged.connect(self.channel_spinbox.setValue)
        h_channel.addWidget(self.channel_spinbox)
        
        controls_layout.addLayout(h_channel, 2, 1)
        
        layout.addWidget(controls_group)
        
        # Grupo: Ações
        actions_group = QGroupBox("Ações")
        actions_layout = QHBoxLayout(actions_group)
        actions_layout.setSpacing(10)
        
        # Botão Scan
        self.btn_scan = QPushButton("🔍 SCAN de Redes")
        self.btn_scan.setObjectName("btn_scan")
        self.btn_scan.setToolTip("Inicia varredura de redes WiFi disponíveis")
        self.btn_scan.clicked.connect(self.on_scan)
        actions_layout.addWidget(self.btn_scan)

        # Botão Deauth
        self.btn_deauth = QPushButton("⚡ DEAUTH")
        self.btn_deauth.setObjectName("btn_deauth")
        self.btn_deauth.setToolTip("Desconecta clientes de rede selecionada (ação perigosa)")
        self.btn_deauth.clicked.connect(self.on_deauth)
        actions_layout.addWidget(self.btn_deauth)

        # Botão Evil Twin
        self.btn_evil_twin = QPushButton("👿 EVIL TWIN")
        self.btn_evil_twin.setObjectName("btn_evil_twin")
        self.btn_evil_twin.setToolTip("Cria ponto de acesso falso (ação perigosa)")
        self.btn_evil_twin.clicked.connect(self.on_evil_twin)
        actions_layout.addWidget(self.btn_evil_twin)
        
        actions_layout.addStretch()
        
        layout.addWidget(actions_group)
        
        # Grupo: Status
        status_group = QGroupBox("Status")
        status_layout = QHBoxLayout(status_group)
        
        self.status_label = QLabel("Inativo - Pressione SCAN para começar")
        status_font = QFont()
        status_font.setPointSize(10)
        self.status_label.setFont(status_font)
        status_layout.addWidget(self.status_label)
        
        layout.addWidget(status_group)

        # Stretch
        layout.addStretch()

        # Configurar tab order (acessibilidade)
        self.setTabOrder(self.networks_table, self.toggle_monitor)
        self.setTabOrder(self.toggle_monitor, self.toggle_hopping)
        self.setTabOrder(self.toggle_hopping, self.channel_slider)
        self.setTabOrder(self.channel_slider, self.channel_spinbox)
        self.setTabOrder(self.channel_spinbox, self.btn_scan)
        self.setTabOrder(self.btn_scan, self.btn_deauth)
        self.setTabOrder(self.btn_deauth, self.btn_evil_twin)

        self.selected_network = None
    
    def on_network_selected(self):
        """Ativa quando uma rede é selecionada."""
        current_row = self.networks_table.currentRow()
        if current_row >= 0:
            self.selected_network = self.networks_table.item(current_row, 1).text()
            self.status_label.setText(f"Rede selecionada: {self.networks_table.item(current_row, 0).text()}")
    
    def on_monitor_mode_toggled(self, checked: bool):
        """Alterna modo monitor."""
        self.monitor_mode_toggled.emit(checked)
        status = "ativado" if checked else "desativado"
        self.status_label.setText(f"Modo monitor {status}")
    
    def on_channel_hopping_toggled(self, checked: bool):
        """Alterna channel hopping."""
        self.channel_hopping_toggled.emit(checked)
        self.channel_slider.setEnabled(not checked)
        self.channel_spinbox.setEnabled(not checked)
        status = "ativado" if checked else "desativado"
        self.status_label.setText(f"Channel hopping {status}")
    
    def on_channel_changed(self, channel: int):
        """Muda canal."""
        self.channel_changed.emit(channel)
    
    def on_scan(self):
        """Inicia scan de redes."""
        self.status_label.setText("Escaneando redes...")
        self.scan_requested.emit()
    
    def on_deauth(self):
        """Envia deauth packets com confirmação."""
        if not self.selected_network:
            self.status_label.setText("Selecione uma rede primeiro!")
            QMessageBox.warning(self, "Erro", "Selecione uma rede WiFi antes de enviar DEAUTH")
            return

        # Confirmação de ação perigosa
        reply = QMessageBox.warning(
            self,
            "Confirmar DEAUTH",
            f"Tem certeza que deseja desconectar clientes de {self.selected_network}?\n\nEsta é uma ação perigosa e pode ser ilegal.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )

        if reply == QMessageBox.StandardButton.Yes:
            self.status_label.setText(f"Deauth enviado para {self.selected_network}")
            self.deauth_requested.emit(self.selected_network)
        else:
            self.status_label.setText("DEAUTH cancelado pelo usuário")
    
    def on_evil_twin(self):
        """Cria Evil Twin com confirmação."""
        current_row = self.networks_table.currentRow()
        if current_row < 0:
            self.status_label.setText("Selecione uma rede primeiro!")
            QMessageBox.warning(self, "Erro", "Selecione uma rede WiFi antes de criar Evil Twin")
            return

        ssid = self.networks_table.item(current_row, 0).text()

        # Confirmação de ação perigosa
        reply = QMessageBox.warning(
            self,
            "Confirmar EVIL TWIN",
            f"Tem certeza que deseja criar um Evil Twin para '{ssid}'?\n\nEsta é uma ação perigosa, ilegal e pode prejudicar outros usuários.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )

        if reply == QMessageBox.StandardButton.Yes:
            self.status_label.setText(f"Evil Twin criado para: {ssid}")
            self.evil_twin_requested.emit(ssid)
        else:
            self.status_label.setText("Evil Twin cancelado pelo usuário")
