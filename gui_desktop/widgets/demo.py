"""
Demo - Showcase de todos os componentes complexos de PyQt6

Demonstra:
- VirtualTableWidget com 1000+ linhas
- GraphicsPanel com 3 gráficos
- AppStatusBar com contadores
- KPIPanel com múltiplos cards
- PacketDetailsDialog
"""

import sys
import random
from datetime import datetime
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QTabWidget, QPushButton, QLineEdit, QLabel, QMessageBox
)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal

# Importa componentes
from custom_widgets import LEDIndicator, ModernButton, RoundedLabel, FilterInput
from virtual_table import VirtualTableWidget
from graphics_panel import GraphicsPanel
from status_bar import AppStatusBar
from kpi import KPIPanel, CompactKPIPanel
from packet_details import PacketDetailsDialog, QuickPacketViewer


class DemoApp(QMainWindow):
    """Aplicação demo mostrando todos os componentes"""

    def __init__(self):
        super().__init__()

        self.setWindowTitle("PyQt6 Complex Widgets Demo")
        self.resize(1600, 1000)

        self.setup_ui()
        self.setup_data()

        # Simulações
        self.setup_simulators()

    def setup_ui(self):
        """Setup UI principal"""

        central = QWidget()
        self.setCentralWidget(central)

        layout = QVBoxLayout(central)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        # ===== Header com Compact KPI =====
        header_layout = QHBoxLayout()

        self.led = LEDIndicator(state=False)
        header_layout.addWidget(self.led)

        header_layout.addWidget(QLabel("Status:"))

        self.compact_kpi = CompactKPIPanel()
        self.compact_kpi.add_kpi("Pacotes", "0")
        self.compact_kpi.add_kpi("Bytes", "0 KB")
        self.compact_kpi.add_kpi("Taxa", "0 pps")
        header_layout.addLayout(self.compact_kpi.layout)

        header_layout.addStretch()

        layout.addLayout(header_layout)

        # ===== Tabs =====
        tabs = QTabWidget()

        # Tab 1: Tabela Virtual
        tab1 = self._create_table_tab()
        tabs.addTab(tab1, "Tabela Virtual")

        # Tab 2: Gráficos
        tab2 = self._create_graphics_tab()
        tabs.addTab(tab2, "Gráficos")

        # Tab 3: KPIs
        tab3 = self._create_kpi_tab()
        tabs.addTab(tab3, "KPIs")

        # Tab 4: Custom Widgets
        tab4 = self._create_widgets_tab()
        tabs.addTab(tab4, "Widgets")

        layout.addWidget(tabs)

        # ===== Status Bar =====
        self.status_bar = AppStatusBar()
        self.setStatusBar(self.status_bar)

    def _create_table_tab(self):
        """Tab com tabela virtual"""
        widget = QWidget()
        layout = QVBoxLayout(widget)

        # Controles
        control_layout = QHBoxLayout()

        self.filter_input = FilterInput()
        self.filter_input.setMaximumWidth(300)
        control_layout.addWidget(QLabel("Filtro BPF:"))
        control_layout.addWidget(self.filter_input)

        btn_clear = ModernButton("Limpar")
        btn_clear.clicked.connect(self._on_clear_table)
        control_layout.addWidget(btn_clear)

        control_layout.addStretch()

        layout.addLayout(control_layout)

        # Tabela
        self.table = VirtualTableWidget()
        self.table.set_columns(['Nº', 'Protocolo', 'Src IP', 'Dst IP', 'Porta', 'Info'])
        self.table.row_double_clicked.connect(self._on_packet_selected)
        layout.addWidget(self.table)

        return widget

    def _create_graphics_tab(self):
        """Tab com gráficos"""
        widget = QWidget()
        layout = QVBoxLayout(widget)

        self.graphics_panel = GraphicsPanel(dark_mode=False)
        layout.addWidget(self.graphics_panel)

        return widget

    def _create_kpi_tab(self):
        """Tab com KPI panel"""
        widget = QWidget()
        layout = QVBoxLayout(widget)

        self.kpi_panel = KPIPanel(dark_mode=False)

        # Adiciona alguns KPIs
        self.kpi_panel.add_kpi("Pacotes/seg", "0", color="#2196F3")
        self.kpi_panel.add_kpi("Bytes/seg", "0 KB", color="#4CAF50")
        self.kpi_panel.add_kpi("Protocolos", "0", color="#FF9800")
        self.kpi_panel.add_kpi("Alertas", "0", color="#F44336")
        self.kpi_panel.add_kpi("Taxa Média", "0 pps", color="#9C27B0")
        self.kpi_panel.add_kpi("Eficiência", "100%", color="#00BCD4")

        layout.addWidget(self.kpi_panel)

        return widget

    def _create_widgets_tab(self):
        """Tab com custom widgets"""
        widget = QWidget()
        layout = QVBoxLayout(widget)

        # LED
        led_layout = QHBoxLayout()
        led_layout.addWidget(QLabel("LED Indicador:"))
        led = LEDIndicator(state=False)
        led_layout.addWidget(led)
        layout.addLayout(led_layout)

        # Buttons
        btn_layout = QHBoxLayout()
        btn1 = ModernButton("Blue Button")
        btn1.set_color("#2196F3")
        btn_layout.addWidget(btn1)

        btn2 = ModernButton("Green Button")
        btn2.set_color("#4CAF50")
        btn_layout.addWidget(btn2)

        btn3 = ModernButton("Orange Button")
        btn3.set_color("#FF9800")
        btn_layout.addWidget(btn3)

        layout.addLayout(btn_layout)

        # Labels
        label_layout = QHBoxLayout()
        label1 = RoundedLabel("Status: OK")
        label1.set_colors(Qt.GlobalColor.green, Qt.GlobalColor.white)
        label_layout.addWidget(label1)

        label2 = RoundedLabel("Status: ERROR")
        label2.set_colors(Qt.GlobalColor.red, Qt.GlobalColor.white)
        label_layout.addWidget(label2)

        layout.addLayout(label_layout)

        # Filter Input
        layout.addWidget(QLabel("BPF Filter Input:"))
        filter_input = FilterInput()
        layout.addWidget(filter_input)

        layout.addStretch()

        return widget

    def setup_data(self):
        """Setup dados iniciais"""

        # Adiciona 500 pacotes de teste
        for i in range(500):
            protocol = ['TCP', 'UDP', 'ICMP', 'DNS'][i % 4]
            src_ip = f"192.168.1.{(i % 254) + 1}"
            dst_ip = f"8.8.{(i // 254) % 256}.{i % 256}"
            port = 80 + (i % 100)
            info = f"Packet #{i} - {protocol}"

            row_data = [str(i), protocol, src_ip, dst_ip, str(port), info]

            packet_data = {
                'index': i,
                'protocol': protocol,
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': str(5000 + (i % 10000)),
                'dst_port': str(port),
                'frame_size': str(64 + (i % 1000)),
                'ttl': str(64 - (i % 60)),
            }

            self.table.add_row(row_data, packet_data)

        # Setup gráficos
        protocols = {
            'TCP': random.randint(100, 500),
            'UDP': random.randint(50, 300),
            'ICMP': random.randint(10, 100),
            'DNS': random.randint(50, 200),
            'HTTP': random.randint(50, 300),
        }

        ips = {
            '192.168.1.1': random.randint(50, 200),
            '192.168.1.100': random.randint(50, 200),
            '8.8.8.8': random.randint(100, 400),
            '1.1.1.1': random.randint(50, 300),
            '10.0.0.1': random.randint(30, 150),
        }

        self.graphics_panel.update_protocols(protocols)
        self.graphics_panel.update_ips(ips)

    def setup_simulators(self):
        """Setup simuladores de dados em tempo real"""

        # Atualização geral a cada 500ms
        self.timer = QTimer()
        self.timer.timeout.connect(self._on_timer_tick)
        self.timer.start(500)

        self.packet_count = 0
        self.bytes_count = 0

    def _on_timer_tick(self):
        """Callback do timer - simula dados em tempo real"""

        # Adiciona novo pacote
        self.packet_count += random.randint(1, 10)
        self.bytes_count += random.randint(100, 10000)

        # Atualiza status bar
        self.status_bar.atualizar_stats({
            'pacotes': self.packet_count,
            'bytes': self.bytes_count,
            'protocolos': random.randint(3, 15),
            'alertas': random.randint(0, 5),
        })

        # Atualiza compact KPI
        pps = random.randint(100, 2000)
        self.compact_kpi.update_kpi("Pacotes", str(self.packet_count))
        self.compact_kpi.update_kpi("Bytes", f"{self.bytes_count // 1024} KB")
        self.compact_kpi.update_kpi("Taxa", f"{pps} pps")

        # Atualiza KPI panel
        self.kpi_panel.update_kpi("Pacotes/seg", str(pps))
        self.kpi_panel.update_kpi("Bytes/seg", f"{self.bytes_count // 1024} KB")

        # Atualiza gráfico de linha
        self.graphics_panel.add_packet_rate(pps)

        # Alterna LED
        if self.packet_count % 20 == 0:
            self.led.set_state(not self.led.state)

    def _on_packet_selected(self, row_idx: int, packet_data: dict):
        """Double-click em pacote abre dialog"""
        dialog = PacketDetailsDialog(packet_data, self)
        dialog.exec()

    def _on_clear_table(self):
        """Limpa tabela"""
        self.table.clear_all()
        self.packet_count = 0
        self.bytes_count = 0


if __name__ == "__main__":
    app = QApplication(sys.argv)

    demo = DemoApp()
    demo.show()

    sys.exit(app.exec())
