"""
Painel de Gráficos com Matplotlib Integrado em PyQt6.

Características:
- 3 gráficos simultâneos (bar, pie, line)
- Auto-atualizar a cada 500ms
- Dark theme compatible
- Responsivo e fluido
"""

from PyQt6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel
from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QFont, QColor

import matplotlib.pyplot as plt
from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure
from matplotlib.colors import LinearSegmentedColormap
import numpy as np
from typing import Dict, List, Optional
from collections import defaultdict, Counter
from datetime import datetime


class GraphicsPanel(QWidget):
    """
    Painel com 3 gráficos para análise de tráfego.

    1. Bar Chart: Top 10 protocolos
    2. Pie Chart: Top 10 IPs
    3. Line Chart: Taxa de pacotes/segundo (realtime)

    Uso:
        panel = GraphicsPanel()
        panel.update_protocols({'TCP': 150, 'UDP': 200, 'ICMP': 50})
        panel.update_ips({'192.168.1.1': 100, '8.8.8.8': 150})
        panel.start_auto_update()
    """

    update_requested = pyqtSignal()  # Sinal quando atualização solicitada

    def __init__(self, dark_mode: bool = True, parent=None):
        super().__init__(parent)

        self.dark_mode = dark_mode
        self.update_interval = 500  # ms

        # Dados
        self.protocol_stats = defaultdict(int)
        self.ip_stats = defaultdict(int)
        self.packet_rate_history = []  # (timestamp, pps)
        self.max_history = 60  # Mantém últimos 60 segundos

        # Setup UI
        self.setup_ui()
        self.setup_colors()

        # Auto-update timer
        self.update_timer = QTimer()
        self.update_timer.timeout.connect(self._on_auto_update)

    def setup_ui(self):
        """Configura layout com 3 gráficos"""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        # Row 1: Bar chart (Protocolos)
        row1 = QHBoxLayout()

        col1_title = QLabel("Top 10 Protocolos")
        col1_title.setFont(self._get_title_font())

        self.fig_bar = Figure(figsize=(5, 3), dpi=100, facecolor=self._get_bg_color())
        self.ax_bar = self.fig_bar.add_subplot(111)
        self.canvas_bar = FigureCanvas(self.fig_bar)

        col1_layout = QVBoxLayout()
        col1_layout.addWidget(col1_title)
        col1_layout.addWidget(self.canvas_bar)

        row1.addLayout(col1_layout)

        # Row 1: Pie chart (IPs)
        col2_title = QLabel("Top 10 IPs")
        col2_title.setFont(self._get_title_font())

        self.fig_pie = Figure(figsize=(5, 3), dpi=100, facecolor=self._get_bg_color())
        self.ax_pie = self.fig_pie.add_subplot(111)
        self.canvas_pie = FigureCanvas(self.fig_pie)

        col2_layout = QVBoxLayout()
        col2_layout.addWidget(col2_title)
        col2_layout.addWidget(self.canvas_pie)

        row1.addLayout(col2_layout)

        layout.addLayout(row1, 1)

        # Row 2: Line chart (Taxa de pacotes em tempo real)
        line_title = QLabel("Taxa de Pacotes/Segundo (Últimos 60s)")
        line_title.setFont(self._get_title_font())

        self.fig_line = Figure(figsize=(10, 3), dpi=100, facecolor=self._get_bg_color())
        self.ax_line = self.fig_line.add_subplot(111)
        self.canvas_line = FigureCanvas(self.fig_line)

        line_layout = QVBoxLayout()
        line_layout.addWidget(line_title)
        line_layout.addWidget(self.canvas_line)

        layout.addLayout(line_layout, 1)

        # Estilo geral
        self.setStyleSheet("""
            QWidget {
                background-color: """ + self._get_bg_color() + """;
            }
            QLabel {
                color: """ + self._get_text_color() + """;
                font-weight: bold;
            }
        """)

    def setup_colors(self):
        """Configura cores baseadas em dark mode"""
        self._update_matplotlib_theme()

    def _get_bg_color(self) -> str:
        """Retorna cor de fundo em hex"""
        return "#1E1E1E" if self.dark_mode else "#FFFFFF"

    def _get_text_color(self) -> str:
        """Retorna cor de texto em hex"""
        return "#FFFFFF" if self.dark_mode else "#000000"

    def _get_grid_color(self) -> str:
        """Retorna cor da grid"""
        return "#333333" if self.dark_mode else "#E0E0E0"

    def _get_title_font(self) -> QFont:
        """Retorna fonte para títulos"""
        font = QFont()
        font.setPointSize(10)
        font.setBold(True)
        return font

    def _update_matplotlib_theme(self):
        """Aplica tema dark/light ao matplotlib"""
        if self.dark_mode:
            plt.style.use('dark_background')
        else:
            plt.style.use('default')

    def update_protocols(self, protocols: Dict[str, int]):
        """Atualiza dados de protocolos"""
        self.protocol_stats = defaultdict(int, protocols)
        self._draw_bar_chart()

    def update_ips(self, ips: Dict[str, int]):
        """Atualiza dados de IPs"""
        self.ip_stats = defaultdict(int, ips)
        self._draw_pie_chart()

    def add_packet_rate(self, pps: float):
        """Adiciona taxa de pacotes/segundo"""
        self.packet_rate_history.append((datetime.now(), pps))

        # Mantém apenas últimos 60 segundos
        if len(self.packet_rate_history) > self.max_history:
            self.packet_rate_history.pop(0)

        self._draw_line_chart()

    def _draw_bar_chart(self):
        """Desenha gráfico de barras - Top 10 protocolos"""
        self.ax_bar.clear()

        if not self.protocol_stats:
            self.ax_bar.text(0.5, 0.5, 'Sem dados',
                           ha='center', va='center', transform=self.ax_bar.transAxes)
            self.canvas_bar.draw()
            return

        # Top 10
        top_protocols = sorted(self.protocol_stats.items(), key=lambda x: x[1], reverse=True)[:10]
        protocols, counts = zip(*top_protocols) if top_protocols else ([], [])

        # Cores gradiente
        colors = self._get_gradient_colors(len(protocols))

        # Plot
        self.ax_bar.bar(range(len(protocols)), counts, color=colors)
        self.ax_bar.set_xticks(range(len(protocols)))
        self.ax_bar.set_xticklabels(protocols, rotation=45, ha='right')
        self.ax_bar.set_ylabel('Quantidade')
        self.ax_bar.set_title('Top 10 Protocolos', fontweight='bold')
        self.ax_bar.grid(axis='y', alpha=0.3, linestyle='--')

        self.fig_bar.tight_layout()
        self.canvas_bar.draw()

    def _draw_pie_chart(self):
        """Desenha gráfico de pizza - Top 10 IPs"""
        self.ax_pie.clear()

        if not self.ip_stats:
            self.ax_pie.text(0.5, 0.5, 'Sem dados',
                           ha='center', va='center', transform=self.ax_pie.transAxes)
            self.canvas_pie.draw()
            return

        # Top 10
        top_ips = sorted(self.ip_stats.items(), key=lambda x: x[1], reverse=True)[:10]
        ips, counts = zip(*top_ips) if top_ips else ([], [])

        # Cores
        colors = self._get_gradient_colors(len(ips))

        # Plot
        wedges, texts, autotexts = self.ax_pie.pie(counts, labels=ips, autopct='%1.1f%%',
                                                     colors=colors, startangle=90)

        # Estilo dos textos
        for text in texts:
            text.set_fontsize(8)
        for autotext in autotexts:
            autotext.set_color('white')
            autotext.set_fontsize(7)
            autotext.set_weight('bold')

        self.ax_pie.set_title('Top 10 IPs', fontweight='bold')

        self.fig_pie.tight_layout()
        self.canvas_pie.draw()

    def _draw_line_chart(self):
        """Desenha gráfico de linha - Taxa de pacotes em tempo real"""
        self.ax_line.clear()

        if len(self.packet_rate_history) < 2:
            self.ax_line.text(0.5, 0.5, 'Coletando dados...',
                            ha='center', va='center', transform=self.ax_line.transAxes)
            self.canvas_line.draw()
            return

        # Extrai dados
        times = [i for i in range(len(self.packet_rate_history))]
        rates = [pps for _, pps in self.packet_rate_history]

        # Plot
        self.ax_line.plot(times, rates, color='#2196F3', linewidth=2, marker='o', markersize=3)
        self.ax_line.fill_between(times, rates, alpha=0.3, color='#2196F3')

        # Configuração
        self.ax_line.set_xlabel('Tempo (segundos)')
        self.ax_line.set_ylabel('Pacotes/Segundo')
        self.ax_line.set_title('Taxa de Tráfego em Tempo Real', fontweight='bold')
        self.ax_line.grid(True, alpha=0.3, linestyle='--')

        # Estatísticas
        max_rate = max(rates) if rates else 0
        avg_rate = sum(rates) / len(rates) if rates else 0
        self.ax_line.axhline(y=avg_rate, color='#FF9800', linestyle='--', alpha=0.5, label=f'Média: {avg_rate:.0f}')
        self.ax_line.legend(loc='upper left')

        self.fig_line.tight_layout()
        self.canvas_line.draw()

    def _get_gradient_colors(self, count: int) -> List[str]:
        """Gera cores gradiente para gráficos"""
        colors = [
            '#2196F3',  # Blue
            '#4CAF50',  # Green
            '#FF9800',  # Orange
            '#F44336',  # Red
            '#9C27B0',  # Purple
            '#00BCD4',  # Cyan
            '#8BC34A',  # Light Green
            '#FFC107',  # Amber
            '#E91E63',  # Pink
            '#009688',  # Teal
        ]

        if count <= len(colors):
            return colors[:count]

        # Gera gradiente se houver mais de 10 cores
        cmap = plt.cm.get_cmap('tab20')
        return [plt.colors.rgb2hex(cmap(i / count)) for i in range(count)]

    def start_auto_update(self):
        """Inicia atualização automática"""
        self.update_timer.start(self.update_interval)

    def stop_auto_update(self):
        """Para atualização automática"""
        self.update_timer.stop()

    def set_update_interval(self, interval_ms: int):
        """Define intervalo de atualização em ms"""
        self.update_interval = interval_ms
        if self.update_timer.isActive():
            self.stop_auto_update()
            self.start_auto_update()

    def _on_auto_update(self):
        """Callback da atualização automática"""
        self.update_requested.emit()

    def set_dark_mode(self, enabled: bool):
        """Alterna tema dark/light"""
        self.dark_mode = enabled
        self.setup_colors()
        self._update_matplotlib_theme()

        # Redraws
        self._draw_bar_chart()
        self._draw_pie_chart()
        self._draw_line_chart()

    def clear_all(self):
        """Limpa todos os dados"""
        self.protocol_stats.clear()
        self.ip_stats.clear()
        self.packet_rate_history.clear()

        # Redraw com gráficos vazios
        self._draw_bar_chart()
        self._draw_pie_chart()
        self._draw_line_chart()


if __name__ == "__main__":
    from PyQt6.QtWidgets import QApplication, QMainWindow, QVBoxLayout
    import random

    app = QApplication([])

    window = QMainWindow()
    window.setWindowTitle("Graphics Panel Demo")

    panel = GraphicsPanel(dark_mode=True)

    # Dados de teste
    protocols = {
        'TCP': 450,
        'UDP': 320,
        'ICMP': 150,
        'DNS': 280,
        'HTTP': 200,
        'HTTPS': 350,
        'FTP': 50,
        'SSH': 100,
        'SMTP': 80,
        'POP3': 60
    }

    ips = {
        '192.168.1.1': 400,
        '8.8.8.8': 350,
        '1.1.1.1': 300,
        '192.168.1.100': 250,
        '10.0.0.1': 200,
        '8.8.4.4': 180,
        '192.168.1.50': 150,
        '1.0.0.1': 120,
        '192.168.1.200': 100,
        '8.8.0.8': 90
    }

    panel.update_protocols(protocols)
    panel.update_ips(ips)

    # Simula taxa de pacotes em tempo real
    def simulate_rate():
        rate = random.randint(100, 1000)
        panel.add_packet_rate(rate)

    timer = QTimer()
    timer.timeout.connect(simulate_rate)
    timer.start(500)

    window.setCentralWidget(panel)
    window.resize(1400, 800)
    window.show()

    panel.start_auto_update()

    app.exec()
