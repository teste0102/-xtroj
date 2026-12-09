"""
KPI Cards - Widgets para exibir métricas principais em tempo real.

Características:
- Cards estilo métrica
- Valor grande + label
- Dark theme
- Atualização suave (animada)
"""

from PyQt6.QtWidgets import QWidget, QLabel, QVBoxLayout, QHBoxLayout, QGridLayout
from PyQt6.QtCore import Qt, QTimer, QPropertyAnimation, QRect
from PyQt6.QtGui import QFont, QColor, QBrush, QPainter, QPen, QLinearGradient
from PyQt6.QtCore import pyqtProperty
from typing import Optional, List


class KPICard(QWidget):
    """
    Card métrica individual.

    Exibe:
    - Valor grande (número principal)
    - Label (descrição)
    - Variação opcional (% ou seta)

    Exemplo:
        card = KPICard("1.234", "Pacotes/seg", trend="+12%")
    """

    def __init__(self, value: str = "0", label: str = "",
                 trend: Optional[str] = None, color: str = "#2196F3",
                 parent=None):
        super().__init__(parent)

        self.value = value
        self.label = label
        self.trend = trend
        self.color = color

        # Para animação
        self._display_value = value
        self.animation = None

        self.setup_ui()
        self.setup_style()

    def setup_ui(self):
        """Setup layout"""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(4)

        # Layout para valor + trend
        value_layout = QHBoxLayout()

        # Valor (grande)
        self.value_label = QLabel(self.value)
        value_font = QFont()
        value_font.setPointSize(32)
        value_font.setBold(True)
        self.value_label.setFont(value_font)
        self.value_label.setStyleSheet(f"color: {self.color};")
        value_layout.addWidget(self.value_label)

        # Trend (se houver)
        if self.trend:
            self.trend_label = QLabel(self.trend)
            trend_font = QFont()
            trend_font.setPointSize(12)
            trend_font.setBold(True)
            self.trend_label.setFont(trend_font)

            # Verde se positivo, vermelho se negativo
            if self.trend.startswith('+'):
                self.trend_label.setStyleSheet("color: #4CAF50;")
            elif self.trend.startswith('-'):
                self.trend_label.setStyleSheet("color: #F44336;")
            else:
                self.trend_label.setStyleSheet(f"color: {self.color};")

            value_layout.addWidget(self.trend_label)
            value_layout.addStretch()

        layout.addLayout(value_layout)

        # Label (descrição)
        self.desc_label = QLabel(self.label)
        label_font = QFont()
        label_font.setPointSize(10)
        self.desc_label.setFont(label_font)
        self.desc_label.setStyleSheet("color: #999999;")
        layout.addWidget(self.desc_label)

        layout.addStretch()

    def setup_style(self):
        """Estilo moderno com gradiente"""
        self.setStyleSheet(f"""
            QWidget {{
                background-color: #FAFAFA;
                border: 2px solid {self.color};
                border-radius: 12px;
            }}
        """)

        self.setMinimumHeight(140)
        self.setMinimumWidth(200)

    def set_value(self, value: str, trend: Optional[str] = None):
        """Atualiza valor com animação"""
        self.value = value
        self.value_label.setText(value)

        if trend:
            self.trend = trend
            if hasattr(self, 'trend_label'):
                self.trend_label.setText(trend)

    def set_color(self, color: str):
        """Altera cor do card"""
        self.color = color
        self.setup_style()
        self.value_label.setStyleSheet(f"color: {color};")

    def paintEvent(self, event):
        """Desenha background com gradiente"""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        # Fundo gradiente sutil
        rect = self.rect()
        gradient = QLinearGradient(0, 0, 0, rect.height())
        gradient.setColorAt(0, QColor("#FFFFFF"))
        gradient.setColorAt(1, QColor("#FAFAFA"))

        painter.fillRect(rect, QBrush(gradient))

        # Borda colorida com sombra
        pen = QPen(QColor(self.color))
        pen.setWidth(2)
        painter.setPen(pen)
        painter.drawRoundedRect(rect.adjusted(1, 1, -1, -1), 10, 10)


class KPIPanel(QWidget):
    """
    Painel com múltiplos KPI Cards (4-6 cards).

    Uso:
        panel = KPIPanel()
        panel.add_kpi("Pacotes/s", "1.234", trend="+12%", color="#2196F3")
        panel.add_kpi("Bytes/s", "56.7 MB", trend="+8%", color="#4CAF50")
        panel.update_kpi("Pacotes/s", "2.345")
    """

    def __init__(self, dark_mode: bool = True, parent=None):
        super().__init__(parent)

        self.dark_mode = dark_mode
        self.cards = {}  # {label: KPICard}

        self.setup_ui()
        self.setup_style()

    def setup_ui(self):
        """Setup layout para cards"""
        self.layout = QGridLayout(self)
        self.layout.setContentsMargins(12, 12, 12, 12)
        self.layout.setSpacing(12)

    def setup_style(self):
        """Estilo do painel"""
        bg_color = "#1E1E1E" if self.dark_mode else "#FFFFFF"
        self.setStyleSheet(f"""
            QWidget {{
                background-color: {bg_color};
            }}
        """)

    def add_kpi(self, label: str, value: str = "0",
                trend: Optional[str] = None, color: str = "#2196F3"):
        """
        Adiciona um novo KPI card.

        Args:
            label: Nome do KPI
            value: Valor inicial
            trend: Variação (ex: "+12%")
            color: Cor do card
        """

        card = KPICard(value, label, trend, color)
        self.cards[label] = card

        # Adiciona ao grid (preenche 2 colunas x 2 linhas)
        row = len(self.cards) // 3
        col = (len(self.cards) - 1) % 3
        self.layout.addWidget(card, row, col)

    def update_kpi(self, label: str, value: str, trend: Optional[str] = None):
        """
        Atualiza valor de um KPI.

        Args:
            label: Nome do KPI
            value: Novo valor
            trend: Variação opcional
        """

        if label in self.cards:
            self.cards[label].set_value(value, trend)

    def update_multiple(self, updates: dict):
        """
        Atualiza múltiplos KPIs de uma vez.

        Args:
            updates: Dict {label: {'value': str, 'trend': str}}
        """

        for label, data in updates.items():
            if label in self.cards:
                value = data.get('value', '0')
                trend = data.get('trend', None)
                self.cards[label].set_value(value, trend)

    def set_dark_mode(self, enabled: bool):
        """Alterna tema dark/light"""
        self.dark_mode = enabled
        self.setup_style()

    def clear_all(self):
        """Remove todos os KPIs"""
        for card in self.cards.values():
            card.deleteLater()
        self.cards.clear()


class CompactKPIPanel(QWidget):
    """
    Painel compacto com KPIs em linha única (ideal para header).

    Uso:
        panel = CompactKPIPanel()
        panel.add_kpi("Online", "1")  # 1 = online, 0 = offline
        panel.add_kpi("Taxa", "1.2K pps")
    """

    def __init__(self, parent=None):
        super().__init__(parent)

        self.kpis = {}
        self.setup_ui()
        self.setup_style()

    def setup_ui(self):
        """Setup layout horizontal"""
        self.layout = QHBoxLayout(self)
        self.layout.setContentsMargins(8, 4, 8, 4)
        self.layout.setSpacing(16)

    def setup_style(self):
        """Estilo compacto"""
        self.setStyleSheet("""
            QWidget {
                background-color: transparent;
            }
        """)

        self.setMaximumHeight(50)

    def add_kpi(self, label: str, value: str):
        """Adiciona KPI compacto"""

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Valor
        value_label = QLabel(value)
        value_font = QFont()
        value_font.setPointSize(12)
        value_font.setBold(True)
        value_label.setFont(value_font)
        value_label.setStyleSheet("color: #2196F3;")

        # Label
        label_label = QLabel(label)
        label_font = QFont()
        label_font.setPointSize(8)
        label_label.setFont(label_font)
        label_label.setStyleSheet("color: #999999;")

        layout.addWidget(value_label)
        layout.addWidget(label_label)

        self.layout.addWidget(container)
        self.kpis[label] = (value_label, label_label)

    def update_kpi(self, label: str, value: str):
        """Atualiza valor"""
        if label in self.kpis:
            self.kpis[label][0].setText(value)


if __name__ == "__main__":
    from PyQt6.QtWidgets import QApplication, QMainWindow, QVBoxLayout, QScrollArea

    app = QApplication([])

    window = QMainWindow()
    window.setWindowTitle("KPI Panel Demo")

    # Scroll area
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)

    # Panel
    panel = KPIPanel(dark_mode=False)

    # Adiciona alguns KPIs
    panel.add_kpi("Pacotes/seg", "1.234", trend="+12%", color="#2196F3")
    panel.add_kpi("Bytes/seg", "56.7 MB", trend="+8%", color="#4CAF50")
    panel.add_kpi("Protocolos", "12", trend="+2", color="#FF9800")
    panel.add_kpi("Alertas", "3", trend="-1", color="#F44336")
    panel.add_kpi("Uptime", "02:34:12", color="#9C27B0")
    panel.add_kpi("Eficiência", "98.5%", trend="+1.2%", color="#00BCD4")

    scroll.setWidget(panel)
    window.setCentralWidget(scroll)

    window.resize(1200, 400)
    window.show()

    app.exec()
