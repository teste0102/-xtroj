"""
TabPlaceholder - Aba placeholder para desenvolvimento
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QLabel, QPushButton, QMessageBox
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont


class TabPlaceholder(QWidget):
    """
    Aba placeholder genérica para as 5 abas da aplicação.

    Abas planejadas:
    1. Escuta (packet capture)
    2. Análise (packet analysis)
    3. WiFi (WiFi operations)
    4. GPU Cracking (password cracking)
    5. Configuração (settings)
    """

    def __init__(self, title: str = "Aba", tab_number: int = 1):
        """
        Inicializa uma aba placeholder.

        Args:
            title: Título da aba
            tab_number: Número da aba (1-5)
        """
        super().__init__()
        self.title = title
        self.tab_number = tab_number
        self.init_ui()

    def init_ui(self):
        """Inicializa a interface."""
        layout = QVBoxLayout()
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(15)

        # Título
        title_label = QLabel(f"Aba {self.tab_number}: {self.title}")
        title_font = QFont()
        title_font.setPointSize(16)
        title_font.setBold(True)
        title_label.setFont(title_font)
        title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        layout.addWidget(title_label)

        # Descrição
        desc_label = QLabel(
            f"Esta é uma aba placeholder para a funcionalidade de {self.title}.\n\n"
            "Esta seção será implementada na próxima fase."
        )
        desc_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        desc_label.setStyleSheet("color: #999; font-size: 12px;")

        layout.addWidget(desc_label)

        # Espaçador
        layout.addStretch()

        # Botão de placeholder
        placeholder_btn = QPushButton(f"Testar {self.title}")
        placeholder_btn.setMinimumHeight(40)
        placeholder_btn.clicked.connect(self.on_test_clicked)

        layout.addWidget(placeholder_btn)

        self.setLayout(layout)

    def on_test_clicked(self):
        """Callback para o botão de teste."""
        QMessageBox.information(
            self,
            f"Aba {self.title}",
            f"Funcionalidade de {self.title} em desenvolvimento.\n\n"
            f"Esta será a aba #{self.tab_number} da aplicação."
        )


class TabEscuta(TabPlaceholder):
    """Aba de Escuta (Packet Capture)."""
    def __init__(self):
        super().__init__(title="Escuta", tab_number=1)


class TabAnalise(TabPlaceholder):
    """Aba de Análise (Packet Analysis)."""
    def __init__(self):
        super().__init__(title="Análise", tab_number=2)


class TabWiFi(TabPlaceholder):
    """Aba de WiFi (WiFi Operations)."""
    def __init__(self):
        super().__init__(title="WiFi", tab_number=3)


class TabGPUCracking(TabPlaceholder):
    """Aba de GPU Cracking (Password Cracking)."""
    def __init__(self):
        super().__init__(title="GPU Cracking", tab_number=4)


class TabConfiguracao(TabPlaceholder):
    """Aba de Configuração (Settings)."""
    def __init__(self):
        super().__init__(title="Configuração", tab_number=5)


if __name__ == "__main__":
    import sys
    from PyQt6.QtWidgets import QApplication, QTabWidget

    app = QApplication(sys.argv)

    # Criar uma janela com tabs para teste
    window = QWidget()
    layout = QVBoxLayout()

    tabs = QTabWidget()
    tabs.addTab(TabEscuta(), "Escuta")
    tabs.addTab(TabAnalise(), "Análise")
    tabs.addTab(TabWiFi(), "WiFi")
    tabs.addTab(TabGPUCracking(), "GPU Cracking")
    tabs.addTab(TabConfiguracao(), "Configuração")

    layout.addWidget(tabs)
    window.setLayout(layout)

    window.setWindowTitle("Teste de Tabs")
    window.setGeometry(100, 100, 800, 600)
    window.show()

    sys.exit(app.exec())
