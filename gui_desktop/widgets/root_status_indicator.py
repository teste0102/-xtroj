"""
Root Status Indicator Widget

Mostra LED indicando se há autenticação root ativa.
- Verde: root autenticado (senha salva e válida)
- Vermelho: sem autenticação root
"""

from PyQt6.QtWidgets import QWidget, QHBoxLayout, QLabel, QFrame
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont


class RootStatusIndicator(QWidget):
    """
    Widget que mostra o status de autenticação root com LED dinâmico.

    Estados:
    - logged_in=True: LED verde + "root" (autenticado)
    - logged_in=False: LED vermelho + "root" (desautenticado)
    """

    def __init__(self, logged_in: bool = False, parent=None):
        """
        Inicializa o indicador de status root.

        Args:
            logged_in: True se autenticado como root, False caso contrário
            parent: widget pai
        """
        super().__init__(parent)
        self.logged_in = logged_in
        self.init_ui()

    def init_ui(self):
        """Inicializa a interface."""
        layout = QHBoxLayout()
        layout.setContentsMargins(5, 0, 10, 0)  # Margens pequenas
        layout.setSpacing(6)

        # LED (círculo colorido)
        self.led = QFrame()
        self.led.setFixedSize(16, 16)
        self.led.setStyleSheet("border-radius: 8px;")
        self.update_led_color()

        layout.addWidget(self.led)

        # Label "root"
        self.label = QLabel("root")
        label_font = QFont()
        label_font.setPointSize(9)
        label_font.setBold(True)
        self.label.setFont(label_font)
        self.label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        layout.addWidget(self.label)

        self.setLayout(layout)

        # Tooltip
        self.update_tooltip()

    def set_logged_in(self, logged_in: bool):
        """
        Define o status de autenticação root.

        Args:
            logged_in: True se autenticado, False caso contrário
        """
        if self.logged_in != logged_in:
            self.logged_in = logged_in
            self.update_led_color()
            self.update_tooltip()

    def update_led_color(self):
        """Atualiza a cor do LED baseado no status."""
        if self.logged_in:
            # Verde para autenticado
            color = "#27ae60"  # Verde profissional
        else:
            # Vermelho para desautenticado
            color = "#e74c3c"  # Vermelho

        self.led.setStyleSheet(f"""
            QFrame {{
                background-color: {color};
                border-radius: 8px;
                border: 2px solid {color};
            }}
        """)

    def update_tooltip(self):
        """Atualiza o tooltip com mensagem de status."""
        if self.logged_in:
            tooltip = "Autenticado como root\n(Senha salva e válida)"
        else:
            tooltip = "Não autenticado como root\n(Nenhuma senha salva)"

        self.setToolTip(tooltip)
