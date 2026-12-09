"""
AnalyseMiRe - GUI Desktop Entry Point

Executa:
  python main.py

Fluxo:
  1. Iniciar LoginWindow
  2. Se login bem-sucedido -> abrir MainWindow
  3. Se logout -> voltar para LoginWindow
"""

import sys
from pathlib import Path
from PyQt6.QtWidgets import QApplication
from PyQt6.QtGui import QFont

# Adicionar diretório current ao path para imports
sys.path.insert(0, str(Path(__file__).parent))

from gui_desktop.login_window import LoginWindow, LoginWindowDemo
from gui_desktop.main_window import MainWindow


class AnalyseMiReApp:
    """
    Controlador principal da aplicação.

    Gerencia o fluxo entre LoginWindow e MainWindow.
    """

    def __init__(self, demo_mode: bool = False):
        """
        Inicializa a aplicação.

        Args:
            demo_mode: Se True, faz auto-login para testes
        """
        self.app = QApplication(sys.argv)

        # Configurar a aplicação
        self.app.setApplicationName("AnalyseMiRe")
        self.app.setApplicationVersion("0.1.0")

        # Fonte padrão
        font = QFont()
        font.setPointSize(10)
        self.app.setFont(font)

        # Variáveis
        self.demo_mode = demo_mode
        self.login_window = None
        self.main_window = None

    def __del__(self):
        """Cleanup de signals."""
        try:
            if self.login_window:
                self.login_window.login_success.disconnect()
            if self.main_window:
                self.main_window.logout_requested.disconnect()
        except RuntimeError:
            pass

    def show_login(self):
        """Mostra a janela de login."""
        if self.main_window:
            self.main_window.close()
            self.main_window = None

        # Criar LoginWindow (ou LoginWindowDemo se demo_mode)
        if self.demo_mode:
            self.login_window = LoginWindowDemo(theme="dark")
        else:
            self.login_window = LoginWindow(theme="dark")

        # Conectar signals
        self.login_window.login_success.connect(self.on_login_success)

        self.login_window.show()

    def on_login_success(self, token: str):
        """
        Callback quando login bem-sucedido.

        Args:
            token: JWT token
        """
        # Fechar LoginWindow
        if self.login_window:
            self.login_window.close()
            self.login_window = None

        # Abrir MainWindow
        self.main_window = MainWindow(token, theme="dark")
        self.main_window.logout_requested.connect(self.show_login)
        self.main_window.show()

    def run(self):
        """Executa a aplicação."""
        self.show_login()
        return self.app.exec()


def main():
    """Entry point principal."""
    # Verificar argumentos
    demo_mode = "--demo" in sys.argv or "-d" in sys.argv

    # Criar e executar app
    app = AnalyseMiReApp(demo_mode=demo_mode)
    sys.exit(app.run())


if __name__ == "__main__":
    main()
