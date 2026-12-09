#!/usr/bin/env python3
"""
Packet Analyzer - Desktop GUI Application
Main entry point for PyQt6 desktop application
"""

import sys
from PyQt6.QtWidgets import QApplication, QStackedWidget, QWidget
from PyQt6.QtCore import Qt

from gui_desktop import LoginWindow, MainWindow


class AppManager(QStackedWidget):
    """Gerenciador da pilha de janelas (login/main)."""
    
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Packet Analyzer")
        self.setGeometry(100, 100, 1400, 900)
        
        # Cria janelas
        self.login_window = LoginWindow()
        self.main_window = None
        
        # Conecta sinais
        self.login_window.login_success.connect(self.on_login_success)
        
        # Adiciona login window ao stack
        self.addWidget(self.login_window)
        
        # Mostra login window
        self.setCurrentWidget(self.login_window)
    
    def on_login_success(self, username: str):
        """Realiza transição para a janela principal após login bem-sucedido."""
        # Cria main window
        self.main_window = MainWindow(username)
        self.main_window.logout_requested.connect(self.on_logout)
        
        # Adiciona ao stack
        self.addWidget(self.main_window)
        
        # Muda para main window
        self.setCurrentWidget(self.main_window)
        
        # Esconde/fecha login window
        self.login_window.hide()
    
    def on_logout(self):
        """Realiza logout e volta para login window."""
        if self.main_window:
            self.removeWidget(self.main_window)
            self.main_window = None
        
        # Limpa campos de login
        self.login_window.user_input.clear()
        self.login_window.password_input.clear()
        
        # Mostra login window
        self.login_window.show()
        self.setCurrentWidget(self.login_window)
        self.login_window.user_input.setFocus()


def main():
    """Função principal."""
    app = QApplication(sys.argv)
    
    # Estilo global
    app.setStyle('Fusion')
    
    # Cria e mostra app manager
    app_manager = AppManager()
    app_manager.show()
    
    sys.exit(app.exec())


if __name__ == '__main__':
    main()
