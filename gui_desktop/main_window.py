"""
MainWindow - Janela principal da aplicação
"""

import sys
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QTabWidget, QToolBar, QMenu, QMessageBox, QLabel,
    QSizePolicy, QStatusBar
)
from PyQt6.QtCore import Qt, pyqtSignal, QTimer, QSize
from PyQt6.QtGui import QFont, QIcon, QAction

from .themes import get_theme, get_color_palette
from .tabs import TabPlaceholder
from .tabs.tab_placeholder import (
    TabEscuta, TabAnalise, TabWiFi, TabGPUCracking, TabConfiguracao
)
from .widgets import StatusIndicator, MetricCard
from .widgets.custom_widgets import AppStatusBar


class MainWindow(QMainWindow):
    """
    Janela principal com:
    - QTabWidget com 5 abas
    - Toolbar com ícones
    - Menu bar (File, Help)
    - Status bar com métricas
    - Suporte a temas dark/light
    """

    # Signals para comunicação
    logout_requested = pyqtSignal()

    def __init__(self, token: str, theme: str = "dark"):
        """
        Inicializa a janela principal.

        Args:
            token: JWT token do usuário autenticado
            theme: "dark" ou "light"
        """
        super().__init__()
        self.token = token
        self.theme = theme
        self.colors = get_color_palette(theme)
        self.packet_count = 0
        self.byte_count = 0

        # Extrai usuário do token
        from .login_window import LoginWindow
        payload = LoginWindow.verify_jwt_token(token)
        self.username = payload.get("sub", "usuário") if payload else "usuário"

        self.init_ui()

        # Timer para atualização de uptime
        self.uptime_timer = QTimer()
        self.uptime_timer.timeout.connect(self.update_uptime)
        self.uptime_seconds = 0
        self.uptime_timer.start(1000)

    def init_ui(self):
        """Inicializa a interface."""
        self.setWindowTitle(f"AnalyseMiRe - {self.username}")
        self.setGeometry(50, 50, 1400, 900)
        self.setMinimumSize(1200, 700)

        # Aplica tema
        self.setStyleSheet(get_theme(self.theme))

        # Widget central
        central_widget = QWidget()
        main_layout = QVBoxLayout()
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # --- MENU BAR ---
        self.create_menu_bar()

        # --- TOOLBAR ---
        self.create_toolbar()

        # --- TABS ---
        self.create_tabs(main_layout)

        # --- STATUS BAR ---
        self.create_status_bar()

        central_widget.setLayout(main_layout)
        self.setCentralWidget(central_widget)

    def create_menu_bar(self):
        """Cria o menu bar."""
        menubar = self.menuBar()
        menubar.setStyleSheet(get_theme(self.theme))

        # Menu File
        file_menu = menubar.addMenu("Arquivo")

        exit_action = QAction("Sair", self)
        exit_action.setShortcut("Ctrl+Q")
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)

        file_menu.addSeparator()

        logout_action = QAction("Logout", self)
        logout_action.setShortcut("Ctrl+L")
        logout_action.triggered.connect(self.handle_logout)
        file_menu.addAction(logout_action)

        # Menu Exibir
        view_menu = menubar.addMenu("Exibir")

        dark_action = QAction("Tema Escuro", self)
        dark_action.triggered.connect(lambda: self.switch_theme("dark"))
        view_menu.addAction(dark_action)

        light_action = QAction("Tema Claro", self)
        light_action.triggered.connect(lambda: self.switch_theme("light"))
        view_menu.addAction(light_action)

        # Menu Ajuda
        help_menu = menubar.addMenu("Ajuda")

        about_action = QAction("Sobre", self)
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)

        docs_action = QAction("Documentação", self)
        docs_action.triggered.connect(self.show_docs)
        help_menu.addAction(docs_action)

    def create_toolbar(self):
        """Cria a toolbar."""
        toolbar = self.addToolBar("Ferramentas")
        toolbar.setMovable(False)
        toolbar.setIconSize(QSize(24, 24))
        toolbar.setStyleSheet(get_theme(self.theme))

        # Botão iniciar
        start_action = QAction("Iniciar", self)
        start_action.setStatusTip("Iniciar captura de pacotes")
        start_action.triggered.connect(self.on_start_capture)
        toolbar.addAction(start_action)

        # Botão parar
        stop_action = QAction("Parar", self)
        stop_action.setStatusTip("Parar captura de pacotes")
        stop_action.triggered.connect(self.on_stop_capture)
        toolbar.addAction(stop_action)

        toolbar.addSeparator()

        # Botão limpar
        clear_action = QAction("Limpar", self)
        clear_action.setStatusTip("Limpar dados")
        clear_action.triggered.connect(self.on_clear_data)
        toolbar.addAction(clear_action)

        toolbar.addSeparator()

        # Botão exportar
        export_action = QAction("Exportar", self)
        export_action.setStatusTip("Exportar dados")
        export_action.triggered.connect(self.on_export_data)
        toolbar.addAction(export_action)

        # Spacer para empurrar label para a direita
        spacer = QWidget()
        spacer.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        toolbar.addWidget(spacer)

        # Usuário label
        user_label = QLabel(f"Usuário: {self.username}")
        user_label.setStyleSheet(f"color: {self.colors['text_alt']}; padding: 5px;")
        toolbar.addWidget(user_label)

    def create_tabs(self, layout):
        """Cria as abas."""
        self.tabs = QTabWidget()
        self.tabs.setStyleSheet(get_theme(self.theme))

        # Criar abas
        self.tab_escuta = TabEscuta()
        self.tab_analise = TabAnalise()
        self.tab_wifi = TabWiFi()
        self.tab_cracking = TabGPUCracking()
        self.tab_config = TabConfiguracao()

        # Adicionar abas
        self.tabs.addTab(self.tab_escuta, "Escuta")
        self.tabs.addTab(self.tab_analise, "Análise")
        self.tabs.addTab(self.tab_wifi, "WiFi")
        self.tabs.addTab(self.tab_cracking, "GPU Cracking")
        self.tabs.addTab(self.tab_config, "Configuração")

        layout.addWidget(self.tabs)

    def create_status_bar(self):
        """Cria a status bar."""
        # Usar QStatusBar padrão do PyQt6
        status_bar = self.statusBar()
        status_bar.setStyleSheet(get_theme(self.theme))

        # Adicionar indicador de status
        status_indicator = StatusIndicator("running", "Status")
        status_bar.addPermanentWidget(status_indicator)

        # Label de pacotes
        packets_label = QLabel("Pacotes: 0")
        packets_label.setStyleSheet(f"color: {self.colors['text_alt']}; padding: 5px;")
        status_bar.addPermanentWidget(packets_label)

        # Label de bytes
        bytes_label = QLabel("Bytes: 0")
        bytes_label.setStyleSheet(f"color: {self.colors['text_alt']}; padding: 5px;")
        status_bar.addPermanentWidget(bytes_label)

        # Label de uptime
        uptime_label = QLabel("Uptime: 00:00:00")
        uptime_label.setStyleSheet(f"color: {self.colors['text_alt']}; padding: 5px;")
        status_bar.addPermanentWidget(uptime_label)

        # Guardar referências
        self.status_bar_widget = status_bar
        self.status_indicator = status_indicator
        self.packets_label = packets_label
        self.bytes_label = bytes_label
        self.uptime_label = uptime_label

    def switch_theme(self, theme: str):
        """Muda o tema da aplicação."""
        self.theme = theme
        self.colors = get_color_palette(theme)

        # Atualizar stylesheet
        self.setStyleSheet(get_theme(theme))
        self.menuBar().setStyleSheet(get_theme(theme))
        self.tabs.setStyleSheet(get_theme(theme))

        QMessageBox.information(self, "Tema", f"Tema alterado para {theme}")

    def on_start_capture(self):
        """Callback para iniciar captura."""
        self.status_indicator.set_status("running")
        QMessageBox.information(self, "Captura", "Captura de pacotes iniciada")

    def on_stop_capture(self):
        """Callback para parar captura."""
        self.status_indicator.set_status("stopped")
        QMessageBox.information(self, "Captura", "Captura de pacotes parada")

    def on_clear_data(self):
        """Callback para limpar dados."""
        self.packet_count = 0
        self.byte_count = 0
        self.packets_label.setText("Pacotes: 0")
        self.bytes_label.setText("Bytes: 0")
        QMessageBox.information(self, "Limpeza", "Dados foram limpos")

    def on_export_data(self):
        """Callback para exportar dados."""
        QMessageBox.information(self, "Exportar", "Funcionalidade de exportação em desenvolvimento")

    def update_uptime(self):
        """Atualiza o uptime na status bar."""
        self.uptime_seconds += 1
        hours = self.uptime_seconds // 3600
        minutes = (self.uptime_seconds % 3600) // 60
        seconds = self.uptime_seconds % 60

        uptime_str = f"{hours:02d}:{minutes:02d}:{seconds:02d}"
        self.uptime_label.setText(f"Uptime: {uptime_str}")

    def show_about(self):
        """Mostra diálogo About."""
        QMessageBox.about(
            self,
            "Sobre AnalyseMiRe",
            "AnalyseMiRe v0.1.0\n\n"
            "Ferramenta de análise de rede e segurança WiFi\n\n"
            "Desenvolvido com PyQt6"
        )

    def show_docs(self):
        """Mostra diálogo de documentação."""
        QMessageBox.information(
            self,
            "Documentação",
            "Documentação disponível em:\n"
            "https://github.com/seu-repo/analysemir"
        )

    def handle_logout(self):
        """Processa logout."""
        reply = QMessageBox.question(
            self,
            "Logout",
            "Tem certeza que deseja fazer logout?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )

        if reply == QMessageBox.StandardButton.Yes:
            self.logout_requested.emit()
            self.close()

    def closeEvent(self, event):
        """Callback ao fechar a janela."""
        self.uptime_timer.stop()
        event.accept()


if __name__ == "__main__":
    from PyQt6.QtWidgets import QApplication
    from .login_window import LoginWindowDemo

    app = QApplication(sys.argv)

    # Gerar um token demo
    token = LoginWindowDemo.generate_jwt_token("admin")

    # Criar e mostrar MainWindow
    window = MainWindow(token)
    window.show()

    sys.exit(app.exec())
