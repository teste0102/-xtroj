from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QTabWidget,
    QLabel, QStatusBar, QToolBar, QPushButton, QComboBox, QMessageBox
)
from PyQt6.QtCore import Qt, pyqtSignal, QSize
from PyQt6.QtGui import QFont, QColor
import logging
import subprocess

from gui_desktop.tabs import (
    TabEscuta, TabAnalise, TabWiFi, TabGPUCracking, TabConfiguracao
)
from gui_desktop.themes import get_theme, get_color_palette
from gui_desktop.widgets import RootStatusIndicator


class AppStatusBar(QStatusBar):
    """Barra de status customizada com tema dinâmico."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.current_theme = "dark"
        self.logger = logging.getLogger("gui.AppStatusBar")

        # Labels de status
        self.packets_label = QLabel("Pacotes: 0")
        self.bytes_label = QLabel("Bytes: 0 B/s")
        self.uptime_label = QLabel("Uptime: 00:00:00")
        self.alerts_label = QLabel("Alertas: 0")

        # Adiciona separadores
        self.addWidget(self.packets_label)
        self.addWidget(QLabel("|"))
        self.addWidget(self.bytes_label)
        self.addWidget(QLabel("|"))
        self.addWidget(self.uptime_label)
        self.addWidget(QLabel("|"))
        self.addWidget(self.alerts_label)

        # Espaçamento flexível (usar widget com espaço em branco)
        spacer = QLabel("")
        spacer.setMinimumWidth(50)
        self.addWidget(spacer, 1)  # weight=1 para expandir

        # Botão de Limpar Instâncias (pequeno, canto direito)
        self.btn_clear_instances = QPushButton("❌ Limpar")
        self.btn_clear_instances.setMaximumHeight(25)
        self.btn_clear_instances.setMaximumWidth(120)
        self.btn_clear_instances.setStyleSheet("""
            QPushButton {
                background-color: #95a5a6;
                color: white;
                font-weight: bold;
                font-size: 10px;
                padding: 3px 8px;
                border: none;
                border-radius: 3px;
            }
            QPushButton:hover {
                background-color: #7f8c8d;
            }
            QPushButton:pressed {
                background-color: #34495e;
            }
        """)
        self.btn_clear_instances.setCursor(Qt.CursorShape.PointingHandCursor)
        self.addWidget(self.btn_clear_instances)

        # Indicador de conexão
        self.connection_label = QLabel("● Conectado")
        self.addWidget(self.connection_label)

        # Aplica tema inicial
        self.apply_theme("dark")

    def apply_theme(self, theme_name: str):
        """Aplica tema dinâmico baseado na paleta de cores."""
        self.current_theme = theme_name
        palette = get_color_palette(theme_name)

        # Cores do tema
        bg_color = palette["bg_alt"]
        text_color = palette["text"]
        border_color = palette["border"]

        # Aplica stylesheet dinâmico
        self.setStyleSheet(f"""
            QStatusBar {{
                background-color: {bg_color};
                color: {text_color};
                border-top: 1px solid {border_color};
            }}
        """)

        # Atualiza cor do indicador de conexão (mantém verde sempre)
        self.connection_label.setStyleSheet("color: #2ecc71;")


class MainWindow(QMainWindow):
    """Janela principal da aplicação."""

    # Signals
    logout_requested = pyqtSignal()
    root_status_changed = pyqtSignal(bool)  # True = logado, False = deslogado

    def __init__(self, username: str, parent=None):
        super().__init__(parent)
        self.username = username
        self.logger = logging.getLogger("gui.MainWindow")
        self.setWindowTitle(f"Packet Analyzer - Bem-vindo, {username}!")
        self.setGeometry(100, 100, 1400, 900)

        # Definir mínimo de dimensões (acessibilidade/UX)
        self.setMinimumWidth(800)
        self.setMinimumHeight(600)

        # Inicializar autenticação root
        self.root_auth_manager = None
        self.root_password = None
        self._init_root_auth()

        self.init_ui()
        self.current_theme = "dark"
        self.apply_theme(self.current_theme)

    def __del__(self):
        """Cleanup de signals."""
        try:
            self.theme_combo.currentIndexChanged.disconnect()
        except RuntimeError:
            pass

    def _init_root_auth(self):
        """Inicializa gerenciador de autenticação root e carrega senha salva."""
        try:
            from backend.root_auth import RootAuthManager
            self.root_auth_manager = RootAuthManager()
            self.root_password = self.root_auth_manager.carregar_senha()
            if self.root_password:
                self.logger.info("Senha root carregada do armazenamento seguro")
        except ImportError:
            self.logger.warning("Módulo root_auth não disponível")
        except Exception as e:
            self.logger.error(f"Erro ao inicializar autenticação root: {e}")

    def init_ui(self):
        """Inicializa a interface."""
        # Widget central
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        
        layout = QVBoxLayout(central_widget)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        
        # Toolbar
        toolbar = QToolBar("Main Toolbar")
        toolbar.setMovable(False)
        toolbar.setIconSize(QSize(20, 20))
        toolbar.setStyleSheet("""
            QToolBar {
                background-color: #2c3e50;
                border-bottom: 1px solid #1a252f;
                padding: 5px;
                spacing: 10px;
            }
            QToolBar QLabel {
                color: white;
                font-weight: bold;
                padding: 0px 10px;
            }
        """)
        
        # Logo/Título
        toolbar_title = QLabel("🔍 Packet Analyzer Pro")
        toolbar_title_font = QFont()
        toolbar_title_font.setPointSize(11)
        toolbar_title_font.setBold(True)
        toolbar_title.setFont(toolbar_title_font)
        toolbar_title.setStyleSheet("color: white;")
        toolbar.addWidget(toolbar_title)
        
        toolbar.addSeparator()
        
        # Selector de tema
        toolbar.addWidget(QLabel("Tema:"))
        self.theme_combo = QComboBox()
        self.theme_combo.addItems(["Escuro", "Claro"])
        self.theme_combo.setMaximumWidth(100)
        self.theme_combo.currentIndexChanged.connect(self.on_theme_changed)
        toolbar.addWidget(self.theme_combo)

        # Separador
        toolbar.addSeparator()

        # Indicador de status root
        root_logged_in = self.root_password is not None and len(self.root_password) > 0
        self.root_status_indicator = RootStatusIndicator(logged_in=root_logged_in)
        toolbar.addWidget(self.root_status_indicator)

        # Botão de Logout
        btn_logout = QPushButton("🚪 Sair")
        btn_logout.setStyleSheet("""
            QPushButton {
                background-color: #e74c3c;
                color: white;
                font-weight: bold;
                padding: 5px 15px;
                border: none;
                border-radius: 4px;
            }
            QPushButton:hover {
                background-color: #c0392b;
            }
        """)
        btn_logout.clicked.connect(self.on_logout)
        toolbar.addWidget(btn_logout)
        
        self.addToolBar(toolbar)
        
        # Tab Widget
        self.tabs = QTabWidget()
        self.tabs.setStyleSheet("""
            QTabWidget::pane {
                border: 1px solid #34495e;
            }
            QTabBar::tab {
                background-color: #34495e;
                color: white;
                padding: 8px 20px;
                margin-right: 2px;
                border: 1px solid #2c3e50;
                border-bottom: none;
            }
            QTabBar::tab:selected {
                background-color: #3498db;
                border-bottom: 2px solid #3498db;
            }
            QTabBar::tab:hover {
                background-color: #2980b9;
            }
        """)
        
        # Criar tabs
        self.tab_escuta = TabEscuta()
        self.tab_analise = TabAnalise()
        self.tab_wifi = TabWiFi()
        self.tab_gpu_cracking = TabGPUCracking()
        self.tab_config = TabConfiguracao()

        # Conectar signals de autenticação root
        self.tab_config.root_password_changed.connect(self.on_root_password_changed)

        # Adicionar tabs
        self.tabs.addTab(self.tab_escuta, "🎧 Captura")
        self.tabs.addTab(self.tab_analise, "📊 Análise")
        self.tabs.addTab(self.tab_wifi, "📡 WiFi")
        self.tabs.addTab(self.tab_gpu_cracking, "⚡ GPU Cracking")
        self.tabs.addTab(self.tab_config, "⚙️ Configurações")
        
        layout.addWidget(self.tabs)
        
        # Status bar
        self.status_bar = AppStatusBar()
        self.status_bar.btn_clear_instances.clicked.connect(self.on_clear_instances)
        self.setStatusBar(self.status_bar)
    
    def apply_theme(self, theme_name: str):
        """Aplica tema global usando themes.py."""
        self.current_theme = theme_name
        theme_css = get_theme(theme_name)
        self.setStyleSheet(theme_css)

        # Atualiza AppStatusBar com cores do tema
        self.status_bar.apply_theme(theme_name)
    
    def on_theme_changed(self, index: int):
        """Muda tema."""
        theme_name = "dark" if index == 0 else "light"
        self.apply_theme(theme_name)
    
    def on_logout(self):
        """Realiza logout."""
        reply = QMessageBox.question(
            self,
            "Confirmar Logout",
            "Tem certeza que deseja sair?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )

        if reply == QMessageBox.StandardButton.Yes:
            self.logout_requested.emit()
            self.close()

    def on_root_password_changed(self, senha: str):
        """Atualiza senha root em memória quando ela for alterada."""
        self.root_password = senha

        # Atualizar indicador de status root
        root_logged_in = senha is not None and len(senha) > 0
        self.root_status_indicator.set_logged_in(root_logged_in)
        self.root_status_changed.emit(root_logged_in)

        if root_logged_in:
            self.logger.info("Senha root atualizada em memória - STATUS: LOGADO")
        else:
            self.logger.info("Senha root removida/limpa - STATUS: DESLOGADO")

    def update_status_metrics(self, packets: int, bytes_sec: int, uptime: str, alerts: int):
        """Atualiza métricas na barra de status."""
        self.status_bar.packets_label.setText(f"Pacotes: {packets}")

        if bytes_sec < 1024:
            bytes_str = f"{bytes_sec} B/s"
        elif bytes_sec < 1024 * 1024:
            bytes_str = f"{bytes_sec / 1024:.2f} KB/s"
        else:
            bytes_str = f"{bytes_sec / (1024 * 1024):.2f} MB/s"

        self.status_bar.bytes_label.setText(f"Bytes: {bytes_str}")
        self.status_bar.uptime_label.setText(f"Uptime: {uptime}")
        self.status_bar.alerts_label.setText(f"Alertas: {alerts}")

    def on_clear_instances(self):
        """Limpa todas as instâncias abertas do programa com confirmação."""
        reply = QMessageBox.question(
            self,
            "Encerrar Instâncias",
            "Deseja encerrar TODAS as instâncias abertas do programa?\n\nEsta ação não pode ser desfeita.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )

        if reply == QMessageBox.StandardButton.Yes:
            try:
                self.logger.info("Executando pkill para encerrar todas as instâncias...")
                subprocess.run(
                    ["pkill", "-f", "python3 -m gui_desktop.main"],
                    check=False
                )
                self.logger.info("Comando pkill executado com sucesso")
                QMessageBox.information(
                    self,
                    "Sucesso",
                    "Todas as instâncias foram encerradas.",
                    QMessageBox.StandardButton.Ok
                )
            except Exception as e:
                self.logger.error(f"Erro ao executar pkill: {e}")
                QMessageBox.critical(
                    self,
                    "Erro",
                    f"Erro ao encerrar instâncias:\n{str(e)}",
                    QMessageBox.StandardButton.Ok
                )
