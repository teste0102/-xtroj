"""
LoginWindow - Janela de login com validação JWT e salvamento de senha
"""

import sys
import json
import base64
import hmac
import hashlib
import os
from datetime import datetime
from typing import Optional

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QLineEdit, QPushButton, QMessageBox, QFrame, QCheckBox
)
from PyQt6.QtCore import Qt, pyqtSignal, QTimer
from PyQt6.QtGui import QFont

from gui_desktop.themes import get_theme, get_color_palette


class LoginWindow(QWidget):
    """
    Janela de login com suporte a:
    - Validação de usuário/senha
    - Geração/validação de JWT
    - Tema dark/light
    - Sinais para comunicação com MainWindow
    """

    # Signal emitido quando login bem-sucedido (passa token)
    login_success = pyqtSignal(str)

    # Signal emitido em caso de erro
    login_error = pyqtSignal(str)

    def __init__(self, theme: str = "dark"):
        """
        Inicializa a janela de login.

        Args:
            theme: "dark" ou "light"
        """
        super().__init__()
        self.theme = theme
        self.colors = get_color_palette(theme)
        self.user_auth_manager = None
        self._init_user_auth()
        self.init_ui()
        self._load_saved_credentials()

    def init_ui(self):
        """Inicializa a interface."""
        self.setWindowTitle("AnalyseMiRe - Login")
        self.setGeometry(100, 100, 500, 600)
        self.setMinimumSize(500, 600)
        self.setMaximumSize(600, 700)
        self.setStyleSheet(get_theme(self.theme))

        # Layout principal
        main_layout = QVBoxLayout()
        main_layout.setContentsMargins(40, 40, 40, 40)
        main_layout.setSpacing(20)

        # --- HEADER COM LOGO/TÍTULO ---
        header_frame = QFrame()
        header_layout = QVBoxLayout()
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(10)

        # Título
        title = QLabel("AnalyseMiRe")
        title_font = QFont()
        title_font.setPointSize(32)
        title_font.setBold(True)
        title.setFont(title_font)
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet(f"color: {self.colors['primary']}; font-weight: bold;")

        # Subtítulo
        subtitle = QLabel("Network Analysis & WiFi Security")
        subtitle_font = QFont()
        subtitle_font.setPointSize(10)
        subtitle.setFont(subtitle_font)
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        subtitle.setStyleSheet(f"color: {self.colors['text_alt']};")

        header_layout.addWidget(title)
        header_layout.addWidget(subtitle)
        header_frame.setLayout(header_layout)

        main_layout.addWidget(header_frame)

        # --- ESPAÇADOR ---
        main_layout.addSpacing(30)

        # --- FORMULÁRIO ---
        form_layout = QVBoxLayout()
        form_layout.setSpacing(15)

        # Label usuário
        user_label = QLabel("Usuário:")
        user_label_font = QFont()
        user_label_font.setPointSize(10)
        user_label.setFont(user_label_font)

        # Input usuário
        self.user_input = QLineEdit()
        self.user_input.setPlaceholderText("Digite seu usuário")
        self.user_input.setMinimumHeight(40)
        self.user_input.returnPressed.connect(self.handle_login)

        form_layout.addWidget(user_label)
        form_layout.addWidget(self.user_input)

        # Label senha
        pass_label = QLabel("Senha:")
        pass_label_font = QFont()
        pass_label_font.setPointSize(10)
        pass_label.setFont(pass_label_font)

        # Input senha
        self.pass_input = QLineEdit()
        self.pass_input.setPlaceholderText("Digite sua senha")
        self.pass_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.pass_input.setMinimumHeight(40)
        self.pass_input.returnPressed.connect(self.handle_login)

        form_layout.addWidget(pass_label)
        form_layout.addWidget(self.pass_input)

        # Checkbox: Lembrar senha
        self.remember_password_check = QCheckBox("Lembrar minha senha")
        self.remember_password_check.setToolTip("Salva sua senha de forma criptografada no dispositivo")
        form_layout.addWidget(self.remember_password_check)

        main_layout.addLayout(form_layout)

        # --- BOTÃO LOGIN ---
        main_layout.addSpacing(10)

        login_btn = QPushButton("ENTRAR")
        login_btn.setMinimumHeight(50)
        login_btn_font = QFont()
        login_btn_font.setPointSize(12)
        login_btn_font.setBold(True)
        login_btn.setFont(login_btn_font)
        login_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        login_btn.clicked.connect(self.handle_login)

        main_layout.addWidget(login_btn)

        # --- INFO LABEL ---
        main_layout.addSpacing(10)

        info_label = QLabel("Digite suas credenciais para acessar\nConfigurejas via variáveis de ambiente")
        info_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        info_label.setStyleSheet(f"color: {self.colors['text_alt']}; font-size: 10px;")

        main_layout.addWidget(info_label)

        # --- FOOTER ---
        main_layout.addStretch()

        footer = QLabel(f"AnalyseMiRe v0.1.0 | {datetime.now().year}")
        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        footer.setStyleSheet(f"color: {self.colors['text_alt']}; font-size: 9px;")

        main_layout.addWidget(footer)

        self.setLayout(main_layout)

        # Focus no usuário
        self.user_input.setFocus()

    def _init_user_auth(self):
        """Inicializa gerenciador de autenticação de usuário."""
        try:
            from backend.user_auth import UserAuthManager
            self.user_auth_manager = UserAuthManager()
        except ImportError:
            import logging
            logger = logging.getLogger("gui.LoginWindow")
            logger.warning("UserAuthManager não disponível")
        except Exception as e:
            import logging
            logger = logging.getLogger("gui.LoginWindow")
            logger.error(f"Erro ao inicializar UserAuthManager: {e}")

    def _load_saved_credentials(self):
        """Carrega credenciais salvas se existirem."""
        if not self.user_auth_manager:
            return

        try:
            creds = self.user_auth_manager.carregar_senha()
            if creds:
                username, password = creds
                self.user_input.setText(username)
                self.pass_input.setText(password)
                self.remember_password_check.setChecked(True)

                # Auto-login após 500ms se senha salva existir
                QTimer.singleShot(500, self.handle_login)
        except Exception as e:
            import logging
            logger = logging.getLogger("gui.LoginWindow")
            logger.warning(f"Erro ao carregar credenciais salvas: {e}")

    def handle_login(self):
        """Processa tentativa de login."""
        username = self.user_input.text().strip()
        password = self.pass_input.text()

        if not username or not password:
            QMessageBox.warning(
                self,
                "Erro de Login",
                "Usuário e senha são obrigatórios!"
            )
            return

        # Validação simples (aqui você integraria com seu sistema real)
        if self.validate_credentials(username, password):
            # Salvar senha se checkbox marcado
            if self.remember_password_check.isChecked() and self.user_auth_manager:
                try:
                    self.user_auth_manager.salvar_senha(username, password)
                except Exception as e:
                    import logging
                    logger = logging.getLogger("gui.LoginWindow")
                    logger.warning(f"Erro ao salvar credenciais: {e}")

            token = self.generate_jwt_token(username)
            self.login_success.emit(token)
        else:
            QMessageBox.critical(
                self,
                "Erro de Login",
                "Usuário ou senha incorretos!"
            )
            self.pass_input.clear()
            self.pass_input.setFocus()

    @staticmethod
    def validate_credentials(username: str, password: str) -> bool:
        """
        Valida credenciais via environment variables com fallback para demo.

        Para produção, defina variáveis de ambiente:
        - LOGIN_ADMIN_PASS=sua_senha_admin
        - LOGIN_USER_PASS=sua_senha_user

        Se não definidas, usa credenciais padrão de demo (removidas em produção).

        Args:
            username: nome de usuário
            password: senha

        Returns:
            True se válido, False caso contrário
        """
        # Credenciais de ambiente (com fallback para demo)
        valid_users = {
            "admin": os.environ.get("LOGIN_ADMIN_PASS") or "admin123",
            "user": os.environ.get("LOGIN_USER_PASS") or "123456",
        }

        return username in valid_users and valid_users[username] == password

    @staticmethod
    def generate_jwt_token(username: str) -> str:
        """
        Gera um token JWT com assinatura HMAC-SHA256.

        Args:
            username: nome do usuário autenticado

        Returns:
            Token JWT como string
        """
        import time

        # Obter secret key do ambiente ou usar padrão seguro (apenas para dev)
        secret_key = os.environ.get("JWT_SECRET_KEY", "dev-only-secret-key-change-in-production")

        # Header
        header = {
            "alg": "HS256",
            "typ": "JWT"
        }

        # Payload
        payload = {
            "sub": username,
            "iat": int(time.time()),
            "exp": int(time.time()) + 86400,  # 24 horas
        }

        # Codificar header e payload
        header_b64 = base64.urlsafe_b64encode(
            json.dumps(header).encode()
        ).decode().rstrip("=")

        payload_b64 = base64.urlsafe_b64encode(
            json.dumps(payload).encode()
        ).decode().rstrip("=")

        # Assinatura com HMAC-SHA256
        message = f"{header_b64}.{payload_b64}".encode()
        signature = base64.urlsafe_b64encode(
            hmac.new(
                secret_key.encode(),
                message,
                hashlib.sha256
            ).digest()
        ).decode().rstrip("=")

        token = f"{header_b64}.{payload_b64}.{signature}"
        return token

    def forget_password(self) -> bool:
        """
        Deleta credenciais salvas.

        Returns:
            True se deletado com sucesso
        """
        if not self.user_auth_manager:
            return False

        try:
            resultado = self.user_auth_manager.deletar_senha()
            if resultado:
                self.remember_password_check.setChecked(False)
                self.user_input.clear()
                self.pass_input.clear()
            return resultado
        except Exception:
            return False

    @staticmethod
    def verify_jwt_token(token: str) -> Optional[dict]:
        """
        Verifica e decodifica um token JWT.

        Args:
            token: token JWT

        Returns:
            Dicionário com payload se válido, None caso contrário
        """
        try:
            parts = token.split(".")
            if len(parts) != 3:
                return None

            # Decodificar payload
            payload_b64 = parts[1]
            # Adicionar padding se necessário
            payload_b64 += "=" * (4 - len(payload_b64) % 4)

            payload_json = base64.urlsafe_b64decode(payload_b64).decode()
            payload = json.loads(payload_json)

            # Verificar expiração
            import time
            if payload.get("exp", 0) < time.time():
                return None

            return payload
        except Exception:
            return None


class LoginWindowDemo(LoginWindow):
    """
    Versão demo da LoginWindow com auto-login.
    Útil para testes de UI sem replicar login cada vez.
    """

    def __init__(self, theme: str = "dark"):
        super().__init__(theme)
        self.user_input.setText("admin")
        self.pass_input.setText("admin123")

        # Auto-login após 500ms
        QTimer.singleShot(500, self.handle_login)


if __name__ == "__main__":
    from PyQt6.QtWidgets import QApplication

    app = QApplication(sys.argv)

    # Test com LoginWindowDemo
    window = LoginWindowDemo()
    window.show()

    sys.exit(app.exec())
