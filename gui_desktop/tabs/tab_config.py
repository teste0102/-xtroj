from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QComboBox, QSlider, QCheckBox, QGroupBox, QGridLayout,
    QTextEdit, QSpinBox, QFileDialog, QLineEdit, QMessageBox
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont, QColor


class TabConfiguracao(QWidget):
    """Tab de configurações da aplicação."""

    # Signals
    theme_changed = pyqtSignal(str)  # dark, light, auto
    font_changed = pyqtSignal(str, int)  # family, size
    auto_update_toggled = pyqtSignal(bool)
    cache_cleared = pyqtSignal()
    logs_exported = pyqtSignal()
    root_password_changed = pyqtSignal(str)  # nova senha

    def __init__(self, parent=None):
        super().__init__(parent)
        self.init_ui()

    def on_forget_user_password(self):
        """Deleta senha de login salva."""
        reply = QMessageBox.question(
            self,
            "Confirmar",
            "Tem certeza que deseja deletar a senha de login salva?\n\nVocê será forçado a fazer login novamente.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )

        if reply == QMessageBox.StandardButton.Yes:
            try:
                from backend.user_auth import UserAuthManager
                user_auth = UserAuthManager()

                if user_auth.deletar_senha():
                    QMessageBox.information(self, "Sucesso", "Senha de login removida com segurança")
                    self.update_user_auth_status()
                else:
                    QMessageBox.warning(self, "Erro", "Falha ao deletar senha")
            except ImportError:
                QMessageBox.critical(self, "Erro", "Módulo user_auth não disponível")
            except Exception as e:
                QMessageBox.critical(self, "Erro", f"Erro: {str(e)}")

    def on_save_root_password(self):
        """Salva senha root criptografada."""
        senha = self.root_password_input.text().strip()

        if not senha:
            QMessageBox.warning(self, "Erro", "Digite uma senha antes de salvar")
            return

        try:
            from backend.root_auth import RootAuthManager
            root_auth = RootAuthManager()

            if root_auth.salvar_senha(senha):
                QMessageBox.information(
                    self,
                    "Sucesso",
                    "Senha root salva com segurança!\n\nArmazenada em: ~/.analisador/root_pass\n(Encriptada com Fernet)"
                )
                self.root_password_input.clear()
                self.update_root_status()
                self.root_password_changed.emit(senha)
            else:
                QMessageBox.critical(self, "Erro", "Falha ao salvar senha")
        except ImportError:
            QMessageBox.critical(self, "Erro", "Módulo root_auth não disponível")
        except Exception as e:
            QMessageBox.critical(self, "Erro", f"Erro ao salvar: {str(e)}")

    def on_test_root_connection(self):
        """Testa conexão sudo."""
        try:
            from backend.root_auth import RootAuthManager
            root_auth = RootAuthManager()

            # Se há senha no input, usa ela; senão usa a salva
            senha = self.root_password_input.text().strip()
            if not senha:
                senha = root_auth.carregar_senha()

            if not senha:
                QMessageBox.warning(self, "Erro", "Nenhuma senha fornecida")
                return

            sucesso, msg = root_auth.testar_conexao(senha)

            if sucesso:
                QMessageBox.information(self, "Sucesso", msg)
                self.update_root_status()
            else:
                QMessageBox.warning(self, "Erro", msg)
        except ImportError:
            QMessageBox.critical(self, "Erro", "Módulo root_auth não disponível")
        except Exception as e:
            QMessageBox.critical(self, "Erro", f"Erro: {str(e)}")

    def on_delete_root_password(self):
        """Deleta senha salva."""
        reply = QMessageBox.question(
            self,
            "Confirmar Deleção",
            "Tem certeza que deseja deletar a senha root salva?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )

        if reply == QMessageBox.StandardButton.Yes:
            try:
                from backend.root_auth import RootAuthManager
                root_auth = RootAuthManager()

                if root_auth.deletar_senha():
                    QMessageBox.information(self, "Sucesso", "Senha deletada com segurança")
                    self.update_root_status()
                    # Emitir signal para atualizar indicador de status
                    self.root_password_changed.emit("")
                else:
                    QMessageBox.warning(self, "Erro", "Falha ao deletar senha")
            except ImportError:
                QMessageBox.critical(self, "Erro", "Módulo root_auth não disponível")
            except Exception as e:
                QMessageBox.critical(self, "Erro", f"Erro: {str(e)}")

    def update_user_auth_status(self):
        """Atualiza o status da autenticação de usuário."""
        try:
            from backend.user_auth import UserAuthManager
            user_auth = UserAuthManager()

            if user_auth.tem_senha_salva():
                self.user_status_label.setText("● Status: Senha de login salva")
                self.user_status_label.setStyleSheet("color: #27ae60;")
            else:
                self.user_status_label.setText("● Status: Nenhuma senha salva")
                self.user_status_label.setStyleSheet("color: #95a5a6;")
        except ImportError:
            self.user_status_label.setText("● Status: Módulo não disponível")
            self.user_status_label.setStyleSheet("color: #e74c3c;")
        except Exception as e:
            self.user_status_label.setText(f"● Status: Erro ({str(e)[:30]})")
            self.user_status_label.setStyleSheet("color: #e74c3c;")

    def update_root_status(self):
        """Atualiza o status da autenticação root."""
        try:
            from backend.root_auth import RootAuthManager
            root_auth = RootAuthManager()

            if root_auth.tem_senha_salva():
                self.root_status_label.setText("● Status: Senha salva e disponível")
                self.root_status_label.setStyleSheet("color: #27ae60;")
            else:
                self.root_status_label.setText("● Status: Nenhuma senha salva")
                self.root_status_label.setStyleSheet("color: #95a5a6;")
        except ImportError:
            self.root_status_label.setText("● Status: Módulo não disponível")
            self.root_status_label.setStyleSheet("color: #e74c3c;")
        except Exception as e:
            self.root_status_label.setText(f"● Status: Erro ({str(e)[:30]})")
            self.root_status_label.setStyleSheet("color: #e74c3c;")

    def __del__(self):
        """Cleanup de signals."""
        try:
            self.theme_combo.currentTextChanged.disconnect()
            self.font_combo.currentTextChanged.disconnect()
            self.font_size_slider.valueChanged.disconnect()
            self.check_auto_update.stateChanged.disconnect()
        except RuntimeError:
            pass
        
    def init_ui(self):
        """Inicializa a interface."""
        layout = QVBoxLayout(self)
        layout.setSpacing(20)
        layout.setContentsMargins(25, 25, 25, 25)

        # Título
        title = QLabel("Configurações")
        title_font = QFont()
        title_font.setPointSize(14)
        title_font.setBold(True)
        title.setFont(title_font)
        layout.addWidget(title)

        # Separador visual
        separator = QLabel("")
        separator.setMaximumHeight(5)
        layout.addWidget(separator)

        # Grupo: Aparência
        appearance_group = QGroupBox("Aparência")
        appearance_group.setStyleSheet("QGroupBox { padding: 15px; }")
        appearance_layout = QGridLayout(appearance_group)
        appearance_layout.setSpacing(12)
        appearance_layout.setContentsMargins(10, 10, 10, 10)
        
        # Tema
        appearance_layout.addWidget(QLabel("Tema:"), 0, 0)
        self.theme_combo = QComboBox()
        self.theme_combo.addItems(["Escuro (Dark)", "Claro (Light)", "Automático"])
        self.theme_combo.setToolTip("Escolha o tema visual da aplicação")
        self.theme_combo.setMinimumWidth(300)
        self.theme_combo.currentTextChanged.connect(self.on_theme_changed)
        appearance_layout.addWidget(self.theme_combo, 0, 1)

        # Fonte - Família
        appearance_layout.addWidget(QLabel("Fonte:"), 1, 0)
        self.font_combo = QComboBox()
        self.font_combo.addItems([
            "Segoe UI",
            "Arial",
            "Helvetica",
            "Courier New",
            "Consolas",
            "Monaco"
        ])
        self.font_combo.setMinimumWidth(300)
        self.font_combo.currentTextChanged.connect(self.on_font_changed)
        appearance_layout.addWidget(self.font_combo, 1, 1)
        
        # Tamanho da fonte
        appearance_layout.addWidget(QLabel("Tamanho da Fonte:"), 2, 0)
        h_font_size = QHBoxLayout()
        self.font_size_slider = QSlider(Qt.Orientation.Horizontal)
        self.font_size_slider.setMinimum(8)
        self.font_size_slider.setMaximum(16)
        self.font_size_slider.setValue(11)
        self.font_size_slider.setTickPosition(QSlider.TickPosition.TicksBelow)
        self.font_size_slider.setTickInterval(1)
        self.font_size_slider.valueChanged.connect(self.on_font_changed)
        h_font_size.addWidget(self.font_size_slider)
        
        self.font_size_label = QLabel("11pt")
        self.font_size_label.setMaximumWidth(50)
        h_font_size.addWidget(self.font_size_label)
        appearance_layout.addLayout(h_font_size, 2, 1)
        
        layout.addWidget(appearance_group)

        # Grupo: Comportamento
        behavior_group = QGroupBox("Comportamento")
        behavior_group.setStyleSheet("QGroupBox { padding: 15px; }")
        behavior_layout = QGridLayout(behavior_group)
        behavior_layout.setSpacing(12)
        behavior_layout.setContentsMargins(10, 10, 10, 10)
        
        # Atualizar automático
        self.check_auto_update = QCheckBox("Atualizar dados automaticamente")
        self.check_auto_update.setChecked(True)
        self.check_auto_update.stateChanged.connect(self.on_auto_update_toggled)
        behavior_layout.addWidget(self.check_auto_update, 0, 0, 1, 2)
        
        # Intervalo de atualização
        behavior_layout.addWidget(QLabel("Intervalo (segundos):"), 1, 0)
        self.update_interval = QSpinBox()
        self.update_interval.setMinimum(1)
        self.update_interval.setMaximum(60)
        self.update_interval.setValue(2)
        behavior_layout.addWidget(self.update_interval, 1, 1)
        
        # Notificações
        self.check_notifications = QCheckBox("Habilitar notificações")
        self.check_notifications.setChecked(True)
        behavior_layout.addWidget(self.check_notifications, 2, 0, 1, 2)
        
        # Confirmar antes de deletar
        self.check_confirm_delete = QCheckBox("Confirmar antes de deletar")
        self.check_confirm_delete.setChecked(True)
        behavior_layout.addWidget(self.check_confirm_delete, 3, 0, 1, 2)
        
        layout.addWidget(behavior_group)

        # Grupo: Autenticação de Usuário
        user_auth_group = QGroupBox("Autenticação de Usuário")
        user_auth_group.setStyleSheet("QGroupBox { padding: 15px; }")
        user_auth_layout = QHBoxLayout(user_auth_group)
        user_auth_layout.setSpacing(15)
        user_auth_layout.setContentsMargins(10, 10, 10, 10)

        self.user_status_label = QLabel("● Status: Senha de login salva")
        self.user_status_label.setStyleSheet("color: #27ae60;")
        user_auth_layout.addWidget(self.user_status_label)

        btn_forget_password = QPushButton("🔑 Esquecer Senha de Login")
        btn_forget_password.setToolTip("Remove a senha de login salva e força re-autenticação")
        btn_forget_password.setMinimumWidth(250)
        btn_forget_password.clicked.connect(self.on_forget_user_password)
        user_auth_layout.addWidget(btn_forget_password)

        user_auth_layout.addStretch()
        layout.addWidget(user_auth_group)

        # Grupo: Autenticação Root
        auth_group = QGroupBox("Autenticação Root")
        auth_group.setStyleSheet("QGroupBox { padding: 15px; }")
        auth_layout = QGridLayout(auth_group)
        auth_layout.setSpacing(12)
        auth_layout.setContentsMargins(10, 10, 10, 10)

        # Campo de entrada de senha
        auth_layout.addWidget(QLabel("Senha Root:"), 0, 0)
        self.root_password_input = QLineEdit()
        self.root_password_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.root_password_input.setPlaceholderText("Digite sua senha root (salva localmente de forma segura)")
        self.root_password_input.setToolTip("Senha será criptografada com Fernet")
        self.root_password_input.setMinimumWidth(350)
        self.root_password_input.setMinimumHeight(40)
        auth_layout.addWidget(self.root_password_input, 0, 1)

        # Botão Salvar Senha
        btn_save_root_pass = QPushButton("💾 Salvar Senha")
        btn_save_root_pass.setToolTip("Salva a senha root criptografada em ~/.analisador/root_pass")
        btn_save_root_pass.setMinimumWidth(200)
        btn_save_root_pass.clicked.connect(self.on_save_root_password)
        auth_layout.addWidget(btn_save_root_pass, 1, 0)

        # Botão Testar Conexão
        btn_test_root_connection = QPushButton("🔗 Testar Conexão")
        btn_test_root_connection.setToolTip("Testa a conexão sudo com a senha salva")
        btn_test_root_connection.setMinimumWidth(200)
        btn_test_root_connection.clicked.connect(self.on_test_root_connection)
        auth_layout.addWidget(btn_test_root_connection, 1, 1)

        # Label de status
        self.root_status_label = QLabel("● Status: Nenhuma senha salva")
        self.root_status_label.setStyleSheet("color: #95a5a6;")
        auth_layout.addWidget(self.root_status_label, 2, 0, 1, 2)

        # Botão deletar senha
        btn_delete_root_pass = QPushButton("🗑️ Deletar Senha")
        btn_delete_root_pass.setToolTip("Remove a senha salva")
        btn_delete_root_pass.setMinimumWidth(200)
        btn_delete_root_pass.clicked.connect(self.on_delete_root_password)
        auth_layout.addWidget(btn_delete_root_pass, 3, 0, 1, 2)

        layout.addWidget(auth_group)

        # Grupo: Cache e Limpeza
        cache_group = QGroupBox("Cache e Limpeza")
        cache_group.setStyleSheet("QGroupBox { padding: 15px; }")
        cache_layout = QHBoxLayout(cache_group)
        cache_layout.setSpacing(15)
        cache_layout.setContentsMargins(10, 10, 10, 10)

        btn_clear_cache = QPushButton("🗑️ Limpar Cache")
        btn_clear_cache.setToolTip("Remove dados em cache da aplicação (não pode ser desfeito)")
        btn_clear_cache.setMinimumWidth(200)
        btn_clear_cache.clicked.connect(self.on_clear_cache)
        cache_layout.addWidget(btn_clear_cache)

        btn_clear_logs = QPushButton("📋 Limpar Logs")
        btn_clear_logs.setToolTip("Deleta todos os logs da aplicação permanentemente")
        btn_clear_logs.setMinimumWidth(200)
        btn_clear_logs.clicked.connect(self.on_clear_logs)
        cache_layout.addWidget(btn_clear_logs)

        btn_reset_config = QPushButton("🔄 Restaurar Padrões")
        btn_reset_config.setToolTip("Restaura todas as configurações para valores padrão")
        btn_reset_config.setMinimumWidth(200)
        btn_reset_config.clicked.connect(self.on_reset_config)
        cache_layout.addWidget(btn_reset_config)

        cache_layout.addStretch()

        layout.addWidget(cache_group)
        
        # Grupo: Logs
        logs_group = QGroupBox("Visualizador de Logs")
        logs_group.setStyleSheet("QGroupBox { padding: 15px; }")
        logs_layout = QVBoxLayout(logs_group)
        logs_layout.setSpacing(12)
        logs_layout.setContentsMargins(10, 10, 10, 10)

        self.logs_viewer = QTextEdit()
        self.logs_viewer.setReadOnly(True)
        self.logs_viewer.setPlaceholderText("Logs da aplicação aparecem aqui...")
        self.logs_viewer.setMinimumHeight(200)
        logs_layout.addWidget(self.logs_viewer)

        # Botões de ação para logs
        h_logs_buttons = QHBoxLayout()
        h_logs_buttons.setSpacing(12)

        btn_export_logs = QPushButton("📥 Exportar Logs")
        btn_export_logs.setToolTip("Exporta logs para arquivo de texto")
        btn_export_logs.setMinimumWidth(180)
        btn_export_logs.clicked.connect(self.on_export_logs)
        h_logs_buttons.addWidget(btn_export_logs)

        btn_refresh_logs = QPushButton("🔄 Atualizar")
        btn_refresh_logs.setToolTip("Recarrega logs do backend")
        btn_refresh_logs.setMinimumWidth(180)
        btn_refresh_logs.clicked.connect(self.on_refresh_logs)
        h_logs_buttons.addWidget(btn_refresh_logs)

        h_logs_buttons.addStretch()
        logs_layout.addLayout(h_logs_buttons)

        layout.addWidget(logs_group)

        # Stretch
        layout.addStretch()

        # Atualizar status de autenticação
        self.update_user_auth_status()
        self.update_root_status()
    
    def on_theme_changed(self):
        """Altera tema."""
        theme_text = self.theme_combo.currentText()
        if "Escuro" in theme_text:
            theme = "dark"
        elif "Claro" in theme_text:
            theme = "light"
        else:
            theme = "auto"
        self.theme_changed.emit(theme)
    
    def on_font_changed(self):
        """Altera fonte."""
        font_family = self.font_combo.currentText()
        font_size = self.font_size_slider.value()
        self.font_size_label.setText(f"{font_size}pt")
        self.font_changed.emit(font_family, font_size)
    
    def on_auto_update_toggled(self):
        """Alterna atualização automática."""
        self.auto_update_toggled.emit(self.check_auto_update.isChecked())
        self.update_interval.setEnabled(self.check_auto_update.isChecked())
    
    def on_clear_cache(self):
        """Limpa cache."""
        from PyQt6.QtWidgets import QMessageBox
        reply = QMessageBox.question(
            self,
            "Limpar Cache",
            "Tem certeza? Esta ação não pode ser desfeita.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            self.cache_cleared.emit()
            QMessageBox.information(self, "Cache Limpo", "Cache foi limpo com sucesso!")
    
    def on_clear_logs(self):
        """Limpa logs."""
        from PyQt6.QtWidgets import QMessageBox
        reply = QMessageBox.question(
            self,
            "Limpar Logs",
            "Tem certeza? Os logs serão permanentemente deletados.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            self.logs_viewer.clear()
            QMessageBox.information(self, "Logs Limpos", "Logs foram limpos com sucesso!")
    
    def on_reset_config(self):
        """Restaura configurações padrão."""
        from PyQt6.QtWidgets import QMessageBox
        reply = QMessageBox.question(
            self,
            "Restaurar Padrões",
            "Restaurar todas as configurações para os padrões?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            self.theme_combo.setCurrentIndex(0)
            self.font_combo.setCurrentIndex(0)
            self.font_size_slider.setValue(11)
            self.check_auto_update.setChecked(True)
            self.update_interval.setValue(2)
            self.check_notifications.setChecked(True)
            self.check_confirm_delete.setChecked(True)
            QMessageBox.information(self, "Concluído", "Configurações restauradas para padrões!")
    
    def on_export_logs(self):
        """Exporta logs para arquivo."""
        file_dialog = QFileDialog()
        file_path, _ = file_dialog.getSaveFileName(
            self,
            "Salvar Logs",
            "",
            "Text Files (*.txt);;Log Files (*.log);;All Files (*)"
        )
        
        if file_path:
            try:
                with open(file_path, 'w') as f:
                    f.write(self.logs_viewer.toPlainText())
                from PyQt6.QtWidgets import QMessageBox
                QMessageBox.information(self, "Sucesso", f"Logs exportados para:\n{file_path}")
                self.logs_exported.emit()
            except Exception as e:
                from PyQt6.QtWidgets import QMessageBox
                QMessageBox.critical(self, "Erro", f"Erro ao exportar logs:\n{str(e)}")
    
    def on_refresh_logs(self):
        """Atualiza logs."""
        # Placeholder - normalmente buscaria logs do backend
        pass
    
    def add_log(self, message: str):
        """Adiciona mensagem aos logs."""
        import datetime
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_line = f"[{timestamp}] {message}"
        
        current_text = self.logs_viewer.toPlainText()
        new_text = current_text + "\n" + log_line
        
        # Limita a 1000 linhas
        lines = new_text.split("\n")
        if len(lines) > 1000:
            lines = lines[-1000:]
            new_text = "\n".join(lines)
        
        self.logs_viewer.setText(new_text)
        
        # Scroll para o final
        self.logs_viewer.verticalScrollBar().setValue(
            self.logs_viewer.verticalScrollBar().maximum()
        )
