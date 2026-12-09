import os
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QLineEdit, QComboBox, QProgressBar, QGroupBox, QGridLayout,
    QFileDialog, QTextEdit, QApplication, QMessageBox
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont, QColor


class TabGPUCracking(QWidget):
    """Tab de quebra de senhas com GPU."""

    # Signals
    cracking_started = pyqtSignal(str, str)  # handshake, wordlist
    cracking_stopped = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.init_ui()

    def __del__(self):
        """Cleanup de signals."""
        try:
            self.btn_start.clicked.disconnect()
            self.btn_stop.clicked.disconnect()
        except RuntimeError:
            pass
        
    def init_ui(self):
        """Inicializa a interface."""
        layout = QVBoxLayout(self)
        layout.setSpacing(15)
        layout.setContentsMargins(20, 20, 20, 20)
        
        # Título
        title = QLabel("GPU Cracking - Quebra de Senhas")
        title_font = QFont()
        title_font.setPointSize(14)
        title_font.setBold(True)
        title.setFont(title_font)
        layout.addWidget(title)
        
        # Grupo: Seleção de arquivos
        input_group = QGroupBox("Entrada")
        input_layout = QGridLayout(input_group)
        input_layout.setSpacing(10)
        
        # Seletor Handshake PCAP
        input_layout.addWidget(QLabel("Handshake PCAP:"), 0, 0)
        h_handshake = QHBoxLayout()
        self.handshake_input = QLineEdit()
        self.handshake_input.setPlaceholderText("Selecione um arquivo .pcap/.hccapx")
        self.handshake_input.setReadOnly(True)
        h_handshake.addWidget(self.handshake_input)
        
        btn_browse_handshake = QPushButton("📂 Procurar...")
        btn_browse_handshake.setMaximumWidth(120)
        btn_browse_handshake.clicked.connect(self.on_browse_handshake)
        h_handshake.addWidget(btn_browse_handshake)
        input_layout.addLayout(h_handshake, 0, 1)
        
        # Seletor Wordlist
        input_layout.addWidget(QLabel("Wordlist:"), 1, 0)
        self.wordlist_combo = QComboBox()
        self.wordlist_combo.addItems([
            "rockyou.txt (14.3MB)",
            "10k-worst-passwords.txt",
            "1000000-password-seclists.txt",
            "fasttrack.txt",
            "personalizado...",
        ])
        input_layout.addWidget(self.wordlist_combo, 1, 1)
        
        layout.addWidget(input_group)
        
        # Grupo: Progresso
        progress_group = QGroupBox("Progresso")
        progress_layout = QVBoxLayout(progress_group)
        
        # Progress bar
        progress_layout.addWidget(QLabel("Andamento:"))
        self.progress_bar = QProgressBar()
        self.progress_bar.setMinimum(0)
        self.progress_bar.setMaximum(100)
        self.progress_bar.setValue(0)
        self.progress_bar.setStyleSheet("""
            QProgressBar {
                border: 2px solid #bdc3c7;
                border-radius: 5px;
                text-align: center;
                height: 25px;
            }
            QProgressBar::chunk {
                background-color: #3498db;
            }
        """)
        progress_layout.addWidget(self.progress_bar)
        
        # Texto de progresso
        h_progress = QHBoxLayout()
        self.progress_label = QLabel("Pronto")
        progress_font = QFont()
        progress_font.setPointSize(10)
        self.progress_label.setFont(progress_font)
        h_progress.addWidget(self.progress_label)
        h_progress.addStretch()
        progress_layout.addLayout(h_progress)
        
        layout.addWidget(progress_group)
        
        # Grupo: Stats GPU
        stats_group = QGroupBox("Estatísticas GPU")
        stats_layout = QGridLayout(stats_group)
        stats_layout.setSpacing(10)
        
        # GPU Usage
        stats_layout.addWidget(QLabel("Uso de GPU:"), 0, 0)
        self.gpu_usage = QLabel("0%")
        gpu_font = QFont()
        gpu_font.setPointSize(11)
        gpu_font.setBold(True)
        self.gpu_usage.setFont(gpu_font)
        stats_layout.addWidget(self.gpu_usage, 0, 1)
        
        # GPU Temperature
        stats_layout.addWidget(QLabel("Temperatura:"), 1, 0)
        self.gpu_temp = QLabel("35°C")
        self.gpu_temp.setFont(gpu_font)
        stats_layout.addWidget(self.gpu_temp, 1, 1)
        
        # Senhas testadas/seg
        stats_layout.addWidget(QLabel("Senhas/seg:"), 2, 0)
        self.passwords_per_sec = QLabel("0")
        self.passwords_per_sec.setFont(gpu_font)
        stats_layout.addWidget(self.passwords_per_sec, 2, 1)
        
        # Tempo decorrido
        stats_layout.addWidget(QLabel("Tempo:"), 3, 0)
        self.elapsed_time = QLabel("00:00:00")
        self.elapsed_time.setFont(gpu_font)
        stats_layout.addWidget(self.elapsed_time, 3, 1)
        
        layout.addWidget(stats_group)
        
        # Grupo: Resultado
        result_group = QGroupBox("Resultado")
        result_layout = QVBoxLayout(result_group)
        
        self.result_text = QTextEdit()
        self.result_text.setReadOnly(True)
        self.result_text.setPlaceholderText("Senha encontrada será exibida aqui...")
        self.result_text.setMaximumHeight(80)
        result_layout.addWidget(self.result_text)
        
        layout.addWidget(result_group)
        
        # Grupo: Controles
        controls_group = QGroupBox("Controles")
        controls_layout = QHBoxLayout(controls_group)
        controls_layout.setSpacing(10)
        
        # Botão START
        self.btn_start = QPushButton("▶ INICIAR CRACKING")
        self.btn_start.setObjectName("btn_start")
        self.btn_start.setToolTip("Inicia processo de quebra de senha com GPU")
        self.btn_start.clicked.connect(self.on_start_cracking)
        controls_layout.addWidget(self.btn_start)

        # Botão STOP
        self.btn_stop = QPushButton("⏹ PARAR")
        self.btn_stop.setObjectName("btn_stop")
        self.btn_stop.setToolTip("Para processo de cracking em andamento")
        self.btn_stop.clicked.connect(self.on_stop_cracking)
        self.btn_stop.setEnabled(False)
        controls_layout.addWidget(self.btn_stop)
        
        # Botão Copiar Resultado
        btn_copy_result = QPushButton("📋 Copiar Senha")
        btn_copy_result.setToolTip("Copia senha encontrada para a área de transferência")
        btn_copy_result.clicked.connect(self.on_copy_result)
        controls_layout.addWidget(btn_copy_result)
        
        controls_layout.addStretch()
        
        layout.addWidget(controls_group)

        # Stretch
        layout.addStretch()

        # Configurar tab order (acessibilidade)
        self.setTabOrder(self.handshake_input, btn_browse_handshake)
        self.setTabOrder(btn_browse_handshake, self.wordlist_combo)
        self.setTabOrder(self.wordlist_combo, self.btn_start)
        self.setTabOrder(self.btn_start, self.btn_stop)
        self.setTabOrder(self.btn_stop, btn_copy_result)

        self.selected_handshake = None
    
    def on_browse_handshake(self):
        """Abre diálogo para selecionar handshake com validação."""
        file_dialog = QFileDialog()
        file_path, _ = file_dialog.getOpenFileName(
            self,
            "Selecione arquivo de handshake",
            "",
            "PCAP Files (*.pcap *.pcapng);;HCCAPX Files (*.hccapx);;All Files (*)"
        )

        if file_path:
            # Validar se arquivo existe
            if not os.path.isfile(file_path):
                QMessageBox.critical(self, "Erro", f"Arquivo não encontrado: {file_path}")
                self.handshake_input.setText("")
                self.selected_handshake = None
                return

            # Validar extensão
            valid_extensions = ('.pcap', '.pcapng', '.hccapx')
            if not file_path.lower().endswith(valid_extensions):
                QMessageBox.warning(
                    self,
                    "Aviso",
                    f"Arquivo com extensão incomum. Extensões esperadas: {', '.join(valid_extensions)}"
                )

            # Validar tamanho mínimo (1KB)
            file_size = os.path.getsize(file_path)
            if file_size < 1024:
                QMessageBox.warning(self, "Aviso", "Arquivo muito pequeno (< 1KB). Pode estar corrompido.")

            self.selected_handshake = file_path
            # Mostra nome e tamanho do arquivo
            size_mb = file_size / (1024 * 1024)
            self.handshake_input.setText(f"{os.path.basename(file_path)} ({size_mb:.2f}MB)")
    
    def on_start_cracking(self):
        """Inicia o cracking com validações."""
        # Validar handshake
        if not self.selected_handshake:
            QMessageBox.critical(self, "Erro", "Selecione um arquivo de handshake primeiro!")
            return

        # Validar se arquivo ainda existe
        if not os.path.isfile(self.selected_handshake):
            QMessageBox.critical(self, "Erro", f"Arquivo de handshake não encontrado: {self.selected_handshake}")
            self.selected_handshake = None
            self.handshake_input.setText("")
            return

        # Validar wordlist
        wordlist_text = self.wordlist_combo.currentText()

        # Se for wordlist personalizada, validar se existe
        if "personalizado" not in wordlist_text and not os.path.isfile(wordlist_text):
            QMessageBox.critical(self, "Erro", f"Wordlist não encontrada: {wordlist_text}")
            return

        # Confirmação antes de iniciar
        reply = QMessageBox.information(
            self,
            "Iniciar Cracking",
            f"Handshake: {os.path.basename(self.selected_handshake)}\n"
            f"Wordlist: {wordlist_text}\n\n"
            f"Deseja continuar?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes
        )

        if reply != QMessageBox.StandardButton.Yes:
            return

        # Atualiza UI com disabled states
        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self.handshake_input.setEnabled(False)
        self.wordlist_combo.setEnabled(False)
        self.channel_slider.setEnabled(False) if hasattr(self, 'channel_slider') else None

        # Atualiza labels
        self.progress_label.setText("Inicializando GPU...")
        self.progress_bar.setValue(0)
        self.result_text.setText("Cracking em andamento...")
        self.result_text.setStyleSheet("")

        # Emite signal
        self.cracking_started.emit(self.selected_handshake, wordlist_text)
    
    def on_stop_cracking(self):
        """Para o cracking."""
        # Atualiza UI
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.handshake_input.setEnabled(True)
        self.wordlist_combo.setEnabled(True)
        
        self.progress_label.setText("Parado")
        self.cracking_stopped.emit()
    
    def on_copy_result(self):
        """Copia resultado."""
        clipboard = QApplication.clipboard()
        clipboard.setText(self.result_text.toPlainText())
    
    def update_progress(self, percentage: int, speed: int, elapsed: str):
        """Atualiza barra de progresso e stats."""
        self.progress_bar.setValue(percentage)
        self.progress_label.setText(f"{percentage}% - {speed} senhas/seg")
        self.passwords_per_sec.setText(str(speed))
        self.elapsed_time.setText(elapsed)
    
    def update_gpu_stats(self, usage: int, temp: float):
        """Atualiza stats da GPU."""
        self.gpu_usage.setText(f"{usage}%")
        self.gpu_temp.setText(f"{temp:.1f}°C")
        
        # Muda cor baseado em temperatura
        if temp > 80:
            self.gpu_temp.setStyleSheet("color: #e74c3c; font-weight: bold;")
        elif temp > 60:
            self.gpu_temp.setStyleSheet("color: #f39c12; font-weight: bold;")
        else:
            self.gpu_temp.setStyleSheet("color: #27ae60; font-weight: bold;")
    
    def set_result(self, password: str, success: bool):
        """Define resultado do cracking."""
        if success:
            self.result_text.setText(f"✓ SENHA ENCONTRADA:\n{password}")
            self.result_text.setStyleSheet("background-color: #d5f4e6;")
        else:
            self.result_text.setText("✗ Senha não encontrada na wordlist")
            self.result_text.setStyleSheet("background-color: #fadbd8;")
