from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QComboBox, QGroupBox, QGridLayout, QMessageBox, QApplication,
    QSlider
)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal, QSize, QThread
from PyQt6.QtGui import QFont, QColor
from PyQt6.QtWidgets import QFrame
import logging
import time


class StatusLED(QFrame):
    """LED indicador de status com animação de pulso."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(QSize(20, 20))
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.is_live = False
        self.blink_state = False

        # Timer para animação de pulso
        self.blink_timer = QTimer()
        self.blink_timer.timeout.connect(self.toggle_blink)

    def __del__(self):
        """Cleanup do timer."""
        try:
            if hasattr(self, 'blink_timer') and self.blink_timer:
                try:
                    if self.blink_timer.isActive():
                        self.blink_timer.stop()
                except RuntimeError:
                    pass
                try:
                    self.blink_timer.timeout.disconnect()
                except RuntimeError:
                    pass
        except RuntimeError:
            # Widget pode ter sido deletado já
            pass

    def set_live(self, live: bool):
        """Ativa/desativa o LED."""
        self.is_live = live
        if live:
            self.blink_timer.start(500)  # Pulsa a cada 500ms
        else:
            self.blink_timer.stop()
            self.blink_state = False
            self.update()

    def toggle_blink(self):
        """Alterna estado de blink."""
        self.blink_state = not self.blink_state
        self.update()

    def paintEvent(self, event):
        """Desenha o LED."""
        from PyQt6.QtGui import QPainter, QBrush
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        # Cor baseada em estado
        if self.is_live:
            color = QColor(0, 255, 0) if self.blink_state else QColor(0, 150, 0)
        else:
            color = QColor(100, 100, 100)

        # Preenche círculo corretamente com brush
        painter.setBrush(QBrush(color))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(2, 2, 16, 16)


class TabEscuta(QWidget):
    """Tab de captura de pacotes com filtros BPF e integração com backend."""

    # Signals para comunicação com backend
    capture_started = pyqtSignal(str, str)  # interface, bpf_filter
    capture_stopped = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.logger = logging.getLogger("gui.TabEscuta")

        # Backend
        self.gerenciador_captura = None
        self.capture_worker = None
        self.capture_thread = None
        self.demo_mode = False

        # Métricas
        self.last_packets = 0
        self.last_bytes = 0
        self.last_update_time = time.time()
        self.stats_timer = QTimer()
        self.stats_timer.timeout.connect(self.update_stats)

        # Demo mode
        self.demo_packets = 0
        self.demo_bytes = 0

        self.init_backend()
        self.init_ui()

    def __del__(self):
        """Cleanup de signals e timers."""
        try:
            self.stop_capture()
        except RuntimeError:
            pass

        # Parar timer de stats com verificação segura
        try:
            if hasattr(self, 'stats_timer') and self.stats_timer:
                if self.stats_timer.isActive():
                    self.stats_timer.stop()
        except RuntimeError:
            pass

        # Desconectar signals
        try:
            self.btn_start.clicked.disconnect()
            self.btn_stop.clicked.disconnect()
        except RuntimeError:
            pass

        # Parar LED com verificação segura
        try:
            if hasattr(self, 'led_status') and self.led_status:
                if self.led_status.blink_timer and self.led_status.blink_timer.isActive():
                    self.led_status.blink_timer.stop()
        except RuntimeError:
            pass

    def init_backend(self):
        """Inicializa gerenciador de captura do backend."""
        try:
            import logging as backend_logging
            from backend.analisador_core import Analisador, GerenciadorCaptura
            from pathlib import Path
            import tempfile

            # Criar logger para backend
            backend_log = backend_logging.getLogger("backend.capture")

            # Criar analisador e gerenciador
            analisador = Analisador()
            pasta_base = Path(tempfile.gettempdir()) / "analisador_escuta_gui"
            pasta_base.mkdir(exist_ok=True, parents=True)

            self.gerenciador_captura = GerenciadorCaptura(
                analisador=analisador,
                pasta_base=pasta_base,
                log=backend_log,
                console_pacotes=False
            )
            self.logger.info("GerenciadorCaptura inicializado com sucesso")

        except Exception as e:
            self.logger.warning(f"Falha ao inicializar backend: {e}. Usando modo demo.")
            self.demo_mode = True
        
    def load_interfaces(self):
        """Carrega interfaces reais do sistema ou dados demo."""
        interfaces = ["any"]  # 'any' sempre disponível

        try:
            if self.gerenciador_captura and not self.demo_mode:
                ifaces = self.gerenciador_captura.interfaces()
                interfaces = [i["nome"] for i in ifaces if i.get("ativa")]
                if not interfaces:
                    # Se nenhuma ativa, mostrar todas
                    interfaces = [i["nome"] for i in ifaces]
                self.logger.info(f"Interfaces carregadas: {interfaces}")
            else:
                # Modo demo
                interfaces.extend(["eth0", "wlan0", "wlan1", "docker0"])
                self.logger.info("Usando interfaces de demo")
        except Exception as e:
            self.logger.warning(f"Erro ao carregar interfaces: {e}. Usando demo.")
            interfaces.extend(["eth0", "wlan0", "wlan1"])

        return sorted(set(interfaces))

    def init_ui(self):
        """Inicializa a interface."""
        layout = QVBoxLayout(self)
        layout.setSpacing(15)
        layout.setContentsMargins(20, 20, 20, 20)

        # Título
        title = QLabel("Captura de Pacotes WiFi")
        title_font = QFont()
        title_font.setPointSize(14)
        title_font.setBold(True)
        title.setFont(title_font)
        layout.addWidget(title)

        # Modo demo indicator
        if self.demo_mode:
            demo_label = QLabel("⚠ Modo Demo - Backend não disponível")
            demo_label.setStyleSheet("color: #f39c12; font-weight: bold;")
            layout.addWidget(demo_label)

        # Grupo: Configurações de captura
        config_group = QGroupBox("Configurações")
        config_layout = QGridLayout(config_group)
        config_layout.setSpacing(10)

        # Seletor de interface
        config_layout.addWidget(QLabel("Interface de Rede:"), 0, 0)
        self.interface_combo = QComboBox()
        interfaces = self.load_interfaces()
        self.interface_combo.addItems(interfaces)
        self.interface_combo.setToolTip("Selecione a interface de rede para capturar pacotes")
        self.interface_combo.setMinimumWidth(300)
        self.interface_combo.setMinimumHeight(40)
        config_layout.addWidget(self.interface_combo, 0, 1)

        # Filtro BPF
        config_layout.addWidget(QLabel("Filtro BPF:"), 1, 0)
        self.bpf_filter = QLineEdit()
        self.bpf_filter.setPlaceholderText("Ex: tcp port 80 or udp port 53")
        self.bpf_filter.setToolTip("Berkeley Packet Filter (BPF) para filtrar pacotes capturados")
        self.bpf_filter.setMinimumWidth(400)
        self.bpf_filter.setMinimumHeight(40)
        config_layout.addWidget(self.bpf_filter, 1, 1)

        # Canal WiFi (slider)
        config_layout.addWidget(QLabel("Canal WiFi:"), 2, 0)
        channel_layout = QHBoxLayout()
        self.channel_slider = QSlider(Qt.Orientation.Horizontal)
        self.channel_slider.setMinimum(1)
        self.channel_slider.setMaximum(14)
        self.channel_slider.setValue(6)
        self.channel_slider.setTickPosition(QSlider.TickPosition.TicksBelow)
        self.channel_slider.setTickInterval(1)
        self.channel_slider.setToolTip("Selecione o canal WiFi (1-14)")
        self.channel_slider.setMaximumWidth(300)
        self.channel_label = QLabel("6 (2437 MHz)")
        self.channel_slider.valueChanged.connect(self.on_channel_changed)
        channel_layout.addWidget(self.channel_slider)
        channel_layout.addWidget(self.channel_label)
        channel_layout.addStretch()
        config_layout.addLayout(channel_layout, 2, 1)

        layout.addWidget(config_group)
        
        # Grupo: Controles
        control_group = QGroupBox("Controles")
        control_layout = QHBoxLayout(control_group)
        control_layout.setSpacing(10)
        
        # Botão Iniciar (cinza)
        self.btn_start = QPushButton("▶ INICIAR CAPTURA")
        self.btn_start.setObjectName("btn_start")
        self.btn_start.setToolTip("Inicia captura de pacotes em tempo real")
        self.btn_start.setMinimumWidth(200)
        self.btn_start.setMinimumHeight(40)
        self.btn_start.clicked.connect(self.on_start_capture)
        control_layout.addWidget(self.btn_start)

        # Botão Parar (vermelho)
        self.btn_stop = QPushButton("⏹ PARAR CAPTURA")
        self.btn_stop.setObjectName("btn_stop")
        self.btn_stop.setToolTip("Para captura de pacotes")
        self.btn_stop.setMinimumWidth(200)
        self.btn_stop.setMinimumHeight(40)
        self.btn_stop.clicked.connect(self.on_stop_capture)
        self.btn_stop.setEnabled(False)
        control_layout.addWidget(self.btn_stop)
        
        layout.addWidget(control_group)
        
        # Grupo: Status
        status_group = QGroupBox("Status")
        status_layout = QGridLayout(status_group)
        status_layout.setSpacing(10)
        
        # LED status
        status_layout.addWidget(QLabel("Estado:"), 0, 0)
        status_h_layout = QHBoxLayout()
        self.led_status = StatusLED()
        status_h_layout.addWidget(self.led_status)
        self.status_label = QLabel("Parado")
        status_font = QFont()
        status_font.setPointSize(11)
        status_font.setBold(True)
        self.status_label.setFont(status_font)
        status_h_layout.addWidget(self.status_label)
        status_h_layout.addStretch()
        status_layout.addLayout(status_h_layout, 0, 1)
        
        # Métricas
        status_layout.addWidget(QLabel("Pacotes/seg:"), 1, 0)
        self.packets_per_sec = QLabel("0")
        self.packets_per_sec.setFont(status_font)
        status_layout.addWidget(self.packets_per_sec, 1, 1)
        
        status_layout.addWidget(QLabel("Bytes/seg:"), 2, 0)
        self.bytes_per_sec = QLabel("0 B/s")
        self.bytes_per_sec.setFont(status_font)
        status_layout.addWidget(self.bytes_per_sec, 2, 1)
        
        status_layout.addWidget(QLabel("Total de pacotes:"), 3, 0)
        self.total_packets = QLabel("0")
        self.total_packets.setFont(status_font)
        status_layout.addWidget(self.total_packets, 3, 1)
        
        layout.addWidget(status_group)

        # Stretch para preencher espaço vazio
        layout.addStretch()

        # Configurar tab order (acessibilidade)
        self.setTabOrder(self.interface_combo, self.bpf_filter)
        self.setTabOrder(self.bpf_filter, self.btn_start)
        self.setTabOrder(self.btn_start, self.btn_stop)
    
    def on_channel_changed(self):
        """Atualiza label do canal quando slider muda."""
        channel = self.channel_slider.value()
        # Tabela de frequências 802.11b/g/n (2.4 GHz)
        freq_map = {
            1: 2412, 2: 2417, 3: 2422, 4: 2427, 5: 2432, 6: 2437,
            7: 2442, 8: 2447, 9: 2452, 10: 2457, 11: 2462, 12: 2467,
            13: 2472, 14: 2484
        }
        freq = freq_map.get(channel, 2437)
        self.channel_label.setText(f"{channel} ({freq} MHz)")

    def on_start_capture(self):
        """Inicia a captura com worker thread."""
        if not self.gerenciador_captura and not self.demo_mode:
            QMessageBox.critical(self, "Erro", "Backend não disponível")
            return

        interface = self.interface_combo.currentText()
        bpf_filter = self.bpf_filter.text()

        try:
            # Garantir que timer anterior é parado antes de iniciar novo
            if hasattr(self, 'stats_timer') and self.stats_timer and self.stats_timer.isActive():
                try:
                    self.stats_timer.stop()
                except RuntimeError:
                    pass

            if not self.demo_mode:
                # Usar backend real
                from backend.workers import CaptureWorker

                # Criar e conectar worker
                self.capture_worker = CaptureWorker(
                    self.gerenciador_captura,
                    interface=interface,
                    filtro=bpf_filter,
                    hop=False
                )

                # Conectar signals
                self.capture_worker.captura_iniciada.connect(self.on_capture_started)
                self.capture_worker.captura_parada.connect(self.on_capture_stopped)
                self.capture_worker.status_atualizado.connect(self.on_capture_status_updated)
                self.capture_worker.error.connect(self.on_capture_error)

                # Iniciar thread
                self.capture_thread = QThread()
                self.capture_worker.moveToThread(self.capture_thread)
                self.capture_thread.started.connect(self.capture_worker.execute)
                self.capture_worker.finished.connect(self.capture_thread.quit)
                self.capture_worker.finished.connect(self.capture_worker.deleteLater)
                self.capture_thread.finished.connect(self.capture_thread.deleteLater)
                self.capture_thread.start()

                self.logger.info(f"Captura iniciada em {interface}")
            else:
                # Modo demo
                self.on_capture_started({
                    "interface": interface,
                    "filtro": bpf_filter,
                    "timestamp": time.time()
                })
                # Iniciar simulação de pacotes
                self.start_demo_capture()

            # Atualiza UI
            self.btn_start.setEnabled(False)
            self.btn_stop.setEnabled(True)
            self.interface_combo.setEnabled(False)
            self.bpf_filter.setEnabled(False)
            self.channel_slider.setEnabled(False)

            # Atualiza status
            self.led_status.set_live(True)
            self.status_label.setText("Ao vivo - Capturando...")
            self.status_label.setStyleSheet("color: #3a3a3a;")

            # Iniciar atualização de stats
            self.stats_timer.start(500)

            # Emite signal
            self.capture_started.emit(interface, bpf_filter)

        except Exception as e:
            self.logger.error(f"Erro ao iniciar captura: {e}")
            QMessageBox.critical(self, "Erro", f"Falha ao iniciar captura:\n{str(e)}")
            self.btn_start.setEnabled(True)
            self.btn_stop.setEnabled(False)

    def on_capture_started(self, info):
        """Callback quando captura inicia."""
        self.logger.info(f"Captura iniciada: {info}")
        self.last_packets = 0
        self.last_bytes = 0
        self.last_update_time = time.time()

    def on_capture_status_updated(self, status):
        """Callback de atualização de status de captura."""
        self.last_packets = status.get("pacotes_total", 0)
        self.last_bytes = status.get("bytes_total", 0)

    def on_capture_error(self, error_msg):
        """Callback de erro na captura."""
        self.logger.error(f"Erro na captura: {error_msg}")
        QMessageBox.critical(self, "Erro na Captura", error_msg)
        self.stop_capture()

    def on_capture_stopped(self, reason):
        """Callback quando captura para."""
        self.logger.info(f"Captura parada: {reason}")

    def stop_capture(self):
        """Para a captura e worker thread."""
        try:
            if self.gerenciador_captura and not self.demo_mode:
                self.gerenciador_captura.parar("usuário parou")

            if self.capture_worker:
                self.capture_worker.stop()

            if self.capture_thread:
                self.capture_thread.quit()
                self.capture_thread.wait(timeout=2000)

            # Parar timer com verificação segura
            if hasattr(self, 'stats_timer') and self.stats_timer:
                try:
                    if self.stats_timer.isActive():
                        self.stats_timer.stop()
                except RuntimeError:
                    # Timer pode ter sido deletado
                    pass

        except Exception as e:
            self.logger.warning(f"Erro ao parar captura: {e}")

        # Atualiza UI
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.interface_combo.setEnabled(True)
        self.bpf_filter.setEnabled(True)
        self.channel_slider.setEnabled(True)

        # Atualiza status
        self.led_status.set_live(False)
        self.status_label.setText("Parado")
        self.status_label.setStyleSheet("color: #e74c3c;")

        # Reset métricas
        self.total_packets.setText("0")
        self.packets_per_sec.setText("0")
        self.bytes_per_sec.setText("0 B/s")

        # Emite signal
        self.capture_stopped.emit()

    def on_stop_capture(self):
        """Botão Parar foi clicado."""
        self.stop_capture()

    def update_stats(self):
        """Atualiza estatísticas em tempo real."""
        now = time.time()
        delta_time = now - self.last_update_time

        if delta_time > 0:
            if not self.demo_mode and self.gerenciador_captura:
                try:
                    stats = self.gerenciador_captura.analisador.estatisticas
                    if stats:
                        pacotes = stats.total_pacotes
                        bytes_total = stats.total_bytes

                        pacotes_por_seg = int((pacotes - self.last_packets) / delta_time)
                        bytes_por_seg = int((bytes_total - self.last_bytes) / delta_time)

                        self.update_metrics(pacotes_por_seg, bytes_por_seg, pacotes)

                        self.last_packets = pacotes
                        self.last_bytes = bytes_total
                except Exception as e:
                    self.logger.warning(f"Erro ao atualizar stats: {e}")
            else:
                # Demo mode: simular dados
                self.demo_packets += 10
                self.demo_bytes += 1500
                self.update_metrics(10, 1500, self.demo_packets)

        self.last_update_time = now

    def start_demo_capture(self):
        """Inicia simulação de captura em modo demo."""
        self.demo_packets = 0
        self.demo_bytes = 0

    def stop_demo_capture(self):
        """Para simulação de captura em modo demo."""
        self.demo_packets = 0
        self.demo_bytes = 0
    
    def update_metrics(self, packets_sec: int, bytes_sec: int, total: int):
        """Atualiza métricas em tempo real."""
        self.packets_per_sec.setText(str(packets_sec))
        
        # Formata bytes
        if bytes_sec < 1024:
            bytes_str = f"{bytes_sec} B/s"
        elif bytes_sec < 1024 * 1024:
            bytes_str = f"{bytes_sec / 1024:.2f} KB/s"
        else:
            bytes_str = f"{bytes_sec / (1024 * 1024):.2f} MB/s"
        
        self.bytes_per_sec.setText(bytes_str)
        self.total_packets.setText(str(total))
