from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QTableWidget, QTableWidgetItem, QTextEdit,
    QGroupBox, QGridLayout, QComboBox, QHeaderView, QSplitter,
    QCheckBox, QApplication, QMessageBox
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont, QColor


class TabAnalise(QWidget):
    """Tab de análise de pacotes com tabela virtual e filtros."""

    # Signals
    search_packet = pyqtSignal(str)
    export_packets = pyqtSignal(str)  # format: json, csv, txt

    def __init__(self, parent=None):
        super().__init__(parent)
        self.init_ui()

    def __del__(self):
        """Cleanup de signals."""
        try:
            self.search_input.textChanged.disconnect()
            self.packets_table.clicked.disconnect()
        except RuntimeError:
            pass
        
    def init_ui(self):
        """Inicializa a interface."""
        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.setContentsMargins(20, 20, 20, 20)
        
        # Título
        title = QLabel("Análise de Pacotes")
        title_font = QFont()
        title_font.setPointSize(14)
        title_font.setBold(True)
        title.setFont(title_font)
        layout.addWidget(title)
        
        # Grupo: Busca e Filtros
        search_group = QGroupBox("Busca e Filtros")
        search_layout = QGridLayout(search_group)
        search_layout.setSpacing(10)
        
        # Campo de busca
        search_layout.addWidget(QLabel("Buscar:"), 0, 0)
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Buscar IP, porta, protocolo...")
        self.search_input.textChanged.connect(self.on_search)
        search_layout.addWidget(self.search_input, 0, 1)
        
        # Filtro de protocolo
        search_layout.addWidget(QLabel("Protocolo:"), 1, 0)
        self.protocol_filter = QComboBox()
        self.protocol_filter.addItems([
            "Todos", "TCP", "UDP", "ICMP", "DNS", "HTTP", "HTTPS",
            "SSH", "FTP", "SMTP", "POP3", "ARP", "IPv4", "IPv6"
        ])
        search_layout.addWidget(self.protocol_filter, 1, 1)
        
        # Checkboxes para filtros adicionais
        filter_h_layout = QHBoxLayout()
        self.check_malformed = QCheckBox("Mostrar pacotes malformados")
        self.check_flagged = QCheckBox("Apenas marcados")
        filter_h_layout.addWidget(self.check_malformed)
        filter_h_layout.addWidget(self.check_flagged)
        filter_h_layout.addStretch()
        search_layout.addLayout(filter_h_layout, 2, 0, 1, 2)
        
        layout.addWidget(search_group)
        
        # Tabela de pacotes
        self.packets_table = QTableWidget()
        self.packets_table.setColumnCount(5)
        self.packets_table.setHorizontalHeaderLabels([
            "Nº", "Protocolo", "IP Origem", "IP Destino", "Info"
        ])
        self.packets_table.setRowCount(0)  # Vazio por padrão

        # Estiliza a tabela
        self.packets_table.horizontalHeader().setStretchLastSection(True)
        self.packets_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.packets_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.packets_table.setAlternatingRowColors(True)
        self.packets_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        
        # Conecta clique na linha
        self.packets_table.clicked.connect(self.on_packet_selected)
        
        layout.addWidget(self.packets_table)
        
        # Painel de detalhes (colapsível)
        details_group = QGroupBox("Detalhes do Pacote")
        details_layout = QVBoxLayout(details_group)
        
        self.details_text = QTextEdit()
        self.details_text.setReadOnly(True)
        self.details_text.setPlaceholderText("Selecione um pacote para ver detalhes...")
        self.details_text.setMaximumHeight(150)
        details_layout.addWidget(self.details_text)
        
        layout.addWidget(details_group)
        
        # Grupo: Ações
        actions_group = QGroupBox("Ações")
        actions_layout = QHBoxLayout(actions_group)
        actions_layout.setSpacing(10)
        
        # Botão Exportar JSON
        btn_export_json = QPushButton("💾 Exportar JSON")
        btn_export_json.setToolTip("Exporta pacotes em formato JSON")
        btn_export_json.clicked.connect(lambda: self.on_export("json"))
        actions_layout.addWidget(btn_export_json)

        # Botão Exportar CSV
        btn_export_csv = QPushButton("📊 Exportar CSV")
        btn_export_csv.setToolTip("Exporta pacotes em formato CSV")
        btn_export_csv.clicked.connect(lambda: self.on_export("csv"))
        actions_layout.addWidget(btn_export_csv)

        # Botão Exportar TXT
        btn_export_txt = QPushButton("📄 Exportar TXT")
        btn_export_txt.setToolTip("Exporta pacotes em formato TXT")
        btn_export_txt.clicked.connect(lambda: self.on_export("txt"))
        actions_layout.addWidget(btn_export_txt)

        # Botão Copiar
        btn_copy = QPushButton("📋 Copiar")
        btn_copy.setToolTip("Copia detalhes do pacote selecionado")
        btn_copy.clicked.connect(self.on_copy)
        actions_layout.addWidget(btn_copy)

        # Botão Deletar
        btn_delete = QPushButton("🗑️ Deletar")
        btn_delete.setToolTip("Remove pacote selecionado")
        btn_delete.setStyleSheet("""
            QPushButton {
                background-color: #e74c3c;
                color: white;
            }
        """)
        btn_delete.clicked.connect(self.on_delete)
        actions_layout.addWidget(btn_delete)
        
        actions_layout.addStretch()

        layout.addWidget(actions_group)

        # Configurar tab order (acessibilidade)
        QApplication.instance().setStyle('Fusion')
        self.setTabOrder(self.search_input, self.protocol_filter)
        self.setTabOrder(self.protocol_filter, self.check_malformed)
        self.setTabOrder(self.check_malformed, self.check_flagged)
        self.setTabOrder(self.check_flagged, self.packets_table)
        self.setTabOrder(self.packets_table, btn_export_json)
        self.setTabOrder(btn_export_json, btn_export_csv)
        self.setTabOrder(btn_export_csv, btn_export_txt)
        self.setTabOrder(btn_export_txt, btn_copy)
        self.setTabOrder(btn_copy, btn_delete)
    
    def on_search(self):
        """Realiza busca."""
        search_text = self.search_input.text()
        self.search_packet.emit(search_text)
    
    def on_packet_selected(self):
        """Atualiza detalhes quando pacote é selecionado."""
        current_row = self.packets_table.currentRow()
        if current_row >= 0:
            # Coleta dados da tabela
            num = self.packets_table.item(current_row, 0).text() if self.packets_table.item(current_row, 0) else "?"
            protocol = self.packets_table.item(current_row, 1).text() if self.packets_table.item(current_row, 1) else "?"
            src_ip = self.packets_table.item(current_row, 2).text() if self.packets_table.item(current_row, 2) else "?"
            dst_ip = self.packets_table.item(current_row, 3).text() if self.packets_table.item(current_row, 3) else "?"
            info = self.packets_table.item(current_row, 4).text() if self.packets_table.item(current_row, 4) else "?"

            # Monta detalhes do pacote
            details = f"""
Pacote #: {num}
Protocolo: {protocol}
IP Origem: {src_ip}
IP Destino: {dst_ip}
Info: {info}
            """.strip()
            self.details_text.setText(details)
    
    def on_export(self, format_type: str):
        """Exporta pacotes no formato especificado."""
        self.export_packets.emit(format_type)
    
    def on_copy(self):
        """Copia dados selecionados."""
        clipboard = QApplication.clipboard()
        clipboard.setText(self.details_text.toPlainText())
    
    def on_delete(self):
        """Deleta pacote selecionado com confirmação."""
        current_row = self.packets_table.currentRow()
        if current_row >= 0:
            # Confirmação antes de deletar (ação perigosa)
            reply = QMessageBox.question(
                self,
                "Confirmar Deleção",
                "Tem certeza que deseja remover este pacote?\n\nEsta ação não pode ser desfeita.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No
            )
            if reply == QMessageBox.StandardButton.Yes:
                self.packets_table.removeRow(current_row)
    
    def add_packet(self, num: int, protocol: str, src_ip: str, dst_ip: str, info: str):
        """Adiciona um pacote à tabela."""
        row_position = self.packets_table.rowCount()
        self.packets_table.insertRow(row_position)
        
        self.packets_table.setItem(row_position, 0, QTableWidgetItem(str(num)))
        self.packets_table.setItem(row_position, 1, QTableWidgetItem(protocol))
        self.packets_table.setItem(row_position, 2, QTableWidgetItem(src_ip))
        self.packets_table.setItem(row_position, 3, QTableWidgetItem(dst_ip))
        self.packets_table.setItem(row_position, 4, QTableWidgetItem(info))
