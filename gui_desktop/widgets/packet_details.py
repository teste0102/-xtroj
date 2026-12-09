"""
Dialog para Detalhes Completos de Pacote.

Características:
- Tabs: L2, L3, L4, L7
- Raw hex dump
- Informações estruturadas por camada
"""

from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QTabWidget, QTextEdit,
    QPushButton, QLabel, QTableWidget, QTableWidgetItem, QHeaderView,
    QTreeWidget, QTreeWidgetItem, QScrollArea, QWidget, QApplication,
    QMessageBox
)
from PyQt6.QtCore import Qt, QSize
from PyQt6.QtGui import QIcon, QFont, QColor, QMonospaceFont
from typing import Dict, Optional, Any
import json


class PacketDetailsDialog(QDialog):
    """
    Dialog modal para visualizar detalhes completos de um pacote.

    Uso:
        dialog = PacketDetailsDialog(packet_data)
        dialog.exec()
    """

    def __init__(self, packet_data: Dict[str, Any], parent=None):
        super().__init__(parent)

        self.packet_data = packet_data

        self.setWindowTitle("Detalhes do Pacote")
        self.setSize(900, 700)
        self.setup_ui()
        self.setup_style()
        self.populate_data()

    def __del__(self):
        """Cleanup de signals."""
        try:
            self.tabs.disconnect()
        except RuntimeError:
            pass

    def setSize(self, width: int, height: int):
        """Define tamanho do dialog"""
        self.resize(width, height)

    def setup_ui(self):
        """Setup UI"""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        # Tabs
        self.tabs = QTabWidget()

        # Tab L2 (Link Layer)
        self.tab_l2 = QWidget()
        self.tab_l2_layout = QVBoxLayout(self.tab_l2)
        self.setup_l2_tab()
        self.tabs.addTab(self.tab_l2, "L2 - Link")

        # Tab L3 (Network Layer)
        self.tab_l3 = QWidget()
        self.tab_l3_layout = QVBoxLayout(self.tab_l3)
        self.setup_l3_tab()
        self.tabs.addTab(self.tab_l3, "L3 - Network")

        # Tab L4 (Transport Layer)
        self.tab_l4 = QWidget()
        self.tab_l4_layout = QVBoxLayout(self.tab_l4)
        self.setup_l4_tab()
        self.tabs.addTab(self.tab_l4, "L4 - Transport")

        # Tab L7 (Application Layer)
        self.tab_l7 = QWidget()
        self.tab_l7_layout = QVBoxLayout(self.tab_l7)
        self.setup_l7_tab()
        self.tabs.addTab(self.tab_l7, "L7 - Application")

        # Tab Hex Dump
        self.tab_hex = QWidget()
        self.tab_hex_layout = QVBoxLayout(self.tab_hex)
        self.setup_hex_tab()
        self.tabs.addTab(self.tab_hex, "Raw Hex")

        layout.addWidget(self.tabs)

        # Buttons
        button_layout = QHBoxLayout()
        button_layout.addStretch()

        btn_copy = QPushButton("Copiar JSON")
        btn_copy.clicked.connect(self._copy_json)
        button_layout.addWidget(btn_copy)

        btn_ok = QPushButton("Fechar")
        btn_ok.clicked.connect(self.accept)
        button_layout.addWidget(btn_ok)

        layout.addLayout(button_layout)

    def setup_style(self):
        """Estilo do dialog"""
        self.setStyleSheet("""
            QDialog {
                background-color: white;
            }
            QTabBar::tab {
                background-color: #F5F5F5;
                border: 1px solid #E0E0E0;
                padding: 6px 16px;
                margin-right: 2px;
            }
            QTabBar::tab:selected {
                background-color: white;
                border-bottom: 2px solid #2196F3;
            }
            QPushButton {
                background-color: #2196F3;
                color: white;
                border: none;
                padding: 6px 16px;
                border-radius: 4px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #1976D2;
            }
        """)

    def setup_l2_tab(self):
        """Tab Layer 2 - Link"""
        # Tree widget para estrutura hierárquica
        self.tree_l2 = QTreeWidget()
        self.tree_l2.setHeaderLabel("Informações de Link (Ethernet/WiFi)")
        self.tree_l2.setColumnCount(1)

        # Desabilita edição
        self.tree_l2.setRootIsDecorated(True)

        self.tab_l2_layout.addWidget(self.tree_l2)

    def setup_l3_tab(self):
        """Tab Layer 3 - Network"""
        self.tree_l3 = QTreeWidget()
        self.tree_l3.setHeaderLabel("Informações de Rede (IP)")
        self.tree_l3.setColumnCount(1)

        self.tab_l3_layout.addWidget(self.tree_l3)

    def setup_l4_tab(self):
        """Tab Layer 4 - Transport"""
        self.tree_l4 = QTreeWidget()
        self.tree_l4.setHeaderLabel("Informações de Transporte (TCP/UDP)")
        self.tree_l4.setColumnCount(1)

        self.tab_l4_layout.addWidget(self.tree_l4)

    def setup_l7_tab(self):
        """Tab Layer 7 - Application"""
        self.tree_l7 = QTreeWidget()
        self.tree_l7.setHeaderLabel("Informações de Aplicação (HTTP/DNS/etc)")
        self.tree_l7.setColumnCount(1)

        self.tab_l7_layout.addWidget(self.tree_l7)

    def setup_hex_tab(self):
        """Tab com hex dump raw"""
        self.hex_edit = QTextEdit()
        self.hex_edit.setReadOnly(True)
        self.hex_edit.setFont(QMonospaceFont())

        self.tab_hex_layout.addWidget(self.hex_edit)

    def populate_data(self):
        """Popula dados nos tabs"""

        # Layer 2
        self._populate_l2()

        # Layer 3
        self._populate_l3()

        # Layer 4
        self._populate_l4()

        # Layer 7
        self._populate_l7()

        # Hex dump
        self._populate_hex()

    def _populate_l2(self):
        """Popula dados Layer 2"""
        # Exemplo de estrutura
        l2_data = {
            'Ethernet': {
                'MAC Destino': self.packet_data.get('dst_mac', 'N/A'),
                'MAC Origem': self.packet_data.get('src_mac', 'N/A'),
                'Protocolo': self.packet_data.get('eth_type', 'IPv4'),
                'Tamanho Frame': self.packet_data.get('frame_size', '0'),
            }
        }

        self._populate_tree(self.tree_l2, l2_data)

    def _populate_l3(self):
        """Popula dados Layer 3"""
        l3_data = {
            'IPv4': {
                'IP Origem': self.packet_data.get('src_ip', 'N/A'),
                'IP Destino': self.packet_data.get('dst_ip', 'N/A'),
                'TTL': self.packet_data.get('ttl', '64'),
                'Protocolo': self.packet_data.get('protocol', 'TCP'),
                'Tamanho Total': self.packet_data.get('ip_length', '0'),
                'ID': self.packet_data.get('packet_id', '0'),
            }
        }

        self._populate_tree(self.tree_l3, l3_data)

    def _populate_l4(self):
        """Popula dados Layer 4"""
        protocol = self.packet_data.get('protocol', 'TCP').upper()

        if protocol == 'TCP':
            l4_data = {
                'TCP': {
                    'Porta Origem': self.packet_data.get('src_port', 'N/A'),
                    'Porta Destino': self.packet_data.get('dst_port', 'N/A'),
                    'Sequence': self.packet_data.get('seq', '0'),
                    'Acknowledgment': self.packet_data.get('ack', '0'),
                    'Flags': self.packet_data.get('flags', '---'),
                    'Window Size': self.packet_data.get('window', '65535'),
                }
            }
        elif protocol == 'UDP':
            l4_data = {
                'UDP': {
                    'Porta Origem': self.packet_data.get('src_port', 'N/A'),
                    'Porta Destino': self.packet_data.get('dst_port', 'N/A'),
                    'Tamanho': self.packet_data.get('payload_len', '0'),
                    'Checksum': self.packet_data.get('checksum', '0x0000'),
                }
            }
        else:
            l4_data = {protocol: {'Dados': 'Não disponível'}}

        self._populate_tree(self.tree_l4, l4_data)

    def _populate_l7(self):
        """Popula dados Layer 7"""
        l7_data = {
            'Aplicação': {
                'Protocolo': self.packet_data.get('app_protocol', 'Unknown'),
                'Payload': self.packet_data.get('payload_summary', 'N/A'),
            }
        }

        self._populate_tree(self.tree_l7, l7_data)

    def _populate_tree(self, tree: QTreeWidget, data: Dict[str, Dict]):
        """Helper para popular tree widget"""
        tree.clear()

        for category, items in data.items():
            category_item = QTreeWidgetItem(tree)
            category_item.setText(0, category)
            category_item.setFont(0, self._get_bold_font())

            if isinstance(items, dict):
                for key, value in items.items():
                    child_item = QTreeWidgetItem(category_item)
                    child_item.setText(0, f"{key}: {value}")

    def _populate_hex(self):
        """Popula hex dump"""
        hex_data = self.packet_data.get('raw_hex', '')

        if hex_data:
            # Formata hex dump
            formatted = self._format_hex_dump(hex_data)
            self.hex_edit.setText(formatted)
        else:
            self.hex_edit.setText("Dados brutos não disponíveis")

    def _format_hex_dump(self, data: str, width: int = 16) -> str:
        """Formata hex dump com visualização"""
        lines = []

        # Se for string hexadecimal
        if isinstance(data, str):
            try:
                # Tenta converter de hex string
                bytes_data = bytes.fromhex(data.replace(' ', ''))
            except (ValueError, UnicodeDecodeError) as e:
                # Se falhar, usa como é
                bytes_data = data.encode()
        else:
            bytes_data = data

        for i in range(0, len(bytes_data), width):
            chunk = bytes_data[i:i+width]

            # Offset
            hex_part = ' '.join(f'{b:02x}' for b in chunk)

            # ASCII
            ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)

            # Linha formatada
            line = f"{i:04x}:  {hex_part:<{width*3}}  {ascii_part}"
            lines.append(line)

        return '\n'.join(lines)

    def _get_bold_font(self) -> QFont:
        """Retorna fonte bold"""
        font = QFont()
        font.setBold(True)
        font.setPointSize(10)
        return font

    def _copy_json(self):
        """Copia dados como JSON para clipboard"""
        json_str = json.dumps(self.packet_data, indent=2, ensure_ascii=False)
        QApplication.clipboard().setText(json_str)

        # Feedback
        QMessageBox.information(self, "Copiado", "Dados copiados para clipboard!")


class QuickPacketViewer(QWidget):
    """
    Viewer rápido para visualizar pacotes em painel (não modal).

    Uso:
        viewer = QuickPacketViewer(packet_data)
        # Adicionar à UI principal
    """

    def __init__(self, packet_data: Dict[str, Any], parent=None):
        super().__init__(parent)

        self.packet_data = packet_data
        self.setup_ui()
        self.populate_data()

    def setup_ui(self):
        """Setup UI"""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)

        # Tabs
        self.tabs = QTabWidget()

        # Tab Resumo
        self.tab_summary = QTreeWidget()
        self.tab_summary.setHeaderLabel("Resumo do Pacote")
        self.tabs.addTab(self.tab_summary, "Resumo")

        # Tab Headers
        self.tab_headers = QTextEdit()
        self.tab_headers.setReadOnly(True)
        self.tabs.addTab(self.tab_headers, "Headers")

        layout.addWidget(self.tabs)

    def populate_data(self):
        """Popula dados"""
        # Summary
        summary_data = {
            'Geral': {
                'Protocolo': self.packet_data.get('protocol', 'Unknown'),
                'Origem': f"{self.packet_data.get('src_ip', 'N/A')}:{self.packet_data.get('src_port', 'N/A')}",
                'Destino': f"{self.packet_data.get('dst_ip', 'N/A')}:{self.packet_data.get('dst_port', 'N/A')}",
                'Tamanho': self.packet_data.get('frame_size', '0'),
            }
        }

        self._populate_tree(self.tab_summary, summary_data)

        # Headers
        headers_text = json.dumps(self.packet_data, indent=2, ensure_ascii=False)
        self.tab_headers.setText(headers_text)

    def _populate_tree(self, tree: QTreeWidget, data: Dict):
        """Helper"""
        tree.clear()

        for category, items in data.items():
            category_item = QTreeWidgetItem(tree)
            category_item.setText(0, category)
            category_item.setFont(0, self._get_bold_font())

            for key, value in items.items():
                child = QTreeWidgetItem(category_item)
                child.setText(0, f"{key}: {value}")

    def _get_bold_font(self) -> QFont:
        """Fonte bold"""
        font = QFont()
        font.setBold(True)
        return font


if __name__ == "__main__":
    from PyQt6.QtWidgets import QApplication, QMainWindow, QPushButton

    app = QApplication([])

    # Dados de teste
    test_packet = {
        'dst_mac': '00:11:22:33:44:55',
        'src_mac': 'aa:bb:cc:dd:ee:ff',
        'eth_type': 'IPv4',
        'frame_size': '1514',
        'src_ip': '192.168.1.100',
        'dst_ip': '8.8.8.8',
        'ttl': '64',
        'protocol': 'TCP',
        'ip_length': '1500',
        'packet_id': '12345',
        'src_port': '54321',
        'dst_port': '443',
        'seq': '1000000',
        'ack': '2000000',
        'flags': 'SYN,ACK',
        'window': '65535',
        'app_protocol': 'HTTPS',
        'payload_summary': 'TLS Handshake',
        'raw_hex': '4500003c 1c4640 40067d cac0a8 01640808 0808d41f 01bb0f4 240f7e2',
    }

    # Demo
    window = QMainWindow()
    window.setWindowTitle("Packet Details Demo")

    dialog = PacketDetailsDialog(test_packet)

    if dialog.exec():
        print("Dialog accepted")

    app.exec()
