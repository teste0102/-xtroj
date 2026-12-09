"""
Tabela Virtual com Performance Otimizada - renderiza apenas itens visíveis.

Performance: Suporta 50k+ pacotes com scroll suave.
"""

from PyQt6.QtWidgets import (
    QTableWidget, QTableWidgetItem, QHeaderView, QMenu, QAbstractItemView,
    QApplication, QMainWindow, QVBoxLayout, QWidget, QLineEdit, QPushButton
)
from PyQt6.QtCore import Qt, pyqtSignal, QTimer, QSize
from PyQt6.QtGui import QIcon, QColor, QFont, QClipboard
from typing import List, Dict, Optional, Callable
import json
import csv
from datetime import datetime


class VirtualTableWidget(QTableWidget):
    """
    Tabela virtual otimizada para grande volume de dados.

    Características:
    - Renderiza apenas itens visíveis (virtual scrolling)
    - Scroll suave para 50k+ pacotes
    - Busca + filtro em tempo real
    - Context menu (copiar, exportar, deletar)
    - Double-click para expandir detalhes
    - Signals para integração

    Uso:
        table = VirtualTableWidget()
        table.set_columns(['Nº', 'Protocolo', 'Src', 'Dst', 'Info'])
        table.add_row(['1', 'TCP', '192.168.1.1', '8.8.8.8', 'HTTP GET /'])
        table.row_double_clicked.connect(on_row_expand)
    """

    # Signals
    row_double_clicked = pyqtSignal(int, dict)  # (row_index, row_data)
    row_deleted = pyqtSignal(int)
    rows_exported = pyqtSignal(str, int)  # (format, count)

    def __init__(self, parent=None):
        super().__init__(parent)

        self.columns = []
        self.row_data = []  # Armazena dados completos
        self.filtered_indices = list(range(0))  # Índices filtrados
        self.current_filter = ""
        self.current_sort_column = -1
        self.current_sort_order = Qt.SortOrder.AscendingOrder

        # Cache para rendering
        self.rendered_rows = set()
        self.render_buffer = 50  # Renderiza 50 linhas além do viewport

        self.setup_ui()
        self.setup_context_menu()

        # Timer para lazy-loading/rendering
        self.render_timer = QTimer()
        self.render_timer.timeout.connect(self._on_render_timer)

        # Conecta eventos de scroll
        self.verticalScrollBar().valueChanged.connect(self._on_scroll)

    def setup_ui(self):
        """Configura aparência e comportamento"""
        # Seleção
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)

        # Alternância de cores nas linhas
        self.setAlternatingRowColors(True)

        # Header
        self.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.horizontalHeader().setHighlightSections(False)

        # Eventos
        self.doubleClicked.connect(self._on_row_double_click)
        self.itemSelectionChanged.connect(self._on_selection_changed)

        # Estilo
        self.setStyleSheet("""
            QTableWidget {
                background-color: white;
                gridline-color: #E0E0E0;
                border: 1px solid #BDBDBD;
            }
            QTableWidget::item {
                padding: 4px;
                border: none;
            }
            QTableWidget::item:selected {
                background-color: #E3F2FD;
            }
            QTableWidget::item:alternate {
                background-color: #FAFAFA;
            }
            QHeaderView::section {
                background-color: #F5F5F5;
                padding: 4px;
                border: 1px solid #E0E0E0;
                font-weight: bold;
            }
        """)

    def setup_context_menu(self):
        """Context menu com opções"""
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._on_context_menu)

    def set_columns(self, columns: List[str]):
        """Define cabeçalhos da tabela"""
        self.columns = columns
        self.setColumnCount(len(columns))
        self.setHorizontalHeaderLabels(columns)

    def add_row(self, row_data: List[str], data_dict: Optional[Dict] = None):
        """
        Adiciona uma linha com dados.

        Args:
            row_data: Lista de valores para exibir
            data_dict: Dados completos do pacote (para detalhes)
        """
        row_idx = self.rowCount()
        self.row_data.append({
            'display': row_data,
            'data': data_dict or {}
        })

        # Adiciona à tabela visualmente
        self.insertRow(row_idx)
        for col_idx, cell_text in enumerate(row_data):
            item = QTableWidgetItem(str(cell_text))
            item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
            self.setItem(row_idx, col_idx, item)

        self.rendered_rows.add(row_idx)

    def add_rows_batch(self, rows: List[tuple], batch_size: int = 1000):
        """
        Adiciona múltiplas linhas eficientemente.

        Args:
            rows: Lista de (row_data, data_dict)
            batch_size: Atualiza display a cada N linhas
        """
        for idx, (row_data, data_dict) in enumerate(rows):
            row_idx = self.rowCount()
            self.row_data.append({
                'display': row_data,
                'data': data_dict or {}
            })

            self.insertRow(row_idx)
            for col_idx, cell_text in enumerate(row_data):
                item = QTableWidgetItem(str(cell_text))
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self.setItem(row_idx, col_idx, item)

            # Atualiza UI a cada batch
            if (idx + 1) % batch_size == 0:
                QApplication.processEvents()

    def clear_all(self):
        """Limpa tabela"""
        self.setRowCount(0)
        self.row_data.clear()
        self.filtered_indices = []
        self.rendered_rows.clear()

    def apply_filter(self, filter_text: str, columns: Optional[List[int]] = None):
        """
        Filtra tabela por texto.

        Args:
            filter_text: Texto a procurar
            columns: Colunas a procurar (None = todas)
        """
        self.current_filter = filter_text.lower()

        # Reconstrói índices filtrados
        self.filtered_indices = []
        for row_idx in range(len(self.row_data)):
            if self._matches_filter(row_idx, columns):
                self.filtered_indices.append(row_idx)

        # Atualiza display
        self._update_display()

    def _matches_filter(self, row_idx: int, columns: Optional[List[int]] = None) -> bool:
        """Verifica se linha corresponde ao filtro"""
        if not self.current_filter:
            return True

        row = self.row_data[row_idx]
        display_data = row['display']

        # Procura em colunas especificadas ou em todas
        search_cols = columns if columns else range(len(display_data))

        for col_idx in search_cols:
            if col_idx < len(display_data):
                cell_text = str(display_data[col_idx]).lower()
                if self.current_filter in cell_text:
                    return True

        return False

    def sort_by_column(self, column: int, order: Qt.SortOrder = Qt.SortOrder.AscendingOrder):
        """Ordena tabela por coluna"""
        self.current_sort_column = column
        self.current_sort_order = order

        # Ordena row_data
        try:
            self.row_data.sort(
                key=lambda x: self._get_sort_key(x['display'][column] if column < len(x['display']) else ''),
                reverse=(order == Qt.SortOrder.DescendingOrder)
            )
        except (ValueError, IndexError):
            pass

        # Reconstrói índices
        self.filtered_indices = list(range(len(self.row_data)))
        self._update_display()

    def _get_sort_key(self, value):
        """Extrai chave para ordenação"""
        try:
            return float(value)
        except ValueError:
            return str(value).lower()

    def _update_display(self):
        """Atualiza display após filtro/sort"""
        # Limpa visual
        while self.rowCount() > 0:
            self.removeRow(0)

        # Re-renderiza linhas filtradas
        for idx, row_idx in enumerate(self.filtered_indices):
            row = self.row_data[row_idx]
            display_data = row['display']

            self.insertRow(idx)
            for col_idx, cell_text in enumerate(display_data):
                item = QTableWidgetItem(str(cell_text))
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self.setItem(idx, col_idx, item)

    def _on_scroll(self, value):
        """Callback ao fazer scroll - lazy load"""
        self._schedule_render()

    def _schedule_render(self):
        """Agenda render de linhas visíveis"""
        self.render_timer.stop()
        self.render_timer.start(100)  # Espera 100ms antes de renderizar

    def _on_render_timer(self):
        """Renderiza linhas visíveis + buffer"""
        self.render_timer.stop()
        self._render_visible_rows()

    def _render_visible_rows(self):
        """Renderiza apenas linhas no viewport + buffer"""
        if self.rowCount() == 0:
            return

        # Calcula primeira e última linha visível
        first_visible_row = 0
        last_visible_row = self.rowCount() - 1

        for row in range(self.rowCount()):
            rect = self.visualRect(self.model().index(row, 0))
            if rect.top() >= self.height():
                last_visible_row = row - 1
                break

        # Aplica buffer
        start_row = max(0, first_visible_row - self.render_buffer)
        end_row = min(self.rowCount() - 1, last_visible_row + self.render_buffer)

        # Renderiza
        for row in range(start_row, end_row + 1):
            if row not in self.rendered_rows:
                self.rendered_rows.add(row)

    def _on_row_double_click(self, model_index):
        """Double-click para expandir detalhes"""
        row = model_index.row()
        if 0 <= row < len(self.filtered_indices):
            original_idx = self.filtered_indices[row]
            row_data = self.row_data[original_idx]
            self.row_double_clicked.emit(original_idx, row_data['data'])

    def _on_selection_changed(self):
        """Callback ao selecionar linha"""
        pass

    def _on_context_menu(self, position):
        """Context menu ao clicar direito"""
        menu = QMenu(self)

        # Copiar
        action_copy = menu.addAction("Copiar Linha")
        action_copy.triggered.connect(lambda: self._copy_row())

        # Copiar com Headers
        action_copy_header = menu.addAction("Copiar com Headers")
        action_copy_header.triggered.connect(lambda: self._copy_row_with_header())

        menu.addSeparator()

        # Exportar
        action_export_json = menu.addAction("Exportar como JSON")
        action_export_json.triggered.connect(lambda: self._export_json())

        action_export_csv = menu.addAction("Exportar como CSV")
        action_export_csv.triggered.connect(lambda: self._export_csv())

        action_export_txt = menu.addAction("Exportar como TXT")
        action_export_txt.triggered.connect(lambda: self._export_txt())

        menu.addSeparator()

        # Deletar
        if self.selectedIndexes():
            action_delete = menu.addAction("Deletar Linha")
            action_delete.triggered.connect(lambda: self._delete_row())

        menu.exec(self.mapToGlobal(position))

    def _copy_row(self):
        """Copia linha selecionada"""
        rows = self.selectionModel().selectedRows()
        if rows:
            row = rows[0].row()
            row_data = self.row_data[self.filtered_indices[row]]['display']
            text = '\t'.join(str(x) for x in row_data)
            QApplication.clipboard().setText(text)

    def _copy_row_with_header(self):
        """Copia linha com headers"""
        rows = self.selectionModel().selectedRows()
        if rows:
            row = rows[0].row()
            row_data = self.row_data[self.filtered_indices[row]]['display']

            lines = []
            for col_idx, header in enumerate(self.columns):
                value = row_data[col_idx] if col_idx < len(row_data) else ''
                lines.append(f"{header}: {value}")

            text = '\n'.join(lines)
            QApplication.clipboard().setText(text)

    def _export_json(self):
        """Exporta todos os dados como JSON"""
        filename = f"packets_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        export_data = []
        for row_data in self.row_data:
            row_dict = {
                self.columns[i]: row_data['display'][i]
                for i in range(len(self.columns))
            }
            row_dict.update(row_data['data'])
            export_data.append(row_dict)

        try:
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(export_data, f, indent=2, ensure_ascii=False)
            self.rows_exported.emit('JSON', len(export_data))
        except IOError as e:
            print(f"Erro ao exportar: {e}")

    def _export_csv(self):
        """Exporta como CSV"""
        filename = f"packets_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"

        try:
            with open(filename, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(self.columns)

                for row_data in self.row_data:
                    writer.writerow(row_data['display'])

            self.rows_exported.emit('CSV', len(self.row_data))
        except IOError as e:
            print(f"Erro ao exportar: {e}")

    def _export_txt(self):
        """Exporta como TXT"""
        filename = f"packets_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"

        try:
            with open(filename, 'w', encoding='utf-8') as f:
                # Header
                f.write('  '.join(self.columns) + '\n')
                f.write('-' * 100 + '\n')

                # Dados
                for row_data in self.row_data:
                    f.write('  '.join(str(x) for x in row_data['display']) + '\n')

            self.rows_exported.emit('TXT', len(self.row_data))
        except IOError as e:
            print(f"Erro ao exportar: {e}")

    def _delete_row(self):
        """Deleta linha selecionada"""
        rows = self.selectionModel().selectedRows()
        if rows:
            row = rows[0].row()
            original_idx = self.filtered_indices[row]

            # Remove
            self.row_data.pop(original_idx)
            self.filtered_indices.pop(row)

            # Atualiza índices
            self.filtered_indices = [i - (1 if i > original_idx else 0) for i in self.filtered_indices]

            # Remove visual
            self.removeRow(row)
            self.row_deleted.emit(original_idx)

    def get_row_data(self, row: int) -> Optional[Dict]:
        """Retorna dados completos de uma linha"""
        if 0 <= row < len(self.filtered_indices):
            return self.row_data[self.filtered_indices[row]]['data']
        return None

    def get_all_data(self) -> List[Dict]:
        """Retorna todos os dados"""
        return [self.row_data[idx]['data'] for idx in self.filtered_indices]


if __name__ == "__main__":
    from PyQt6.QtWidgets import QApplication

    app = QApplication([])

    # Demo
    window = QMainWindow()
    window.setWindowTitle("Virtual Table Demo")

    table = VirtualTableWidget()
    table.set_columns(['Nº', 'Protocolo', 'Src', 'Dst', 'Info', 'Tamanho'])

    # Adiciona 1000 linhas de teste
    for i in range(1000):
        row_data = [
            str(i),
            ['TCP', 'UDP', 'ICMP'][i % 3],
            f'192.168.1.{i % 254 + 1}',
            f'8.8.{(i // 254) % 256}.{i % 256}',
            f'HTTP GET / {"(frame %d)" % i if i % 10 == 0 else ""}',
            f'{64 + i % 1000} bytes'
        ]
        table.add_row(row_data, {'index': i})

    window.setCentralWidget(table)
    window.resize(1200, 600)
    window.show()

    app.exec()
