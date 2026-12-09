"""
Temas Dark/Light para a aplicação PyQt6
"""

DARK_THEME = """
/* DARK THEME */

QMainWindow, QWidget {
    background-color: #06080c;
    color: #e0e0e0;
}

QMenuBar {
    background-color: #0a0e14;
    color: #e0e0e0;
    border-bottom: 1px solid #2bff88;
}

QMenuBar::item:selected {
    background-color: #2bff88;
    color: #000;
}

QMenu {
    background-color: #0a0e14;
    color: #e0e0e0;
    border: 1px solid #2bff88;
}

QMenu::item:selected {
    background-color: #2bff88;
    color: #000;
}

QPushButton {
    background-color: #2bff88;
    color: #000;
    border: none;
    border-radius: 5px;
    padding: 8px 16px;
    font-weight: bold;
    min-height: 36px;
}

QPushButton:hover {
    background-color: #1fff6e;
}

QPushButton:pressed {
    background-color: #00cc55;
}

QPushButton:disabled {
    background-color: #666;
    color: #999;
}

QLineEdit, QTextEdit, QPlainTextEdit {
    background-color: #0f1419;
    color: #e0e0e0;
    border: 1px solid #2bff88;
    border-radius: 4px;
    padding: 8px;
    selection-background-color: #2bff88;
    selection-color: #000;
}

QLineEdit:focus {
    border: 2px solid #2bff88;
}

QLabel {
    color: #e0e0e0;
}

QTabWidget::pane {
    border: 1px solid #2bff88;
}

QTabBar::tab {
    background-color: #0a0e14;
    color: #999;
    padding: 8px 20px;
    border: 1px solid #2bff88;
    margin-right: 2px;
}

QTabBar::tab:selected {
    background-color: #2bff88;
    color: #000;
    font-weight: bold;
}

QTabBar::tab:hover {
    background-color: #1fff6e;
}

QTableWidget {
    background-color: #0f1419;
    alternate-background-color: #0a0e14;
    color: #e0e0e0;
    border: 1px solid #2bff88;
    gridline-color: #2bff88;
}

QTableWidget::item:selected {
    background-color: #2bff88;
    color: #000;
}

QHeaderView::section {
    background-color: #0a0e14;
    color: #e0e0e0;
    padding: 5px;
    border: 1px solid #2bff88;
}

QComboBox {
    background-color: #0f1419;
    color: #e0e0e0;
    border: 1px solid #2bff88;
    border-radius: 4px;
    padding: 5px;
}

QComboBox::drop-down {
    border: none;
    background-color: #2bff88;
}

QComboBox::down-arrow {
    image: none;
}

QSpinBox, QDoubleSpinBox {
    background-color: #0f1419;
    color: #e0e0e0;
    border: 1px solid #2bff88;
    padding: 5px;
}

QCheckBox, QRadioButton {
    color: #e0e0e0;
    spacing: 5px;
}

QCheckBox::indicator, QRadioButton::indicator {
    width: 16px;
    height: 16px;
}

QCheckBox::indicator:unchecked {
    background-color: #0f1419;
    border: 1px solid #2bff88;
}

QCheckBox::indicator:checked {
    background-color: #2bff88;
    border: 1px solid #2bff88;
}

QProgressBar {
    background-color: #0a0e14;
    border: 1px solid #2bff88;
    border-radius: 4px;
    color: #e0e0e0;
    text-align: center;
}

QProgressBar::chunk {
    background-color: #2bff88;
}

QStatusBar {
    background-color: #0a0e14;
    color: #e0e0e0;
    border-top: 1px solid #2bff88;
}

QToolBar {
    background-color: #0a0e14;
    border-bottom: 1px solid #2bff88;
    spacing: 5px;
}

QToolBar::handle {
    background-color: #2bff88;
}

QToolButton {
    background-color: transparent;
    color: #e0e0e0;
    padding: 4px;
    border: 1px solid transparent;
    border-radius: 3px;
}

QToolButton:hover {
    border: 1px solid #2bff88;
}

QToolButton:pressed {
    background-color: #2bff88;
    color: #000;
}

QScrollBar:vertical {
    background-color: #0a0e14;
    width: 12px;
    border: none;
}

QScrollBar::handle:vertical {
    background-color: #2bff88;
    border-radius: 6px;
    min-height: 20px;
}

QScrollBar::handle:vertical:hover {
    background-color: #1fff6e;
}

QScrollBar:horizontal {
    background-color: #0a0e14;
    height: 12px;
    border: none;
}

QScrollBar::handle:horizontal {
    background-color: #2bff88;
    border-radius: 6px;
    min-width: 20px;
}

QScrollBar::handle:horizontal:hover {
    background-color: #1fff6e;
}

QScrollBar::add-line, QScrollBar::sub-line {
    background-color: none;
}

QMessageBox {
    background-color: #06080c;
}

QMessageBox QLabel {
    color: #e0e0e0;
}
"""

LIGHT_THEME = """
/* LIGHT THEME */

QMainWindow, QWidget {
    background-color: #f5f7fa;
    color: #333;
}

QMenuBar {
    background-color: #e8ecf1;
    color: #333;
    border-bottom: 1px solid #2bff88;
}

QMenuBar::item:selected {
    background-color: #2bff88;
    color: #000;
}

QMenu {
    background-color: #e8ecf1;
    color: #333;
    border: 1px solid #2bff88;
}

QMenu::item:selected {
    background-color: #2bff88;
    color: #000;
}

QPushButton {
    background-color: #2bff88;
    color: #000;
    border: none;
    border-radius: 5px;
    padding: 8px 16px;
    font-weight: bold;
    min-height: 36px;
}

QPushButton:hover {
    background-color: #1fff6e;
}

QPushButton:pressed {
    background-color: #00cc55;
}

QPushButton:disabled {
    background-color: #ccc;
    color: #666;
}

QLineEdit, QTextEdit, QPlainTextEdit {
    background-color: #fff;
    color: #333;
    border: 1px solid #2bff88;
    border-radius: 4px;
    padding: 8px;
    selection-background-color: #2bff88;
    selection-color: #000;
}

QLineEdit:focus {
    border: 2px solid #2bff88;
}

QLabel {
    color: #333;
}

QTabWidget::pane {
    border: 1px solid #2bff88;
}

QTabBar::tab {
    background-color: #e8ecf1;
    color: #666;
    padding: 8px 20px;
    border: 1px solid #2bff88;
    margin-right: 2px;
}

QTabBar::tab:selected {
    background-color: #2bff88;
    color: #000;
    font-weight: bold;
}

QTabBar::tab:hover {
    background-color: #1fff6e;
}

QTableWidget {
    background-color: #fff;
    alternate-background-color: #f5f7fa;
    color: #333;
    border: 1px solid #2bff88;
    gridline-color: #ddd;
}

QTableWidget::item:selected {
    background-color: #2bff88;
    color: #000;
}

QHeaderView::section {
    background-color: #e8ecf1;
    color: #333;
    padding: 5px;
    border: 1px solid #2bff88;
}

QComboBox {
    background-color: #fff;
    color: #333;
    border: 1px solid #2bff88;
    border-radius: 4px;
    padding: 5px;
}

QComboBox::drop-down {
    border: none;
    background-color: #2bff88;
}

QComboBox::down-arrow {
    image: none;
}

QSpinBox, QDoubleSpinBox {
    background-color: #fff;
    color: #333;
    border: 1px solid #2bff88;
    padding: 5px;
}

QCheckBox, QRadioButton {
    color: #333;
    spacing: 5px;
}

QCheckBox::indicator, QRadioButton::indicator {
    width: 16px;
    height: 16px;
}

QCheckBox::indicator:unchecked {
    background-color: #fff;
    border: 1px solid #2bff88;
}

QCheckBox::indicator:checked {
    background-color: #2bff88;
    border: 1px solid #2bff88;
}

QProgressBar {
    background-color: #e8ecf1;
    border: 1px solid #2bff88;
    border-radius: 4px;
    color: #333;
    text-align: center;
}

QProgressBar::chunk {
    background-color: #2bff88;
}

QStatusBar {
    background-color: #e8ecf1;
    color: #333;
    border-top: 1px solid #2bff88;
}

QToolBar {
    background-color: #e8ecf1;
    border-bottom: 1px solid #2bff88;
    spacing: 5px;
}

QToolBar::handle {
    background-color: #2bff88;
}

QToolButton {
    background-color: transparent;
    color: #333;
    padding: 4px;
    border: 1px solid transparent;
    border-radius: 3px;
}

QToolButton:hover {
    border: 1px solid #2bff88;
}

QToolButton:pressed {
    background-color: #2bff88;
    color: #000;
}

QScrollBar:vertical {
    background-color: #e8ecf1;
    width: 12px;
    border: none;
}

QScrollBar::handle:vertical {
    background-color: #2bff88;
    border-radius: 6px;
    min-height: 20px;
}

QScrollBar::handle:vertical:hover {
    background-color: #1fff6e;
}

QScrollBar:horizontal {
    background-color: #e8ecf1;
    height: 12px;
    border: none;
}

QScrollBar::handle:horizontal {
    background-color: #2bff88;
    border-radius: 6px;
    min-width: 20px;
}

QScrollBar::handle:horizontal:hover {
    background-color: #1fff6e;
}

QScrollBar::add-line, QScrollBar::sub-line {
    background-color: none;
}

QMessageBox {
    background-color: #f5f7fa;
}

QMessageBox QLabel {
    color: #333;
}
"""


def get_theme(theme_name: str = "dark") -> str:
    """
    Retorna o tema CSS baseado no nome.

    Args:
        theme_name: "dark" ou "light"

    Returns:
        String com CSS tema PyQt6
    """
    if theme_name.lower() == "light":
        return LIGHT_THEME
    return DARK_THEME


def get_color_palette(theme_name: str = "dark") -> dict:
    """
    Retorna paleta de cores para o tema.

    Args:
        theme_name: "dark" ou "light"

    Returns:
        Dicionário com cores nomeadas
    """
    if theme_name.lower() == "light":
        return {
            "bg": "#f5f7fa",
            "bg_alt": "#e8ecf1",
            "text": "#333",
            "text_alt": "#666",
            "primary": "#2bff88",
            "primary_hover": "#1fff6e",
            "primary_active": "#00cc55",
            "border": "#ddd",
            "input_bg": "#fff",
        }

    return {
        "bg": "#06080c",
        "bg_alt": "#0a0e14",
        "text": "#e0e0e0",
        "text_alt": "#999",
        "primary": "#2bff88",
        "primary_hover": "#1fff6e",
        "primary_active": "#00cc55",
        "border": "#2bff88",
        "input_bg": "#0f1419",
    }
