#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
  EXEMPLO DE USO DO BACKEND PELA GUI
==============================================================================

Este arquivo mostra como a GUI PyQt6 deve usar o BackendCore.
Demonstra:
1. Inicializar BackendCore
2. Conectar signals
3. Chamar slots do backend
4. Processar resultados

CONFIGURAÇÃO DE CREDENCIAIS:
Para usar em desenvolvimento, defina as variáveis de ambiente:
  export ANALISADOR_USUARIO=seu_usuario
  export ANALISADOR_SENHA=sua_senha
  python3 EXEMPLO_USO_GUI.py

NUNCA hardcode credenciais em exemplos ou código.
"""

from PyQt6.QtCore import Qt, pyqtSlot
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLineEdit, QLabel, QTextEdit, QTableWidget, QTableWidgetItem
)

from backend.core import BackendCore


class ExemploMainWindow(QMainWindow):
    """Exemplo de como integrar BackendCore na GUI."""

    def __init__(self):
        super().__init__()

        # Inicializar backend
        self.backend = BackendCore(verbose=False)

        # Conectar TODOS os signals do backend
        self._conectar_signals()

        # Build UI
        self._build_ui()

        self.setWindowTitle("Exemplo de Integração BackendCore")
        self.resize(800, 600)

    def _conectar_signals(self):
        """Conectar signals do backend aos slots da GUI."""

        # Autenticação
        self.backend.signals.autenticacao_resultado.connect(self._on_autenticacao)

        # Captura
        self.backend.signals.captura_iniciada.connect(self._on_captura_iniciada)
        self.backend.signals.captura_parada.connect(self._on_captura_parada)
        self.backend.signals.status_atualizado.connect(self._on_status_atualizado)
        self.backend.signals.pacotes_recebidos.connect(self._on_pacotes_recebidos)

        # Análise
        self.backend.signals.analise_concluida.connect(self._on_analise_concluida)

        # Cracking
        self.backend.signals.cracking_progresso.connect(self._on_cracking_progresso)
        self.backend.signals.cracking_concluido.connect(self._on_cracking_concluido)

        # Alertas e Erros
        self.backend.signals.alerta.connect(self._on_alerta)
        self.backend.signals.erro.connect(self._on_erro)
        self.backend.signals.log_atualizado.connect(self._on_log)

    def _build_ui(self):
        """Build interface de exemplo."""
        central = QWidget()
        self.setCentralWidget(central)

        layout = QVBoxLayout()

        # ========== LOGIN ==========
        login_layout = QHBoxLayout()

        self.usuario_input = QLineEdit()
        self.usuario_input.setPlaceholderText("Digite seu usuário")
        self.senha_input = QLineEdit()
        self.senha_input.setPlaceholderText("Digite sua senha")
        self.senha_input.setEchoMode(QLineEdit.EchoMode.Password)

        self.login_btn = QPushButton("Login")
        self.login_btn.clicked.connect(self._on_login_clicked)

        login_layout.addWidget(QLabel("Usuário:"))
        login_layout.addWidget(self.usuario_input)
        login_layout.addWidget(QLabel("Senha:"))
        login_layout.addWidget(self.senha_input)
        login_layout.addWidget(self.login_btn)

        layout.addLayout(login_layout)

        # ========== CAPTURA ==========
        captura_layout = QHBoxLayout()

        self.interface_input = QLineEdit("eth0")
        self.filtro_input = QLineEdit("tcp port 80")

        self.iniciar_btn = QPushButton("Iniciar Captura")
        self.iniciar_btn.clicked.connect(self._on_iniciar_clicked)
        self.iniciar_btn.setEnabled(False)

        self.parar_btn = QPushButton("Parar Captura")
        self.parar_btn.clicked.connect(self._on_parar_clicked)
        self.parar_btn.setEnabled(False)

        captura_layout.addWidget(QLabel("Interface:"))
        captura_layout.addWidget(self.interface_input)
        captura_layout.addWidget(QLabel("Filtro:"))
        captura_layout.addWidget(self.filtro_input)
        captura_layout.addWidget(self.iniciar_btn)
        captura_layout.addWidget(self.parar_btn)

        layout.addLayout(captura_layout)

        # ========== STATUS ==========
        self.status_label = QLabel("Status: Desconectado")
        layout.addWidget(self.status_label)

        # ========== LOG ==========
        self.log_display = QTextEdit()
        self.log_display.setReadOnly(True)
        layout.addWidget(QLabel("Log:"))
        layout.addWidget(self.log_display)

        # ========== TABELA DE PACOTES ==========
        self.pacotes_table = QTableWidget()
        self.pacotes_table.setColumnCount(5)
        self.pacotes_table.setHorizontalHeaderLabels([
            "Protocolo", "Origem", "Destino", "Porta", "Tamanho"
        ])
        layout.addWidget(QLabel("Pacotes:"))
        layout.addWidget(self.pacotes_table)

        central.setLayout(layout)

    # ========== SLOTS (callbacks dos signals do backend) ==========

    @pyqtSlot(bool, str)
    def _on_autenticacao(self, sucesso: bool, mensagem: str):
        """Signal: autenticacao_resultado"""
        self._log(f"[AUTH] {mensagem}")

        if sucesso:
            self.status_label.setText(f"Status: Autenticado")
            self.iniciar_btn.setEnabled(True)
            self.login_btn.setEnabled(False)
        else:
            self.status_label.setText(f"Status: Erro - {mensagem}")

    @pyqtSlot(dict)
    def _on_captura_iniciada(self, dados: dict):
        """Signal: captura_iniciada"""
        interface = dados.get('interface', '?')
        filtro = dados.get('filtro', '')
        self._log(f"[CAPTURA] Iniciada em {interface} - Filtro: {filtro}")
        self.parar_btn.setEnabled(True)
        self.iniciar_btn.setEnabled(False)

    @pyqtSlot(str)
    def _on_captura_parada(self, motivo: str):
        """Signal: captura_parada"""
        self._log(f"[CAPTURA] Parada: {motivo}")
        self.parar_btn.setEnabled(False)
        self.iniciar_btn.setEnabled(True)

    @pyqtSlot(dict)
    def _on_status_atualizado(self, dados: dict):
        """Signal: status_atualizado"""
        pacotes = dados.get('pacotes_total', 0)
        bytes_total = dados.get('bytes_total', 0)

        kb = bytes_total / 1024 if bytes_total > 0 else 0
        self._log(f"[STATUS] {pacotes} pacotes | {kb:.1f} KB")

    @pyqtSlot(list)
    def _on_pacotes_recebidos(self, pacotes: list):
        """Signal: pacotes_recebidos"""
        # Adicionar pacotes à tabela (últimos 10)
        self.pacotes_table.setRowCount(0)

        for pkt in pacotes[-10:]:
            row = self.pacotes_table.rowCount()
            self.pacotes_table.insertRow(row)

            self.pacotes_table.setItem(row, 0, QTableWidgetItem(pkt.get('protocolo', '?')))
            self.pacotes_table.setItem(row, 1, QTableWidgetItem(pkt.get('src_ip', '?')))
            self.pacotes_table.setItem(row, 2, QTableWidgetItem(pkt.get('dst_ip', '?')))
            self.pacotes_table.setItem(row, 3, QTableWidgetItem(str(pkt.get('dst_port', '?'))))
            self.pacotes_table.setItem(row, 4, QTableWidgetItem(str(pkt.get('tamanho', '?'))))

    @pyqtSlot(dict)
    def _on_analise_concluida(self, dados: dict):
        """Signal: analise_concluida"""
        self._log(f"[ANÁLISE] Concluída - {dados.get('total_pacotes')} pacotes")

    @pyqtSlot(dict)
    def _on_cracking_progresso(self, dados: dict):
        """Signal: cracking_progresso"""
        pct = dados.get('progresso_pct', 0)
        self._log(f"[CRACKING] {pct:.1f}% - {dados.get('estado', '?')}")

    @pyqtSlot(dict)
    def _on_cracking_concluido(self, dados: dict):
        """Signal: cracking_concluido"""
        sucesso = dados.get('sucesso', False)
        senha = dados.get('senha', '(não encontrada)')
        tempo = dados.get('tempo_total', 0)

        self._log(f"[CRACKING] {'SUCESSO' if sucesso else 'FALHA'} - {tempo:.1f}s - {senha}")

    @pyqtSlot(str, str)
    def _on_alerta(self, nivel: str, mensagem: str):
        """Signal: alerta"""
        self._log(f"[{nivel}] {mensagem}")

    @pyqtSlot(str)
    def _on_erro(self, mensagem: str):
        """Signal: erro"""
        self._log(f"[ERRO] {mensagem}")

    @pyqtSlot(str, str)
    def _on_log(self, categoria: str, mensagem: str):
        """Signal: log_atualizado"""
        self._log(f"[{categoria}] {mensagem}")

    # ========== BUTTON HANDLERS (GUI → Backend) ==========

    def _on_login_clicked(self):
        """Usuário clicou em Login."""
        usuario = self.usuario_input.text()
        senha = self.senha_input.text()

        # Chamar slot do backend
        self.backend.fazer_login(usuario, senha)

    def _on_iniciar_clicked(self):
        """Usuário clicou em Iniciar Captura."""
        interface = self.interface_input.text() or "any"
        filtro = self.filtro_input.text() or ""

        # Chamar slot do backend
        self.backend.iniciar_escuta(interface, filtro, hop=False)

    def _on_parar_clicked(self):
        """Usuário clicou em Parar Captura."""
        # Chamar slot do backend
        self.backend.parar_escuta()

    # ========== HELPERS ==========

    def _log(self, mensagem: str):
        """Adicionar mensagem ao log display."""
        self.log_display.append(mensagem)
        # Auto-scroll para o fim
        scrollbar = self.log_display.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())

    def closeEvent(self, event):
        """Cleanup ao fechar."""
        self.backend.encerrar()
        super().closeEvent(event)


if __name__ == "__main__":
    import sys
    from PyQt6.QtWidgets import QApplication

    app = QApplication(sys.argv)
    window = ExemploMainWindow()
    window.show()
    sys.exit(app.exec())
