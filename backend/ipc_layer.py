#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
  IPC LAYER — Comunicação Backend ↔ GUI via PyQt6 Signals/Slots
==============================================================================

Camada de comunicação entre backend Python e GUI PyQt6 usando signals/slots.
Permite comunicação assíncrona sem bloquear a GUI.

Signals emitidos pelo backend para a GUI:
- pacotes_recebidos: lista de novos pacotes
- status_atualizado: dicionário com status do servidor
- alertas: mensagem de alerta
- erro: mensagem de erro
- autenticacao_resultado: resultado do login (sucesso/falha)
- cracking_progresso: progresso do GPU cracking
- cracking_concluido: resultado final do cracking

Slots da GUI chamam backend:
- fazer_login(usuario, senha)
- iniciar_escuta(interface, filtro)
- parar_escuta()
- analisar_pcap(arquivo)
"""

from PyQt6.QtCore import QObject, pyqtSignal, pyqtSlot
import logging
import json
import time
from typing import Optional, Dict, Any, List


class BackendSignals(QObject):
    """
    Sinais emitidos pelo backend para a GUI.
    Todos os signals rodam na thread GUI (thread-safe).
    """

    # ========== AUTENTICAÇÃO ==========
    autenticacao_resultado = pyqtSignal(bool, str)  # (sucesso, mensagem)

    # ========== CAPTURA DE PACOTES ==========
    pacotes_recebidos = pyqtSignal(list)           # lista de novos pacotes
    captura_iniciada = pyqtSignal(dict)            # {interface, filtro, timestamp}
    captura_parada = pyqtSignal(str)               # motivo da parada

    # ========== STATUS ==========
    status_atualizado = pyqtSignal(dict)           # {pacotes_total, bytes_total, alertas, etc}
    interface_listada = pyqtSignal(list)           # lista de interfaces disponíveis

    # ========== ANÁLISE ==========
    analise_concluida = pyqtSignal(dict)           # {pcap, estatisticas, alertas}

    # ========== GPU CRACKING ==========
    cracking_progresso = pyqtSignal(dict)          # {progresso_pct, eta_segundos, estado}
    cracking_concluido = pyqtSignal(dict)          # {sucesso, senha, tempo_total, arquivo}

    # ========== ALERTAS E ERROS ==========
    alerta = pyqtSignal(str, str)                  # (nivel, mensagem) - nivel: "AVISO", "ALERTA", "CRÍTICO"
    erro = pyqtSignal(str)                         # mensagem de erro
    log_atualizado = pyqtSignal(str, str)          # (categoria, mensagem)


class BackendInterface(QObject):
    """
    Interface que a GUI usa para chamar métodos do backend.
    Implementado em backend/core.py:BackendCore
    """

    # Sinais que callback do backend emite
    signals = BackendSignals()

    def fazer_login(self, usuario: str, senha: str) -> None:
        """Autentica usuário. Resultado via autenticacao_resultado signal."""
        raise NotImplementedError

    def iniciar_escuta(self, interface: str = "any", filtro: str = "", hop: bool = False) -> None:
        """Inicia captura de pacotes. Atualiza via status_atualizado signal."""
        raise NotImplementedError

    def parar_escuta(self, motivo: str = "usuário parou") -> None:
        """Para captura de pacotes. Resultado via captura_parada signal."""
        raise NotImplementedError

    def listar_interfaces(self) -> None:
        """Lista interfaces de rede. Resultado via interface_listada signal."""
        raise NotImplementedError

    def analisar_pcap(self, caminho_arquivo: str) -> None:
        """Analisa arquivo PCAP offline. Resultado via analise_concluida signal."""
        raise NotImplementedError

    def iniciar_cracking(self, pcap_arquivo: str, wordlist_arquivo: str) -> None:
        """Inicia GPU cracking. Progresso via cracking_progresso, resultado via cracking_concluido."""
        raise NotImplementedError

    def parar_cracking(self) -> None:
        """Para o GPU cracking em execução."""
        raise NotImplementedError

    def obter_pacotes(self, offset: int = 0, limite: int = 100) -> List[Dict[str, Any]]:
        """Retorna pacotes capturados (síncrono, não emite signal)."""
        raise NotImplementedError

    def obter_status(self) -> Dict[str, Any]:
        """Retorna status atual (síncrono)."""
        raise NotImplementedError

    def definir_autenticacao(self, usuario: str, senha: str) -> None:
        """Define credenciais de autenticação (geralmente do env ou arquivo config)."""
        raise NotImplementedError


class SignalBridge(QObject):
    """
    Ponte para converter callbacks do backend em signals PyQt6.
    Permite que código backend não-Qt emita signals para a GUI Qt.
    """

    def __init__(self, signals: BackendSignals):
        super().__init__()
        self.signals = signals
        self.logger = logging.getLogger(__name__)

    # ========== Métodos para o backend chamar (thread-safe) ==========

    def emitir_autenticacao(self, sucesso: bool, mensagem: str) -> None:
        """Backend chama isto após tentar login."""
        self.signals.autenticacao_resultado.emit(sucesso, mensagem)
        self.logger.debug(f"Autenticação: {sucesso} - {mensagem}")

    def emitir_pacotes(self, pacotes: List[Dict[str, Any]]) -> None:
        """Backend chama isto quando novos pacotes chegam."""
        self.signals.pacotes_recebidos.emit(pacotes)

    def emitir_captura_iniciada(self, interface: str, filtro: str) -> None:
        """Backend chama isto quando captura inicia."""
        dados = {
            "interface": interface,
            "filtro": filtro,
            "timestamp": time.time()
        }
        self.signals.captura_iniciada.emit(dados)
        self.logger.info(f"Captura iniciada: {interface} - Filtro: {filtro}")

    def emitir_captura_parada(self, motivo: str = "desconhecido") -> None:
        """Backend chama isto quando captura para."""
        self.signals.captura_parada.emit(motivo)
        self.logger.info(f"Captura parada: {motivo}")

    def emitir_status(self, dados: Dict[str, Any]) -> None:
        """Backend chama isto para atualizar status em tempo real."""
        self.signals.status_atualizado.emit(dados)

    def emitir_interfaces(self, interfaces: List[str]) -> None:
        """Backend chama isto com lista de interfaces disponíveis."""
        self.signals.interface_listada.emit(interfaces)

    def emitir_analise(self, dados: Dict[str, Any]) -> None:
        """Backend chama isto após análise PCAP concluir."""
        self.signals.analise_concluida.emit(dados)

    def emitir_cracking_progresso(self, progresso_pct: float, eta_segundos: float, estado: str) -> None:
        """Backend chama isto periodicamente durante GPU cracking."""
        dados = {
            "progresso_pct": progresso_pct,
            "eta_segundos": eta_segundos,
            "estado": estado
        }
        self.signals.cracking_progresso.emit(dados)

    def emitir_cracking_concluido(self, sucesso: bool, senha: Optional[str], tempo_total: float, arquivo: str = "") -> None:
        """Backend chama isto quando GPU cracking termina."""
        dados = {
            "sucesso": sucesso,
            "senha": senha,
            "tempo_total": tempo_total,
            "arquivo": arquivo
        }
        self.signals.cracking_concluido.emit(dados)

    def emitir_alerta(self, nivel: str, mensagem: str) -> None:
        """Backend chama isto para emitir alertas."""
        self.signals.alerta.emit(nivel, mensagem)
        self.logger.warning(f"[{nivel}] {mensagem}")

    def emitir_erro(self, mensagem: str) -> None:
        """Backend chama isto para emitir erros."""
        self.signals.erro.emit(mensagem)
        self.logger.error(f"Erro: {mensagem}")

    def emitir_log(self, categoria: str, mensagem: str) -> None:
        """Backend chama isto para emitir logs."""
        self.signals.log_atualizado.emit(categoria, mensagem)
        self.logger.debug(f"[{categoria}] {mensagem}")


__all__ = [
    'BackendSignals',
    'BackendInterface',
    'SignalBridge'
]
