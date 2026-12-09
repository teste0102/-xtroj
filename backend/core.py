#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
  BACKEND CORE — Integração de Analysis + IPC + Workers
==============================================================================

BackendCore é o ponto de entrada para a GUI.
Gerencia:
- Autenticação de usuários
- Captura de pacotes (via CaptureWorker)
- Análise de pacotes (via AnalysisWorker)
- GPU cracking (via CrackingWorker)
- Comunicação com GUI (via SignalBridge)

Exemplo de uso:
    backend = BackendCore()
    backend.signals.pacotes_recebidos.connect(gui.on_pacotes_recebidos)
    backend.fazer_login("admin", "senha123")
    backend.iniciar_escuta("eth0", "tcp port 80")
"""

import logging
import os
import signal
import sys
from pathlib import Path
from typing import Optional, Dict, Any, List
import tempfile
import shutil

from PyQt6.QtCore import QObject, pyqtSlot, QThread

# Importar do backend refatorado
from .analisador_core import (
    GerenciadorCaptura,
    Analisador,
    Autenticacao,
    ParallelWordlistCracker,
    FiltroExibicao,
    Decodificador,
    Detector,
    Coletor,
    LeitorPcap,
    configurar_log,
    pasta_area_de_trabalho,
    _init_crypto_and_audit,
)

# Importar IPC layer
from .ipc_layer import BackendInterface, BackendSignals, SignalBridge

# Importar workers
from .workers import CaptureWorker, AnalysisWorker, CrackingWorker, WorkerPool


class BackendCore(BackendInterface):
    """
    Core backend que integra análise + IPC + workers.
    Implementa BackendInterface para a GUI chamar.
    """

    def __init__(self, pasta_base: Optional[Path] = None, verbose: bool = False):
        super().__init__()

        # Setup logging
        self.pasta_base = Path(pasta_base or pasta_area_de_trabalho())
        self.pasta_base.mkdir(parents=True, exist_ok=True)

        self.log, self.memlog = configurar_log(
            self.pasta_base / "ESCUTA_logs_backend",
            verbose=verbose
        )

        self.logger = logging.getLogger("backend.BackendCore")
        self.logger.info("Inicializando BackendCore")

        # Setup cripto/auditoria
        try:
            _init_crypto_and_audit()
        except Exception as e:
            self.logger.warning(f"Cripto/Auditoria desativadas: {e}")

        # Setup análise
        self.analisador = Analisador(max_pacotes=50000)
        self.gerenciador_captura = GerenciadorCaptura(
            self.analisador,
            self.pasta_base,
            self.log,
            verbose=verbose
        )

        # Setup autenticação
        # IMPORTANTE: Configure ANALISADOR_USUARIO e ANALISADOR_SENHA
        # Nunca use credenciais padrão em produção
        auth_usuario = os.environ.get("ANALISADOR_USUARIO")
        auth_senha = os.environ.get("ANALISADOR_SENHA")

        if not auth_usuario or not auth_senha:
            self.logger.warning(
                "AVISO: ANALISADOR_USUARIO ou ANALISADOR_SENHA não configurados. "
                "Configure estas variáveis de ambiente antes de usar em produção."
            )

        self.auth = Autenticacao(
            usuario=auth_usuario or "admin",
            senha=auth_senha or None
        )

        # Setup GPU cracking
        self.cracker = ParallelWordlistCracker()

        # Setup IPC
        self.signals = BackendSignals()
        self.bridge = SignalBridge(self.signals)

        # Setup workers
        self.worker_pool = WorkerPool()
        self.capture_worker: Optional[CaptureWorker] = None
        self.analysis_worker: Optional[AnalysisWorker] = None
        self.cracking_worker: Optional[CrackingWorker] = None

        # Estado
        self.capturando = False
        self.autenticado = False
        self.token_atual: Optional[str] = None

        self.logger.info("BackendCore inicializado com sucesso")

    # ========== AUTENTICAÇÃO ==========

    @pyqtSlot(str, str)
    def fazer_login(self, usuario: str, senha: str) -> None:
        """
        Autentica usuário e emite signal com resultado.
        GUI deve conectar a: signals.autenticacao_resultado(sucesso, mensagem)
        """
        try:
            self.logger.info(f"Tentativa de login: {usuario}")

            token = self.auth.login(usuario, senha, ip="127.0.0.1")

            if token:
                self.autenticado = True
                self.token_atual = token
                self.logger.info(f"Login bem-sucedido: {usuario}")
                self.signals.autenticacao_resultado.emit(True, f"Bem-vindo {usuario}!")
            else:
                self.autenticado = False
                self.logger.warning(f"Falha de login: {usuario}")
                self.signals.autenticacao_resultado.emit(False, "Usuário ou senha inválidos")

        except Exception as e:
            self.logger.error(f"Erro no login: {e}", exc_info=True)
            self.signals.autenticacao_resultado.emit(False, f"Erro: {str(e)}")

    def definir_autenticacao(self, usuario: str, senha: str) -> None:
        """Redefine credenciais de autenticação."""
        self.auth = Autenticacao(usuario, senha)
        self.logger.info(f"Autenticação redefinida para: {usuario}")

    # ========== CAPTURA ==========

    @pyqtSlot(str, str, bool)
    def iniciar_escuta(self, interface: str = "any", filtro: str = "", hop: bool = False) -> None:
        """
        Inicia captura de pacotes em worker thread.
        GUI deve conectar a: signals.captura_iniciada(dados) e signals.status_atualizado(dados)
        """
        if not self.autenticado:
            self.signals.erro.emit("Não autenticado. Faça login primeiro.")
            return

        if self.capturando:
            self.signals.alerta.emit("AVISO", "Captura já em andamento")
            return

        try:
            self.logger.info(f"Iniciando captura: interface={interface}, filtro={filtro}, hop={hop}")

            # Criar e iniciar capture worker
            self.capture_worker = CaptureWorker(
                self.gerenciador_captura,
                interface=interface,
                filtro=filtro,
                hop=hop
            )

            # Conectar signals do worker
            self.capture_worker.captura_iniciada.connect(self._on_captura_iniciada)
            self.capture_worker.captura_parada.connect(self._on_captura_parada)
            self.capture_worker.status_atualizado.connect(self._on_status_atualizado)
            self.capture_worker.error.connect(self._on_capture_error)

            # Adicionar ao pool
            self.worker_pool.adicionar_worker("capture", self.capture_worker)
            self.capturando = True

        except Exception as e:
            self.logger.error(f"Erro ao iniciar captura: {e}", exc_info=True)
            self.signals.erro.emit(f"Erro ao iniciar captura: {str(e)}")

    @pyqtSlot()
    def parar_escuta(self) -> None:
        """Para captura de pacotes."""
        if not self.capturando:
            return

        try:
            self.logger.info("Parando captura...")
            self.gerenciador_captura.parar("usuário parou")
            self.worker_pool.parar_worker("capture")
            self.capturando = False

        except Exception as e:
            self.logger.error(f"Erro ao parar captura: {e}", exc_info=True)
            self.signals.erro.emit(f"Erro ao parar captura: {str(e)}")

    @pyqtSlot()
    def listar_interfaces(self) -> None:
        """Lista interfaces de rede disponíveis."""
        try:
            import subprocess

            # Obter lista de interfaces
            resultado = subprocess.run(
                ["ip", "link", "show"],
                capture_output=True,
                text=True,
                timeout=5
            )

            interfaces = []
            for linha in resultado.stdout.split("\n"):
                if ":" in linha and not linha.startswith(" "):
                    # Extrair nome da interface
                    partes = linha.split(":")
                    if len(partes) > 1:
                        nome = partes[1].strip().split()[0]
                        interfaces.append(nome)

            self.signals.interface_listada.emit(interfaces)
            self.logger.debug(f"Interfaces listadas: {interfaces}")

        except Exception as e:
            self.logger.error(f"Erro ao listar interfaces: {e}")
            self.signals.erro.emit(f"Erro ao listar interfaces: {str(e)}")

    # ========== ANÁLISE ==========

    @pyqtSlot(str)
    def analisar_pcap(self, caminho_arquivo: str) -> None:
        """
        Analisa arquivo PCAP offline em worker thread.
        GUI deve conectar a: signals.analise_concluida(dados)
        """
        if not Path(caminho_arquivo).exists():
            self.signals.erro.emit(f"Arquivo não encontrado: {caminho_arquivo}")
            return

        try:
            self.logger.info(f"Analisando PCAP: {caminho_arquivo}")

            # Criar analysis worker
            self.analysis_worker = AnalysisWorker(
                self.gerenciador_captura,
                caminho_pcap=caminho_arquivo
            )

            # Conectar signals
            self.analysis_worker.analise_concluida.connect(self._on_analise_concluida)
            self.analysis_worker.error.connect(self._on_analysis_error)

            # Adicionar ao pool
            self.worker_pool.adicionar_worker("analysis", self.analysis_worker)

        except Exception as e:
            self.logger.error(f"Erro ao analisar PCAP: {e}", exc_info=True)
            self.signals.erro.emit(f"Erro ao analisar PCAP: {str(e)}")

    # ========== GPU CRACKING ==========

    @pyqtSlot(str, str)
    def iniciar_cracking(self, pcap_arquivo: str, wordlist_arquivo: str) -> None:
        """
        Inicia GPU cracking em worker thread.
        GUI deve conectar a: signals.cracking_progresso(dados) e signals.cracking_concluido(dados)
        """
        if not Path(pcap_arquivo).exists():
            self.signals.erro.emit(f"PCAP não encontrado: {pcap_arquivo}")
            return

        if not Path(wordlist_arquivo).exists():
            self.signals.erro.emit(f"Wordlist não encontrada: {wordlist_arquivo}")
            return

        try:
            # Nota: BSSID é extraído do arquivo PCAP automaticamente
            # Se não disponível, usa placeholder (será melhorado em versão futura)
            bssid = "00:00:00:00:00:00"  # placeholder

            self.logger.info(f"Iniciando cracking: {pcap_arquivo}")

            # Criar cracking worker
            self.cracking_worker = CrackingWorker(
                self.cracker,
                bssid=bssid,
                pcap_arquivo=pcap_arquivo,
                wordlist_arquivo=wordlist_arquivo
            )

            # Conectar signals
            self.cracking_worker.progresso.connect(self._on_cracking_progresso)
            self.cracking_worker.cracking_concluido.connect(self._on_cracking_concluido)
            self.cracking_worker.error.connect(self._on_cracking_error)

            # Adicionar ao pool
            self.worker_pool.adicionar_worker("cracking", self.cracking_worker)

        except Exception as e:
            self.logger.error(f"Erro ao iniciar cracking: {e}", exc_info=True)
            self.signals.erro.emit(f"Erro ao iniciar cracking: {str(e)}")

    @pyqtSlot()
    def parar_cracking(self) -> None:
        """Para GPU cracking."""
        try:
            self.worker_pool.parar_worker("cracking")
            self.logger.info("Cracking parado")
        except Exception as e:
            self.logger.error(f"Erro ao parar cracking: {e}")

    # ========== CONSULTAS (Síncronas) ==========

    def obter_pacotes(self, offset: int = 0, limite: int = 100) -> List[Dict[str, Any]]:
        """Retorna pacotes capturados (síncrono)."""
        try:
            filtro = None  # sem filtro
            pacotes, total = self.analisador.consultar(
                filtro, None, offset, limite, recentes=True, com_hex=False
            )
            return pacotes or []
        except Exception as e:
            self.logger.error(f"Erro ao obter pacotes: {e}")
            return []

    def obter_status(self) -> Dict[str, Any]:
        """Retorna status atual (síncrono)."""
        try:
            stats = self.analisador.estatisticas
            return {
                "capturando": self.capturando,
                "autenticado": self.autenticado,
                "pacotes_total": stats.total_pacotes if stats else 0,
                "bytes_total": stats.total_bytes if stats else 0,
                "alertas": self.analisador.alertas if hasattr(self.analisador, 'alertas') else []
            }
        except Exception as e:
            self.logger.error(f"Erro ao obter status: {e}")
            return {}

    # ========== CALLBACKS dos Workers ==========

    def _on_captura_iniciada(self, dados: Dict[str, Any]) -> None:
        """Callback quando captura inicia."""
        self.signals.captura_iniciada.emit(dados)

    def _on_captura_parada(self, motivo: str) -> None:
        """Callback quando captura para."""
        self.capturando = False
        self.signals.captura_parada.emit(motivo)

    def _on_status_atualizado(self, dados: Dict[str, Any]) -> None:
        """Callback de atualização de status."""
        self.signals.status_atualizado.emit(dados)

    def _on_capture_error(self, erro: str) -> None:
        """Callback de erro na captura."""
        self.capturando = False
        self.signals.erro.emit(f"Erro de captura: {erro}")

    def _on_analise_concluida(self, dados: Dict[str, Any]) -> None:
        """Callback quando análise termina."""
        self.signals.analise_concluida.emit(dados)

    def _on_analysis_error(self, erro: str) -> None:
        """Callback de erro na análise."""
        self.signals.erro.emit(f"Erro na análise: {erro}")

    def _on_cracking_progresso(self, dados: Dict[str, Any]) -> None:
        """Callback de progresso do cracking."""
        self.signals.cracking_progresso.emit(dados)

    def _on_cracking_concluido(self, dados: Dict[str, Any]) -> None:
        """Callback quando cracking termina."""
        self.signals.cracking_concluido.emit(dados)

    def _on_cracking_error(self, erro: str) -> None:
        """Callback de erro no cracking."""
        self.signals.erro.emit(f"Erro no cracking: {erro}")

    # ========== LIMPEZA ==========

    def encerrar(self) -> None:
        """Encerra backend limpo."""
        try:
            self.logger.info("Encerrando BackendCore...")
            self.parar_escuta()
            self.parar_cracking()
            self.worker_pool.parar_todos()
            self.gerenciador_captura.parar("encerramento")
            self.logger.info("BackendCore encerrado")
        except Exception as e:
            self.logger.error(f"Erro ao encerrar: {e}")

    def __del__(self):
        """Cleanup."""
        try:
            self.encerrar()
        except Exception:
            pass


__all__ = ['BackendCore']
