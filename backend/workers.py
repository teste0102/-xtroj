#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
  WORKER THREADS — Executar operações backend sem bloquear GUI
==============================================================================

Workers rodam em threads separadas e emitem signals para GUI via SignalBridge.
Cada operação pesada (captura, análise, cracking) tem seu próprio worker.

Tipos:
- CaptureWorker: captura passiva de pacotes com tcpdump
- AnalysisWorker: análise de pacotes em background
- CrackingWorker: GPU cracking com hashcat/aircrack
"""

from PyQt6.QtCore import QObject, QThread, pyqtSignal, QRunnable, QThreadPool
import logging
import threading
import time
from typing import Optional, Dict, Any, Callable
from pathlib import Path
import queue


class WorkerThread(QThread):
    """
    Base para workers que rodam em threads QThread.
    Emite signals de progresso e conclusão.
    """

    finished = pyqtSignal()
    error = pyqtSignal(str)

    def __init__(self, name: str = "WorkerThread"):
        super().__init__()
        self.name = name
        self.logger = logging.getLogger(f"backend.{name}")
        self._running = True
        self._paused = False

    def run(self):
        """Override em subclasses."""
        try:
            self.execute()
        except Exception as e:
            self.logger.error(f"Erro em {self.name}: {e}", exc_info=True)
            self.error.emit(str(e))
        finally:
            self.finished.emit()

    def execute(self):
        """Implementar em subclasse."""
        raise NotImplementedError

    def stop(self):
        """Sinal para parar o worker."""
        self._running = False

    def pause(self):
        """Pausar o worker."""
        self._paused = True

    def resume(self):
        """Retomar o worker."""
        self._paused = False


class CaptureWorker(WorkerThread):
    """
    Worker para captura de pacotes.
    Emite signals quando novos pacotes chegam.
    """

    novo_pacote = pyqtSignal(dict)
    captura_iniciada = pyqtSignal(dict)
    captura_parada = pyqtSignal(str)
    status_atualizado = pyqtSignal(dict)

    def __init__(self, gerenciador_captura, interface: str = "any",
                 filtro: str = "", hop: bool = False):
        super().__init__("CaptureWorker")
        self.gerenciador_captura = gerenciador_captura
        self.interface = interface
        self.filtro = filtro
        self.hop = hop
        self.ultima_contagem = 0
        self.ultima_atualizacao = time.time()

    def execute(self):
        """Executa captura passiva em background."""
        try:
            self.logger.info(f"Iniciando captura em {self.interface}")
            self.captura_iniciada.emit({
                "interface": self.interface,
                "filtro": self.filtro,
                "timestamp": time.time()
            })

            # Iniciar captura (bloqueia até parar)
            self.gerenciador_captura.iniciar(
                self.interface,
                self.filtro,
                hop=self.hop,
                hop_banda="ambas"
            )

            # Monitorar novos pacotes durante captura
            while self._running:
                if self._paused:
                    time.sleep(0.1)
                    continue

                # Atualizar status a cada 500ms
                agora = time.time()
                if agora - self.ultima_atualizacao >= 0.5:
                    stats = self.gerenciador_captura.analisador.estatisticas
                    contagem_nova = stats.total_pacotes if stats else 0

                    if contagem_nova > self.ultima_contagem:
                        self.status_atualizado.emit({
                            "pacotes_total": contagem_nova,
                            "bytes_total": stats.total_bytes if stats else 0,
                            "timestamp": agora
                        })
                        self.ultima_contagem = contagem_nova

                    self.ultima_atualizacao = agora

                time.sleep(0.1)

        except Exception as e:
            self.logger.error(f"Erro na captura: {e}", exc_info=True)
            self.error.emit(str(e))

        finally:
            try:
                self.gerenciador_captura.parar("worker parou")
                self.captura_parada.emit("captura finalizada")
                self.logger.info("Captura finalizada")
            except Exception as e:
                self.logger.error(f"Erro ao parar captura: {e}")


class AnalysisWorker(WorkerThread):
    """
    Worker para análise de pacotes PCAP.
    Pode ser offline (arquivo .pcap) ou online (gerenciador existente).
    """

    progresso = pyqtSignal(int)  # 0-100
    analise_concluida = pyqtSignal(dict)  # {estatisticas, alertas, etc}

    def __init__(self, gerenciador_captura, caminho_pcap: Optional[str] = None):
        super().__init__("AnalysisWorker")
        self.gerenciador_captura = gerenciador_captura
        self.caminho_pcap = caminho_pcap
        self.analisador = gerenciador_captura.analisador if gerenciador_captura else None

    def execute(self):
        """Executa análise de pacotes."""
        try:
            if self.caminho_pcap:
                # Análise offline de arquivo PCAP
                self.logger.info(f"Analisando PCAP: {self.caminho_pcap}")
                self.gerenciador_captura.analisar_arquivo(self.caminho_pcap, gravar=False)

            # Extrair estatísticas
            if self.analisador:
                self.progresso.emit(50)
                stats = self.analisador.estatisticas

                self.logger.info(f"Análise concluída: {stats.total_pacotes} pacotes")
                self.progresso.emit(100)

                self.analise_concluida.emit({
                    "total_pacotes": stats.total_pacotes,
                    "total_bytes": stats.total_bytes,
                    "protocols": dict(stats.protocolos),
                    "alertas": self.analisador.alertas,
                    "timestamp": time.time()
                })

        except Exception as e:
            self.logger.error(f"Erro na análise: {e}", exc_info=True)
            self.error.emit(str(e))


class CrackingWorker(WorkerThread):
    """
    Worker para GPU cracking com hashcat/aircrack.
    Emite progresso periodicamente.
    """

    progresso = pyqtSignal(dict)  # {pct, eta, estado}
    cracking_concluido = pyqtSignal(dict)  # {sucesso, senha, tempo_total}

    def __init__(self, wordlist_cracker, bssid: str, pcap_arquivo: str,
                 wordlist_arquivo: str):
        super().__init__("CrackingWorker")
        self.wordlist_cracker = wordlist_cracker
        self.bssid = bssid
        self.pcap_arquivo = pcap_arquivo
        self.wordlist_arquivo = wordlist_arquivo
        self.tempo_inicio = None

    def execute(self):
        """Executa GPU cracking."""
        try:
            self.tempo_inicio = time.time()
            self.logger.info(f"Iniciando cracking: {self.bssid}")

            self.progresso.emit({
                "pct": 0,
                "eta": "calculando...",
                "estado": "iniciando"
            })

            # Executar cracking (bloqueia)
            # Callback de progresso emitido a cada iteração pelo wordlist_cracker
            resultado = self.wordlist_cracker.quebra_wpa2(
                self.bssid,
                Path(self.pcap_arquivo),
                self.wordlist_arquivo
            )

            tempo_total = time.time() - self.tempo_inicio

            self.logger.info(f"Cracking concluído em {tempo_total:.1f}s")
            self.progresso.emit({
                "pct": 100,
                "eta": "0",
                "estado": "concluído"
            })

            self.cracking_concluido.emit({
                "sucesso": resultado is not None,
                "senha": resultado,
                "tempo_total": tempo_total,
                "arquivo": str(self.pcap_arquivo)
            })

        except Exception as e:
            tempo_total = time.time() - self.tempo_inicio if self.tempo_inicio else 0
            self.logger.error(f"Erro no cracking: {e}", exc_info=True)
            self.error.emit(str(e))

            self.cracking_concluido.emit({
                "sucesso": False,
                "senha": None,
                "tempo_total": tempo_total,
                "erro": str(e)
            })


class WorkerPool(QObject):
    """
    Pool de workers para gerenciar múltiplas operações em paralelo.
    """

    def __init__(self):
        super().__init__()
        self.logger = logging.getLogger("backend.WorkerPool")
        self.workers: Dict[str, WorkerThread] = {}
        self.thread_pool = QThreadPool()
        self.thread_pool.setMaxThreadCount(4)  # Máx 4 workers paralelos

    def __del__(self):
        """Cleanup: para todos os workers."""
        try:
            self.parar_todos()
        except Exception as e:
            self.logger.error(f"Erro durante cleanup do WorkerPool: {e}")

    def adicionar_worker(self, nome: str, worker: WorkerThread) -> None:
        """Adiciona e inicia um worker."""
        if nome in self.workers:
            self.logger.warning(f"Worker {nome} já existe, substituindo")
            self.parar_worker(nome)

        self.workers[nome] = worker
        # Conexões de signals com referência para desconectar depois
        worker.finished.connect(lambda: self._on_worker_finished(nome))
        worker.error.connect(lambda e: self._on_worker_error(nome, e))
        worker.start()
        self.logger.info(f"Worker {nome} iniciado")

    def parar_worker(self, nome: str) -> None:
        """Para um worker."""
        if nome not in self.workers:
            return

        worker = self.workers[nome]
        # Desconectar signals antes de parar
        try:
            worker.finished.disconnect()
            worker.error.disconnect()
        except RuntimeError:
            pass

        worker.stop()
        worker.wait(5000)  # Esperar 5s para terminar

        self.logger.info(f"Worker {nome} parado")

    def parar_todos(self) -> None:
        """Para todos os workers."""
        for nome in list(self.workers.keys()):
            self.parar_worker(nome)

    def _on_worker_finished(self, nome: str) -> None:
        """Callback quando worker termina."""
        if nome in self.workers:
            del self.workers[nome]
        self.logger.info(f"Worker {nome} finalizado")

    def _on_worker_error(self, nome: str, erro: str) -> None:
        """Callback quando worker tem erro."""
        self.logger.error(f"Worker {nome} erro: {erro}")


__all__ = [
    'WorkerThread',
    'CaptureWorker',
    'AnalysisWorker',
    'CrackingWorker',
    'WorkerPool'
]
