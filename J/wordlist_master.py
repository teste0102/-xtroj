#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
  WORDLIST MASTER — Cobertura Completa + Automação Inteligente
==============================================================================

  - WordlistSelector: Auto-detecção e seleção de wordlist otimizada
  - WordlistCache: Gerenciamento de cache (memória + disco) com LRU
  - WordlistValidator: Validação de integridade e cobertura
  - Automação completa e paralelização

  Uso:
      from wordlist_master import WordlistSelector, WordlistCache, WordlistValidator

      selector = WordlistSelector()
      melhor_wl = selector.selecionar_wordlist_otimizada(senha_alvo="minhaSenh4!")

      cache = WordlistCache()
      senhas = cache.cache_em_memoria("rockyou", limite_mb=500)

      validator = WordlistValidator()
      validator.validar_integridade("/usr/share/wordlists/rockyou.txt")
==============================================================================
"""

import hashlib
import json
import logging
import os
import pickle
import re
import shutil
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Dict, List, Optional, Tuple


class WordlistSelector:
    """
    Detecta características de senha (comprimento, complexidade) e retorna
    a wordlist mais otimizada para aquele perfil.
    """

    def __init__(self):
        """Inicializa o seletor com perfis de wordlist."""
        self.perfis = {
            "rockyou": {
                "ideal_para": "senhas comuns, brute force genérico",
                "tamanho_mb": 139,
                "senhas": 14344391,
                "range_comprimento": (1, 20),
                "pontos": 100,  # Mais cobertura geral
            },
            "fasttrack": {
                "ideal_para": "senhas rápidas, kali linux defaults",
                "tamanho_mb": 0.012,
                "senhas": 480,
                "range_comprimento": (5, 15),
                "pontos": 50,  # Rápido, pequeno
            },
            "common": {
                "ideal_para": "senhas muito comuns",
                "tamanho_mb": 0.5,
                "senhas": 10000,
                "range_comprimento": (3, 12),
                "pontos": 70,
            },
            "passwords": {
                "ideal_para": "dicionário geral de senhas",
                "tamanho_mb": 5,
                "senhas": 500000,
                "range_comprimento": (1, 20),
                "pontos": 80,
            },
        }

    def selecionar_wordlist_otimizada(self, senha_alvo: Optional[str] = None,
                                     tamanho_max_mb: int = 500,
                                     velocidade_prioridade: bool = False) -> Dict:
        """
        Seleciona a wordlist mais otimizada para o alvo.

        Args:
            senha_alvo: Senha de referência para análise de complexidade
            tamanho_max_mb: Tamanho máximo da wordlist em MB
            velocidade_prioridade: Se True, prioriza velocidade sobre cobertura

        Returns:
            Dict com recomendação de wordlist(s)
        """
        recomendacoes = []

        # Analisar senha alvo se fornecida
        caracteristicas = {}
        if senha_alvo:
            caracteristicas = self._analisar_senha(senha_alvo)

        # Pontuação para cada wordlist
        for nome, perfil in self.perfis.items():
            score = 0

            # 1. Critério de tamanho
            if perfil["tamanho_mb"] <= tamanho_max_mb:
                score += 20

            # 2. Critério de comprimento
            if senha_alvo:
                comp_alvo = len(senha_alvo)
                if perfil["range_comprimento"][0] <= comp_alvo <= perfil["range_comprimento"][1]:
                    score += 30
            else:
                score += 15  # Cobertura média se sem alvo

            # 3. Critério de velocidade
            if velocidade_prioridade:
                score += (100 - perfil["tamanho_mb"] / 10)  # Quanto menor, mais pontos
            else:
                score += perfil["pontos"]  # Pontuação de cobertura

            # 4. Complexidade da senha
            if senha_alvo and caracteristicas:
                if caracteristicas["tem_maiuscula"] and caracteristicas["tem_numero"]:
                    if perfil["tamanho_mb"] > 1:  # Wordlists maiores tem mais variação
                        score += 25
                if caracteristicas["tem_especial"]:
                    if nome == "rockyou":  # Rockyou tem boa cobertura
                        score += 15

            recomendacoes.append({
                "nome": nome,
                "score": score,
                "tamanho_mb": perfil["tamanho_mb"],
                "senhas": perfil["senhas"],
                "ideal_para": perfil["ideal_para"],
                "caracteristicas": caracteristicas
            })

        # Ordenar por score
        recomendacoes.sort(key=lambda x: x["score"], reverse=True)

        return {
            "primaria": recomendacoes[0]["nome"],
            "alternativas": [r["nome"] for r in recomendacoes[1:]],
            "ranking": recomendacoes,
            "analise_alvo": caracteristicas
        }

    def _analisar_senha(self, senha: str) -> Dict:
        """Analisa características de uma senha."""
        return {
            "comprimento": len(senha),
            "tem_maiuscula": any(c.isupper() for c in senha),
            "tem_minuscula": any(c.islower() for c in senha),
            "tem_numero": any(c.isdigit() for c in senha),
            "tem_especial": any(c in "!@#$%^&*()-_+=[]{}|;:,.<>?" for c in senha),
            "entropia_bits": len(senha) * (
                (3 if any(c.isupper() for c in senha) else 0) +
                (3 if any(c.isdigit() for c in senha) else 0) +
                (3 if any(c in "!@#$%^&*()-_+=[]{}|;:,.<>?" for c in senha) else 0)
            )
        }


class WordlistCache:
    """
    Gerencia cache em memória e em disco com política LRU.
    Suporta limite de tamanho e auto-limpeza.
    """

    def __init__(self, cache_dir: str = "/tmp/wordlist_cache",
                 limite_memoria_mb: int = 500):
        """
        Inicializa o cache.

        Args:
            cache_dir: Diretório para cache em disco
            limite_memoria_mb: Limite de memória para cache
        """
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        self.limite_memoria_mb = limite_memoria_mb
        self.limite_memoria_bytes = limite_memoria_mb * 1024 * 1024

        self.cache_memoria = OrderedDict()  # LRU em memória
        self.cache_stats = {}
        self.lock = threading.Lock()

    def cache_em_memoria(self, nome: str, caminho_arquivo: str,
                        limite_mb: Optional[int] = None) -> Optional[List[str]]:
        """
        Carrega wordlist em memória com limite de tamanho.

        Args:
            nome: Nome identificador da wordlist
            caminho_arquivo: Caminho do arquivo
            limite_mb: Limite específico em MB (padrão: usar global)

        Returns:
            Lista de senhas ou None se não couber na memória
        """
        with self.lock:
            # Se já está em cache, mover para final (LRU)
            if nome in self.cache_memoria:
                self.cache_memoria.move_to_end(nome)
                logging.info(f"Wordlist {nome} já em cache de memória")
                return self.cache_memoria[nome]

            # Verificar se arquivo existe
            if not os.path.exists(caminho_arquivo):
                logging.error(f"Arquivo não encontrado: {caminho_arquivo}")
                return None

            # Carregar arquivo
            try:
                with open(caminho_arquivo, 'r', errors='ignore') as f:
                    senhas = [linha.strip() for linha in f if linha.strip()]

                tamanho_bytes = len(pickle.dumps(senhas))
                tamanho_mb = tamanho_bytes / (1024 * 1024)

                # Verificar limite
                limite = limite_mb or self.limite_memoria_mb
                if tamanho_mb > limite:
                    logging.warning(f"Wordlist {nome} excede limite: {tamanho_mb:.2f}MB > {limite}MB")
                    return None

                # Verificar espaço disponível e fazer LRU se necessário
                while self._tamanho_total_cache() + tamanho_bytes > self.limite_memoria_bytes:
                    if not self.cache_memoria:
                        break
                    removido = self.cache_memoria.popitem(last=False)
                    logging.info(f"Cache LRU: removido {removido[0]}")

                # Adicionar ao cache
                self.cache_memoria[nome] = senhas
                self.cache_stats[nome] = {
                    "tamanho_mb": round(tamanho_mb, 2),
                    "senhas": len(senhas),
                    "carregado_em": time.time()
                }

                logging.info(f"Wordlist {nome} carregada em memória ({len(senhas)} senhas, {tamanho_mb:.2f}MB)")
                return senhas

            except Exception as e:
                logging.error(f"Erro ao carregar {nome}: {e}")
                return None

    def cache_em_disco(self, nome: str, caminho_arquivo: str,
                       formato: str = "pickle") -> Optional[Path]:
        """
        Copia wordlist para cache em disco.

        Args:
            nome: Nome identificador
            caminho_arquivo: Caminho original
            formato: "pickle" ou "compressed"

        Returns:
            Caminho no cache ou None em caso de erro
        """
        with self.lock:
            if not os.path.exists(caminho_arquivo):
                logging.error(f"Arquivo não encontrado: {caminho_arquivo}")
                return None

            try:
                if formato == "pickle":
                    # Carregar e serializar com pickle (rápido)
                    with open(caminho_arquivo, 'r', errors='ignore') as f:
                        senhas = [linha.strip() for linha in f if linha.strip()]

                    cache_path = self.cache_dir / f"{nome}.pkl"
                    with open(cache_path, 'wb') as f:
                        pickle.dump(senhas, f)

                    tamanho = cache_path.stat().st_size / (1024 * 1024)
                    logging.info(f"Wordlist {nome} cacheada em disco ({tamanho:.2f}MB)")
                    return cache_path

                elif formato == "compressed":
                    # Copiar e comprimir
                    import gzip
                    cache_path = self.cache_dir / f"{nome}.gz"
                    with open(caminho_arquivo, 'rb') as f_in:
                        with gzip.open(cache_path, 'wb') as f_out:
                            shutil.copyfileobj(f_in, f_out)

                    tamanho = cache_path.stat().st_size / (1024 * 1024)
                    logging.info(f"Wordlist {nome} comprimida em disco ({tamanho:.2f}MB)")
                    return cache_path

            except Exception as e:
                logging.error(f"Erro ao cachear {nome} em disco: {e}")
                return None

    def listar_cache_stats(self) -> Dict:
        """Retorna estatísticas do cache."""
        with self.lock:
            total_memoria_mb = self._tamanho_total_cache() / (1024 * 1024)

            arquivos_disco = list(self.cache_dir.glob("*.*"))
            tamanho_disco_mb = sum(f.stat().st_size for f in arquivos_disco) / (1024 * 1024)

            return {
                "cache_memoria": {
                    "items": len(self.cache_memoria),
                    "tamanho_mb": round(total_memoria_mb, 2),
                    "limite_mb": self.limite_memoria_mb,
                    "details": self.cache_stats
                },
                "cache_disco": {
                    "arquivos": len(arquivos_disco),
                    "tamanho_mb": round(tamanho_disco_mb, 2),
                    "diretorio": str(self.cache_dir)
                }
            }

    def limpar_cache(self, tipo: str = "todos") -> Dict:
        """
        Limpa cache (LRU automático ou manual).

        Args:
            tipo: "memoria", "disco" ou "todos"

        Returns:
            Dict com informações de limpeza
        """
        with self.lock:
            resultado = {"memoria_liberada_mb": 0, "arquivos_removidos": 0}

            if tipo in ["memoria", "todos"]:
                tamanho_antes = self._tamanho_total_cache()
                self.cache_memoria.clear()
                tamanho_depois = 0
                resultado["memoria_liberada_mb"] = round(
                    (tamanho_antes - tamanho_depois) / (1024 * 1024), 2
                )
                logging.info(f"Cache de memória limpo: {resultado['memoria_liberada_mb']:.2f}MB liberados")

            if tipo in ["disco", "todos"]:
                for arquivo in self.cache_dir.glob("*.*"):
                    try:
                        arquivo.unlink()
                        resultado["arquivos_removidos"] += 1
                    except Exception as e:
                        logging.error(f"Erro ao remover {arquivo}: {e}")

            return resultado

    def _tamanho_total_cache(self) -> int:
        """Calcula tamanho total do cache em memória em bytes."""
        return sum(len(pickle.dumps(v)) for v in self.cache_memoria.values())


class WordlistValidator:
    """
    Valida integridade, detecta duplicatas e mede cobertura de wordlists.
    """

    def __init__(self):
        """Inicializa o validador."""
        self.stats_validacao = {}

    def validar_integridade(self, caminho: str) -> Dict:
        """
        Valida integridade de arquivo de wordlist.

        Args:
            caminho: Caminho do arquivo

        Returns:
            Dict com resultado da validação
        """
        resultado = {
            "arquivo_valido": False,
            "arquivo_existe": os.path.exists(caminho),
            "tamanho_mb": 0,
            "linhas_totais": 0,
            "linhas_vazias": 0,
            "hash_sha256": None,
            "erros": []
        }

        if not resultado["arquivo_existe"]:
            resultado["erros"].append(f"Arquivo não encontrado: {caminho}")
            return resultado

        try:
            tamanho = os.path.getsize(caminho)
            resultado["tamanho_mb"] = round(tamanho / (1024 * 1024), 2)

            # Calcular hash
            hash_obj = hashlib.sha256()
            linhas_vazias = 0
            linhas_totais = 0

            with open(caminho, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b''):
                    hash_obj.update(chunk)

            resultado["hash_sha256"] = hash_obj.hexdigest()

            # Contar linhas
            with open(caminho, 'r', errors='ignore') as f:
                for linha in f:
                    linhas_totais += 1
                    if not linha.strip():
                        linhas_vazias += 1

            resultado["linhas_totais"] = linhas_totais
            resultado["linhas_vazias"] = linhas_vazias
            resultado["arquivo_valido"] = linhas_totais > 0

            if linhas_vazias > linhas_totais * 0.1:  # Mais de 10% vazio
                resultado["erros"].append(f"Muitas linhas vazias: {linhas_vazias}/{linhas_totais}")

            logging.info(f"Validação de {caminho}: {linhas_totais} linhas, {resultado['tamanho_mb']:.2f}MB")

        except Exception as e:
            resultado["erros"].append(f"Erro ao validar: {e}")
            logging.error(f"Erro na validação de {caminho}: {e}")

        self.stats_validacao[caminho] = resultado
        return resultado

    def detectar_duplicatas(self, caminho: str, amostra_pct: int = 100) -> Dict:
        """
        Detecta duplicatas em wordlist (pode usar amostragem para arquivos grandes).

        Args:
            caminho: Caminho do arquivo
            amostra_pct: Porcentagem para amostragem (1-100)

        Returns:
            Dict com estatísticas de duplicatas
        """
        resultado = {
            "total_linhas": 0,
            "linhas_unicas": 0,
            "duplicatas": 0,
            "taxa_duplicacao_pct": 0,
            "top_duplicadas": []
        }

        if not os.path.exists(caminho):
            logging.error(f"Arquivo não encontrado: {caminho}")
            return resultado

        try:
            linhas = []
            duplicadas = {}

            with open(caminho, 'r', errors='ignore') as f:
                for idx, linha in enumerate(f):
                    linha = linha.strip()
                    if not linha:
                        continue

                    # Amostragem
                    if amostra_pct < 100:
                        import random
                        if random.randint(1, 100) > amostra_pct:
                            continue

                    linhas.append(linha)
                    duplicadas[linha] = duplicadas.get(linha, 0) + 1

            resultado["total_linhas"] = len(linhas)
            resultado["linhas_unicas"] = len(duplicadas)
            resultado["duplicatas"] = resultado["total_linhas"] - resultado["linhas_unicas"]

            if resultado["total_linhas"] > 0:
                resultado["taxa_duplicacao_pct"] = round(
                    (resultado["duplicatas"] / resultado["total_linhas"]) * 100, 2
                )

            # Top 5 duplicadas
            top = sorted(duplicadas.items(), key=lambda x: x[1], reverse=True)[:5]
            resultado["top_duplicadas"] = [{"senha": s, "ocorrencias": c} for s, c in top]

            logging.info(f"Duplicatas em {caminho}: {resultado['taxa_duplicacao_pct']:.2f}%")

        except Exception as e:
            logging.error(f"Erro ao detectar duplicatas: {e}")

        return resultado

    def medir_cobertura(self, wordlist_path: str, senhas_conhecidas: List[str]) -> Dict:
        """
        Mede cobertura da wordlist contra senhas conhecidas.

        Args:
            wordlist_path: Caminho do arquivo
            senhas_conhecidas: Lista de senhas para verificar

        Returns:
            Dict com estatísticas de cobertura
        """
        resultado = {
            "total_senhas_teste": len(senhas_conhecidas),
            "encontradas": 0,
            "taxa_cobertura_pct": 0,
            "nao_encontradas": []
        }

        if not os.path.exists(wordlist_path):
            logging.error(f"Arquivo não encontrado: {wordlist_path}")
            return resultado

        try:
            # Carregar wordlist em conjunto para busca O(1)
            wordlist_set = set()
            with open(wordlist_path, 'r', errors='ignore') as f:
                for linha in f:
                    wordlist_set.add(linha.strip())

            encontradas = 0
            nao_encontradas = []

            for senha in senhas_conhecidas:
                if senha in wordlist_set:
                    encontradas += 1
                else:
                    nao_encontradas.append(senha)

            resultado["encontradas"] = encontradas
            resultado["nao_encontradas"] = nao_encontradas

            if resultado["total_senhas_teste"] > 0:
                resultado["taxa_cobertura_pct"] = round(
                    (encontradas / resultado["total_senhas_teste"]) * 100, 2
                )

            logging.info(f"Cobertura de {wordlist_path}: {resultado['taxa_cobertura_pct']:.2f}%")

        except Exception as e:
            logging.error(f"Erro ao medir cobertura: {e}")

        return resultado


# =============================================================================
#  ORQUESTRADOR AUTOMÁTICO
# =============================================================================


class WordlistMasterOrchestrator:
    """
    Orquestra seleção automática, caching e validação de wordlists.
    """

    def __init__(self, cache_dir: str = "/tmp/wordlist_cache"):
        """Inicializa o orquestrador."""
        self.selector = WordlistSelector()
        self.cache = WordlistCache(cache_dir=cache_dir)
        self.validator = WordlistValidator()
        self.wordlists_disponiveis = {
            "rockyou": "/usr/share/wordlists/rockyou.txt",
            "fasttrack": "/usr/share/wordlists/fasttrack.txt",
            "common": "/usr/share/wordlists/common.txt",
            "passwords": "/usr/share/wordlists/passwords.txt",
        }

    def auto_selecionar_e_carregar(self, senha_alvo: Optional[str] = None,
                                   paralelizar: bool = True) -> Dict:
        """
        Auto-seleciona wordlist otimizada e a carrega em cache.

        Args:
            senha_alvo: Senha de referência
            paralelizar: Se True, carrega múltiplas em paralelo

        Returns:
            Dict com resultado da operação
        """
        # 1. Selecionar
        recomendacao = self.selector.selecionar_wordlist_otimizada(
            senha_alvo=senha_alvo,
            velocidade_prioridade=False
        )

        primaria = recomendacao["primaria"]
        resultado = {
            "wordlist_selecionada": primaria,
            "recomendacoes": recomendacao,
            "cache_resultado": None,
            "validacao_resultado": None
        }

        # 2. Validar
        caminho = self.wordlists_disponiveis.get(primaria)
        if caminho:
            resultado["validacao_resultado"] = self.validator.validar_integridade(caminho)

        # 3. Carregar em cache
        if caminho and resultado["validacao_resultado"]["arquivo_valido"]:
            senhas = self.cache.cache_em_memoria(primaria, caminho)
            resultado["cache_resultado"] = {
                "carregado": senhas is not None,
                "tamanho": len(senhas) if senhas else 0,
                "cache_stats": self.cache.listar_cache_stats()
            }

        logging.info(f"Auto-seleção completa: {primaria}")
        return resultado

    def relatorio_completo(self) -> Dict:
        """Gera relatório completo de wordlists, caches e validações."""
        return {
            "cache_stats": self.cache.listar_cache_stats(),
            "validacoes": self.validator.stats_validacao,
            "wordlists_disponíveis": self.wordlists_disponiveis,
            "timestamp": time.time()
        }


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    # Teste das 4 classes
    print("\n=== TESTE: WordlistSelector ===")
    selector = WordlistSelector()
    rec = selector.selecionar_wordlist_otimizada(senha_alvo="senha123!")
    print(f"Recomendação: {rec['primaria']}")
    print(f"Top 3: {[r['nome'] for r in rec['ranking'][:3]]}")

    print("\n=== TESTE: WordlistCache ===")
    cache = WordlistCache(limite_memoria_mb=100)
    # Simular (você teria que ter rockyou.txt)
    # senhas = cache.cache_em_memoria("test", "/tmp/test.txt")
    print(f"Stats: {cache.listar_cache_stats()}")

    print("\n=== TESTE: WordlistValidator ===")
    validator = WordlistValidator()
    # Validar um arquivo de teste
    # resultado = validator.validar_integridade("/usr/share/wordlists/rockyou.txt")
    print("Validator pronto para uso")

    print("\n=== TESTE: Orquestrador ===")
    orch = WordlistMasterOrchestrator()
    # resultado_auto = orch.auto_selecionar_e_carregar(senha_alvo="test123")
    # print(f"Resultado: {resultado_auto}")
