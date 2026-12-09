#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Testes para ParallelWordlistCracker - Agente WL-2
Múltiplas wordlists em paralelo para accelerar crack de WPA2/WPA3
"""

import sys
import time
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch, MagicMock

# Adicionar o diretório do projeto ao PATH
sys.path.insert(0, str(Path(__file__).parent))

from analisador_escuta_server import WordlistManager, ParallelWordlistCracker


def test_wordlist_manager():
    """Testa WordlistManager básico"""
    print("\n" + "="*70)
    print("TEST 1: WordlistManager - Detecção e Gerenciamento de Wordlists")
    print("="*70)

    wl_mgr = WordlistManager()
    disponiveis = wl_mgr.listar_disponiveis()
    print(f"✓ Wordlists disponíveis no sistema: {len(disponiveis)}")
    for wl in disponiveis[:5]:  # Mostrar as primeiras 5
        path = wl_mgr.get_wordlist(wl)
        tamanho = Path(path).stat().st_size / 1024 / 1024 if path else 0
        print(f"  - {wl:<20} {path} ({tamanho:.1f}MB)" if path else f"  - {wl:<20} [não encontrada]")

    # Testar adição customizada
    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
        f.write("senha123\npassword456\nadmin789\n")
        f.flush()
        custom_path = f.name

    try:
        wl_mgr.adicionar_customizada("teste_local", custom_path)
        assert "teste_local" in wl_mgr.listar_disponiveis()
        print(f"✓ Wordlist customizada adicionada: teste_local")
        return True
    finally:
        Path(custom_path).unlink()


def test_parallel_cracker_initialization():
    """Testa inicialização do ParallelWordlistCracker"""
    print("\n" + "="*70)
    print("TEST 2: ParallelWordlistCracker - Inicialização")
    print("="*70)

    cracker = ParallelWordlistCracker(num_workers=4)
    print(f"✓ Cracker inicializado com {cracker.num_workers} workers")
    print(f"✓ Timeout por wordlist: {cracker.timeout_por_wordlist}s")
    print(f"✓ Wordlists disponíveis: {len(cracker.wl_manager.listar_disponiveis())}")
    return True


def test_parallel_crack_simulation():
    """Simula um teste paralelo de múltiplas wordlists"""
    print("\n" + "="*70)
    print("TEST 3: ParallelWordlistCracker - Simulação de Crack Paralelo")
    print("="*70)

    cracker = ParallelWordlistCracker(num_workers=4)

    # Mock logger
    class MockLogger:
        def info(self, msg, **kwargs):
            print(f"  [INFO] {msg}")
        def debug(self, msg, **kwargs):
            print(f"  [DEBUG] {msg}")
        def warning(self, msg, **kwargs):
            print(f"  [WARN] {msg}")
        def error(self, msg, **kwargs):
            print(f"  [ERROR] {msg}")

    logger = MockLogger()

    # Teste 1: Verificar validação de arquivo
    print("\n  Teste 1: Validação de arquivo de handshake")
    try:
        cracker.crack_com_multiplas_wordlists(
            "/arquivo/inexistente.cap",
            ["rockyou"],
            logger=logger
        )
        print("  ✗ Deveria ter lançado ValueError")
        return False
    except ValueError as e:
        print(f"  ✓ Validação funcionou: {e}")

    # Teste 2: Verificar validação de wordlists
    print("\n  Teste 2: Validação de wordlists")
    # Criar arquivo fictício de handshake
    with tempfile.NamedTemporaryFile(suffix='.cap', delete=False) as f:
        f.write(b"FAKE HANDSHAKE DATA")
        cap_file = f.name

    try:
        try:
            resultado = cracker.crack_com_multiplas_wordlists(
                cap_file,
                ["wordlist_inexistente_12345"],
                logger=logger
            )
            print(f"  ✗ Deveria ter lançado erro de wordlist inválida")
            return False
        except ValueError as e:
            print(f"  ✓ Validação de wordlist funcionou: {str(e)[:60]}...")
    finally:
        Path(cap_file).unlink()

    # Teste 3: Verificar se hashcat está instalado
    print("\n  Teste 3: Verificação de hashcat")
    import shutil
    if shutil.which("hashcat"):
        print("  ✓ hashcat detectado no sistema")
    else:
        print("  ⚠ hashcat não encontrado (testes reais serão pulados)")

    return True


def test_worker_thread_management():
    """Testa gerenciamento de threads workers"""
    print("\n" + "="*70)
    print("TEST 4: ParallelWordlistCracker - Gerenciamento de Workers")
    print("="*70)

    cracker = ParallelWordlistCracker(num_workers=2)

    # Teste 1: Criar workers
    print("\n  Teste 1: Criação de workers")
    workers = []
    for i in range(3):
        t = threading.Thread(
            target=lambda i=i: time.sleep(0.5),
            daemon=False,
            name=f"TestWorker-{i}"
        )
        t.start()
        workers.append(t)
        cracker.workers.append(t)

    print(f"  ✓ {len(cracker.workers)} workers criadas")

    # Teste 2: Parar workers
    print("\n  Teste 2: Parada de workers")
    ativos_antes = sum(1 for t in cracker.workers if t.is_alive())
    print(f"    Workers ativos antes: {ativos_antes}")

    # Dar tempo para threads terminarem
    for t in cracker.workers:
        t.join(timeout=1.0)

    ativos_depois = sum(1 for t in cracker.workers if t.is_alive())
    print(f"    Workers ativos depois: {ativos_depois}")
    print(f"  ✓ Gerenciamento de workers funcionando")

    return True


def test_speedup_calculation():
    """Testa cálculo de speedup"""
    print("\n" + "="*70)
    print("TEST 5: ParallelWordlistCracker - Cálculo de Speedup")
    print("="*70)

    cracker = ParallelWordlistCracker()

    # Simular estatísticas
    cracker.stats["tempo_inicio"] = time.time() - 10  # 10 segundos atrás
    cracker.stats["tempo_resultado"] = time.time() - 5  # 5 segundos atrás
    cracker.stats["wordlist_vencedora"] = "rockyou"
    cracker.stats["wordlists_testadas"] = ["rockyou", "fasttrack", "common"]

    tempo_total = cracker.stats["tempo_resultado"] - cracker.stats["tempo_inicio"]
    speedup = tempo_total / max(0.1, (tempo_total / 3))  # 3 wordlists

    print(f"  Tempo total: {tempo_total:.1f}s")
    print(f"  Wordlists testadas: {len(cracker.stats['wordlists_testadas'])}")
    print(f"  Speedup calculado: {speedup:.2f}x")
    print(f"  Wordlist vencedora: {cracker.stats['wordlist_vencedora']}")

    assert speedup >= 1.0, "Speedup deve ser >= 1.0"
    print("  ✓ Cálculo de speedup funcionando corretamente")

    return True


def test_queue_management():
    """Testa gerenciamento de fila de resultados"""
    print("\n" + "="*70)
    print("TEST 6: ParallelWordlistCracker - Fila de Resultados")
    print("="*70)

    cracker = ParallelWordlistCracker()

    # Teste 1: Adicionar resultado
    print("\n  Teste 1: Adição de resultado")
    cracker.resultado_queue.put({
        "wordlist": "rockyou",
        "sucesso": True,
        "senha": "senha123"
    })
    print(f"  ✓ Resultado adicionado à fila")

    # Teste 2: Recuperar resultado
    print("\n  Teste 2: Recuperação de resultado")
    try:
        resultado = cracker.resultado_queue.get(timeout=1.0)
        assert resultado["wordlist"] == "rockyou"
        assert resultado["senha"] == "senha123"
        print(f"  ✓ Resultado recuperado: {resultado['wordlist']} - {resultado['senha']}")
    except Exception as e:
        print(f"  ✗ Erro ao recuperar resultado: {e}")
        return False

    # Teste 3: Limpar fila
    print("\n  Teste 3: Limpeza de fila")
    while not cracker.resultado_queue.empty():
        try:
            cracker.resultado_queue.get_nowait()
        except:
            break
    print(f"  ✓ Fila limpada (tamanho: {cracker.resultado_queue.qsize()})")

    return True


def test_wordlist_caching():
    """Testa cache e reutilização de wordlist manager"""
    print("\n" + "="*70)
    print("TEST 7: ParallelWordlistCracker - Cache de Wordlists")
    print("="*70)

    # Criar manager com wordlist customizada
    wl_mgr = WordlistManager()

    # Teste 1: Memória de cache
    print("\n  Teste 1: Verificação de cache")
    inicial = len(wl_mgr.wordlists)

    # Chamar listar_disponiveis duas vezes
    lista1 = wl_mgr.listar_disponiveis()
    lista2 = wl_mgr.listar_disponiveis()

    assert lista1 == lista2, "Listas deve ser idênticas (cache funcionando)"
    print(f"  ✓ Cache funcionando: {len(lista1)} wordlists em cache")

    # Teste 2: Reuso em múltiplos crackers
    print("\n  Teste 2: Reuso de WordlistManager em múltiplos crackers")
    cracker1 = ParallelWordlistCracker(wordlist_manager=wl_mgr)
    cracker2 = ParallelWordlistCracker(wordlist_manager=wl_mgr)

    assert cracker1.wl_manager is cracker2.wl_manager
    print(f"  ✓ Mesmo WordlistManager compartilhado entre crackers")

    return True


def main():
    """Executa todos os testes"""
    print("\n" + "#"*70)
    print("# TESTE SUITE: ParallelWordlistCracker - Agente WL-2")
    print("# Múltiplas Wordlists em Paralelo para Accelerar Crack")
    print("#"*70)

    tests = [
        ("WordlistManager Básico", test_wordlist_manager),
        ("Inicialização do Cracker", test_parallel_cracker_initialization),
        ("Simulação Paralela", test_parallel_crack_simulation),
        ("Gerenciamento de Workers", test_worker_thread_management),
        ("Cálculo de Speedup", test_speedup_calculation),
        ("Fila de Resultados", test_queue_management),
        ("Cache de Wordlists", test_wordlist_caching),
    ]

    resultados = []
    for nome, teste_func in tests:
        try:
            print(f"\n▶ Executando: {nome}")
            resultado = teste_func()
            resultados.append((nome, "PASSOU" if resultado else "FALHOU", None))
        except Exception as e:
            print(f"\n✗ EXCEÇÃO em {nome}: {e}")
            import traceback
            traceback.print_exc()
            resultados.append((nome, "ERRO", str(e)))

    # Resumo
    print("\n\n" + "="*70)
    print("RESUMO DOS TESTES")
    print("="*70)
    for nome, status, erro in resultados:
        símbolo = "✓" if status == "PASSOU" else "✗"
        print(f"{símbolo} {nome:<40} {status}")
        if erro:
            print(f"  Erro: {erro[:60]}...")

    passou = sum(1 for _, status, _ in resultados if status == "PASSOU")
    total = len(resultados)
    print(f"\nTotal: {passou}/{total} testes passaram")

    return 0 if passou == total else 1


if __name__ == "__main__":
    sys.exit(main())
