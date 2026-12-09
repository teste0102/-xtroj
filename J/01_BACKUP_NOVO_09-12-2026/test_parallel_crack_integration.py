#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Teste de Integração: ParallelWordlistCracker
Demonstra cracking com múltiplas wordlists em paralelo
"""

import sys
import time
import tempfile
import logging
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))

from analisador_escuta_server import ParallelWordlistCracker, WordlistManager


class L:
    """Log context para compatibilidade"""
    def __init__(self, ctx):
        self.context = ctx

    def __call__(self, ctx):
        return self


def criar_logger():
    """Cria um logger básico para testes"""
    logging.basicConfig(
        level=logging.DEBUG,
        format='%(asctime)s [%(levelname)s] %(message)s'
    )
    logger = logging.getLogger(__name__)
    return logger


def simular_crack_multiplas_wordlists():
    """Simula um crack com múltiplas wordlists em paralelo"""
    print("\n" + "="*70)
    print("TESTE INTEGRAÇÃO: Multiple Wordlists em Paralelo")
    print("="*70)

    logger = criar_logger()

    # Verificar if hashcat está disponível
    import shutil
    if not shutil.which("hashcat"):
        print("\n⚠ hashcat não está instalado. Simulando crack...")
        print("   Para usar de verdade: sudo apt-get install hashcat")
        return simular_crack_mock()

    print("\n✓ hashcat detectado")

    # Criar cracker com múltiplos workers
    cracker = ParallelWordlistCracker(num_workers=3)

    # Listar wordlists disponíveis
    wl_disponiveis = cracker.wl_manager.listar_disponiveis()
    print(f"✓ Wordlists disponíveis: {wl_disponiveis}")

    # Usar as 3 melhores wordlists
    wordlists_testar = wl_disponiveis[:3] if len(wl_disponiveis) >= 3 else wl_disponiveis
    print(f"✓ Testando com: {wordlists_testar}")

    # Criar arquivo de handshake fictício para teste
    with tempfile.NamedTemporaryFile(suffix='.cap', delete=False) as f:
        # Header PCAP fictício
        f.write(b'\xd4\xc3\xb2\xa1')  # PCAP magic number
        f.write(b'\x02\x00\x04\x00')  # Version
        f.write(b'\x00' * 16)         # Resto do header
        cap_file = f.name

    try:
        print(f"\nArquivo de teste: {cap_file}")
        print("Iniciando crack em paralelo...")

        inicio = time.time()

        resultado = cracker.crack_com_multiplas_wordlists(
            cap_file,
            wordlists_testar,
            logger=logger
        )

        tempo_total = time.time() - inicio

        print(f"\n{'='*70}")
        print("RESULTADO DO CRACK")
        print('='*70)
        print(f"Sucesso: {resultado['sucesso']}")
        print(f"Senha encontrada: {resultado['senha'] or 'Não encontrada'}")
        print(f"Wordlist vencedora: {resultado['wordlist'] or 'N/A'}")
        print(f"Tempo total: {tempo_total:.2f}s")
        print(f"Wordlists testadas: {resultado['wordlists_total']}")
        print(f"Speedup: {resultado['stats']['speedup']:.2f}x")
        print(f"Workers parados: {resultado['workers_parados']}")

        # Mostrar estatísticas
        if resultado['stats']:
            print(f"\nEstatísticas:")
            print(f"  - Wordlists: {resultado['stats']['wordlists_testadas']}")
            print(f"  - Tempo (s): {tempo_total:.2f}")

        return True

    finally:
        Path(cap_file).unlink()


def simular_crack_mock():
    """Simula um crack usando mocks (sem hashcat)"""
    print("\n" + "="*70)
    print("TESTE SIMULADO: Multiple Wordlists em Paralelo (Mock)")
    print("="*70)

    logger = criar_logger()

    # Criar cracker
    cracker = ParallelWordlistCracker(num_workers=3)

    # Adicionar wordlist customizada temporária
    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
        f.write("senha123\npassword456\nadmin789\nsecret999\n")
        f.flush()
        wordlist_temp = f.name

    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
        f.write("pass1234\ntest5678\nmypassword\n")
        f.flush()
        wordlist_temp2 = f.name

    with tempfile.NamedTemporaryFile(suffix='.cap', delete=False) as f:
        f.write(b'\xd4\xc3\xb2\xa1' + b'\x00' * 20)
        cap_file = f.name

    try:
        cracker.wl_manager.adicionar_customizada("temp1", wordlist_temp)
        cracker.wl_manager.adicionar_customizada("temp2", wordlist_temp2)

        print(f"Wordlists: {cracker.wl_manager.listar_disponiveis()}")

        # Mock do subprocess.run para simular sucesso
        with patch('subprocess.run') as mock_run:
            # Simular que a primeira wordlist (temp1) encontra a senha
            mock_run.return_value = type('obj', (object,), {
                'returncode': 0,
                'stdout': 'BSSID:ESSID:MAC:senha123',
                'stderr': ''
            })()

            print("\nExecutando crack com mocks...")
            inicio = time.time()

            resultado = cracker.crack_com_multiplas_wordlists(
                cap_file,
                ["temp1", "temp2"],
                logger=logger
            )

            tempo = time.time() - inicio

            print(f"\n{'='*70}")
            print("RESULTADO DO CRACK (SIMULADO)")
            print('='*70)
            print(f"Sucesso: {resultado['sucesso']}")
            print(f"Senha: {resultado['senha']}")
            print(f"Wordlist vencedora: {resultado['wordlist']}")
            print(f"Tempo total: {tempo:.3f}s")
            print(f"Wordlists testadas: {resultado['wordlists_total']}")
            print(f"Speedup: {resultado['stats']['speedup']:.2f}x")

        return True

    finally:
        Path(wordlist_temp).unlink()
        Path(wordlist_temp2).unlink()
        Path(cap_file).unlink()


def benchmark_wordlist_loading():
    """Benchmark de carregamento de wordlists"""
    print("\n" + "="*70)
    print("BENCHMARK: Carregamento de Wordlists")
    print("="*70)

    inicio = time.time()
    wl_mgr = WordlistManager()
    tempo = time.time() - inicio

    print(f"Tempo para detectar wordlists: {tempo*1000:.2f}ms")
    print(f"Wordlists encontradas: {len(wl_mgr.listar_disponiveis())}")

    # Mostrar tamanhos
    print("\nTamanho das wordlists:")
    for wl in wl_mgr.listar_disponiveis():
        path = wl_mgr.get_wordlist(wl)
        if path:
            size_mb = Path(path).stat().st_size / 1024 / 1024
            print(f"  {wl:<20} {size_mb:>8.1f} MB")

    return True


def exemplo_uso_completo():
    """Exemplo completo de uso do ParallelWordlistCracker"""
    print("\n" + "="*70)
    print("EXEMPLO: Uso Completo do ParallelWordlistCracker")
    print("="*70)

    exemplo_code = '''
# Exemplo de uso:

from analisador_escuta_server import ParallelWordlistCracker, WordlistManager
import logging

# 1. Configurar logger
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# 2. Criar cracker com 4 workers paralelos
cracker = ParallelWordlistCracker(num_workers=4, timeout_por_wordlist=3600)

# 3. Testar múltiplas wordlists em paralelo
resultado = cracker.crack_com_multiplas_wordlists(
    caminho_handshake="handshake.cap",
    wordlists_nomes=["rockyou", "fasttrack", "common"],
    logger=logger
)

# 4. Processar resultado
if resultado["sucesso"]:
    print(f"Senha encontrada: {resultado['senha']}")
    print(f"Wordlist: {resultado['wordlist']}")
    print(f"Speedup: {resultado['stats']['speedup']:.2f}x")
else:
    print(f"Nenhuma senha encontrada após {resultado['tempo_total']:.1f}s")
    '''

    print(exemplo_code)
    return True


def main():
    """Executa testes de integração"""
    print("\n" + "#"*70)
    print("# TESTE INTEGRAÇÃO: ParallelWordlistCracker")
    print("#"*70)

    testes = [
        ("Benchmark de Wordlists", benchmark_wordlist_loading),
        ("Crack Múltiplas Wordlists", simular_crack_multiplas_wordlists),
        ("Exemplo de Uso", exemplo_uso_completo),
    ]

    resultados = []
    for nome, teste in testes:
        try:
            print(f"\n▶ {nome}")
            ok = teste()
            resultados.append((nome, "OK" if ok else "FALHA"))
        except Exception as e:
            print(f"✗ ERRO: {e}")
            import traceback
            traceback.print_exc()
            resultados.append((nome, "ERRO"))

    # Resumo
    print("\n\n" + "="*70)
    print("RESUMO")
    print("="*70)
    for nome, status in resultados:
        símbolo = "✓" if status == "OK" else "✗"
        print(f"{símbolo} {nome:<40} {status}")

    passou = sum(1 for _, s in resultados if s == "OK")
    return 0 if passou == len(resultados) else 1


if __name__ == "__main__":
    sys.exit(main())
