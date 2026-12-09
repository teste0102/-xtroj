#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
  CAMADAS 7-8: CRIPTOGRAFIA AES (FERNET) + AUDITORIA COMPLETA
==============================================================================

  Camada 7: Criptografia Fernet para arquivo de senhas quebradas
  Camada 8: Auditoria completa em JSONL com timestamp, usuário, ação, resultado

  Uso:
      from security_layers import CryptoManager, AuditLogger

      # Criptografia
      crypto = CryptoManager.from_env()  # Lê BRUTE_FORCE_KEY ou gera nova
      crypto.save_encrypted_password(senha, arquivo)
      senhas = crypto.load_decrypted_passwords(arquivo)

      # Auditoria
      audit = AuditLogger("/path/to/auditoria.jsonl")
      audit.log("brute_force_iniciado", usuario="admin@example.com", bssid="AA:BB:CC:DD:EE:FF",
                ssid="MyNetwork", resultado="INICIADO", detalhes="wordlist=rockyou.txt")

==============================================================================
"""

import json
import logging
import os
import sys
from datetime import datetime
from pathlib import Path

try:
    from cryptography.fernet import Fernet, InvalidToken
except ImportError:
    print("ERRO: cryptography não instalado. Execute: pip install cryptography")
    sys.exit(1)


class CryptoManager:
    """Gerenciador de criptografia AES (Fernet) para senhas"""

    def __init__(self, encryption_key: bytes):
        """
        Inicializa com uma chave de criptografia Fernet

        Args:
            encryption_key: chave gerada por Fernet.generate_key()
        """
        self.cipher = Fernet(encryption_key)
        self.key = encryption_key

    @classmethod
    def from_env(cls):
        """Carrega chave do ambiente ou gera uma nova"""
        key_str = os.getenv("BRUTE_FORCE_KEY")

        if key_str:
            try:
                key = key_str.encode() if isinstance(key_str, str) else key_str
                return cls(key)
            except Exception as e:
                logging.warning(f"Erro ao carregar BRUTE_FORCE_KEY do ambiente: {e}")

        # Gerar nova chave
        key = Fernet.generate_key()
        logging.warning(f"Gerando nova chave de criptografia: {key.decode()}")
        logging.warning("Salve em BRUTE_FORCE_KEY para manter consistência!")
        return cls(key)

    @classmethod
    def generate_key(cls):
        """Gera uma nova chave Fernet (apenas para setup inicial)"""
        return Fernet.generate_key()

    def save_encrypted_password(self, senha: str, arquivo: str) -> bool:
        """
        Criptografa e salva uma senha em arquivo (append)

        Args:
            senha: senha em texto plano
            arquivo: caminho do arquivo

        Returns:
            True se sucesso, False senão
        """
        try:
            # Garantir que o diretório existe
            Path(arquivo).parent.mkdir(parents=True, exist_ok=True)

            # Criptografar
            senha_criptografada = self.cipher.encrypt(senha.encode())

            # Salvar em append binary
            with open(arquivo, 'ab') as f:
                f.write(senha_criptografada + b'\n')

            # Proteger arquivo: 0o600 (somente owner pode ler/escrever)
            os.chmod(arquivo, 0o600)

            return True
        except Exception as e:
            logging.error(f"Erro ao salvar senha criptografada: {e}")
            return False

    def load_decrypted_passwords(self, arquivo: str) -> list:
        """
        Lê arquivo e descriptografa todas as senhas

        Args:
            arquivo: caminho do arquivo

        Returns:
            Lista de senhas descriptografadas
        """
        senhas = []

        if not os.path.exists(arquivo):
            return senhas

        try:
            with open(arquivo, 'rb') as f:
                for linha in f:
                    linha = linha.strip()
                    if not linha:
                        continue

                    try:
                        senha = self.cipher.decrypt(linha).decode()
                        senhas.append(senha)
                    except InvalidToken:
                        logging.warning(f"Falha ao descriptografar linha em {arquivo}")
                    except Exception as e:
                        logging.warning(f"Erro ao processar linha: {e}")
        except Exception as e:
            logging.error(f"Erro ao ler arquivo {arquivo}: {e}")

        return senhas

    def clear_encrypted_file(self, arquivo: str) -> bool:
        """Limpa o arquivo de senhas criptografadas"""
        try:
            if os.path.exists(arquivo):
                os.remove(arquivo)
            return True
        except Exception as e:
            logging.error(f"Erro ao limpar arquivo {arquivo}: {e}")
            return False


class AuditLogger:
    """Logger estruturado em JSONL para auditoria de operações"""

    def __init__(self, arquivo_auditoria: str):
        """
        Inicializa o logger de auditoria

        Args:
            arquivo_auditoria: caminho do arquivo JSONL
        """
        self.arquivo = arquivo_auditoria
        Path(arquivo_auditoria).parent.mkdir(parents=True, exist_ok=True)

        # Proteger arquivo de auditoria
        try:
            if os.path.exists(arquivo_auditoria):
                os.chmod(arquivo_auditoria, 0o600)
        except:
            pass

    def log(self, acao: str, usuario: str = "", bssid: str = "", ssid: str = "",
            resultado: str = "", detalhes: str = ""):
        """
        Registra um evento de auditoria

        Args:
            acao: tipo de ação (brute_force_iniciado, senha_encontrada, timeout, etc)
            usuario: usuário/email que realizou ação
            bssid: MAC address da rede
            ssid: nome da rede
            resultado: resultado (INICIADO, ENCONTRADA, NÃO_ENCONTRADA, ERRO, etc)
            detalhes: detalhes adicionais
        """
        try:
            evento = {
                "timestamp": datetime.now().isoformat(),
                "usuario": usuario,
                "acao": acao,
                "bssid": bssid,
                "ssid": ssid,
                "resultado": resultado,
                "detalhes": detalhes
            }

            # Salvar em JSONL (1 JSON por linha)
            with open(self.arquivo, 'a') as f:
                f.write(json.dumps(evento) + '\n')

            # Proteger arquivo
            os.chmod(self.arquivo, 0o600)

        except Exception as e:
            logging.error(f"Erro ao registrar auditoria: {e}")

    def read_logs(self, limit: int = None) -> list:
        """
        Lê logs de auditoria

        Args:
            limit: número máximo de logs (None = todos)

        Returns:
            Lista de dicts de auditoria
        """
        logs = []

        if not os.path.exists(self.arquivo):
            return logs

        try:
            with open(self.arquivo, 'r') as f:
                for i, linha in enumerate(f):
                    if limit and i >= limit:
                        break

                    try:
                        evento = json.loads(linha.strip())
                        logs.append(evento)
                    except json.JSONDecodeError:
                        logging.warning(f"Linha inválida em auditoria (linha {i})")
        except Exception as e:
            logging.error(f"Erro ao ler auditoria: {e}")

        return logs

    def filter_logs(self, **kwargs) -> list:
        """
        Filtra logs de auditoria por critério

        Args:
            **kwargs: critérios de filtro (usuario=..., acao=..., resultado=..., etc)

        Returns:
            Lista filtrada de logs
        """
        logs = self.read_logs()

        for key, value in kwargs.items():
            logs = [log for log in logs if log.get(key) == value]

        return logs


# ============================================================================
#  TESTES
# ============================================================================

def test_crypto():
    """Testa criptografia AES"""
    print("\n[TEST] Testando Criptografia AES (Fernet)...")

    arquivo_teste = "/tmp/senhas_teste.bin"

    # Criar gerenciador
    crypto = CryptoManager.from_env()

    # Limpar arquivo anterior
    crypto.clear_encrypted_file(arquivo_teste)

    # Testar 1: Salvar 3 senhas
    senhas_originais = [
        "minha_senha_123",
        "OutraSenha@456",
        "TerceiraSenha_789"
    ]

    for senha in senhas_originais:
        if crypto.save_encrypted_password(senha, arquivo_teste):
            print(f"  ✓ Senha salva: {senha[:10]}...")
        else:
            print(f"  ✗ Erro ao salvar: {senha}")
            return False

    # Testar 2: Verificar que arquivo está criptografado
    with open(arquivo_teste, 'rb') as f:
        conteudo = f.read()
        # Fernet começa com 128 (0x80) ou é base64 URL-safe
        if len(conteudo) > 100 and conteudo != '\n'.join(senhas_originais).encode():
            print(f"  ✓ Arquivo está criptografado (tamanho: {len(conteudo)} bytes)")
        else:
            print(f"  ✗ Arquivo não parece criptografado! Conteúdo inicial: {conteudo[:50]}")
            return False

    # Testar 3: Descriptografar e verificar
    senhas_descriptografadas = crypto.load_decrypted_passwords(arquivo_teste)

    if senhas_descriptografadas == senhas_originais:
        print(f"  ✓ Senhas descriptografadas corretamente ({len(senhas_descriptografadas)} senhas)")
    else:
        print(f"  ✗ Senhas não correspondem!")
        print(f"    Original: {senhas_originais}")
        print(f"    Lida: {senhas_descriptografadas}")
        return False

    # Limpar
    crypto.clear_encrypted_file(arquivo_teste)
    print("  ✓ Teste de criptografia PASSOU")
    return True


def test_audit():
    """Testa auditoria JSONL"""
    print("\n[TEST] Testando Auditoria (JSONL)...")

    arquivo_teste = "/tmp/auditoria_teste.jsonl"

    # Criar logger
    audit = AuditLogger(arquivo_teste)

    # Limpar arquivo anterior
    if os.path.exists(arquivo_teste):
        os.remove(arquivo_teste)

    # Testar 1: Registrar 3 eventos
    eventos = [
        ("brute_force_iniciado", "admin@example.com", "AA:BB:CC:DD:EE:FF", "MyNetwork",
         "INICIADO", "wordlist=rockyou.txt"),
        ("senha_encontrada", "admin@example.com", "AA:BB:CC:DD:EE:FF", "MyNetwork",
         "ENCONTRADA", "tempo=120s, tries=50000, senha=abc123456"),
        ("timeout", "admin@example.com", "AA:BB:CC:DD:EE:FF", "MyNetwork",
         "ERRO", "hashcat timeout após 3600s"),
    ]

    for acao, usuario, bssid, ssid, resultado, detalhes in eventos:
        audit.log(acao, usuario=usuario, bssid=bssid, ssid=ssid,
                  resultado=resultado, detalhes=detalhes)
        print(f"  ✓ Evento registrado: {acao}")

    # Testar 2: Ler logs
    logs = audit.read_logs()
    if len(logs) == 3:
        print(f"  ✓ Lidos {len(logs)} eventos")
    else:
        print(f"  ✗ Esperava 3 eventos, leu {len(logs)}")
        return False

    # Testar 3: Filtrar por ação
    senhas_encontradas = audit.filter_logs(acao="senha_encontrada")
    if len(senhas_encontradas) == 1:
        print(f"  ✓ Filtro por ação funcionou (1 evento de 'senha_encontrada')")
    else:
        print(f"  ✗ Filtro não funcionou!")
        return False

    # Testar 4: Verificar estrutura JSON
    primeiro_log = logs[0]
    campos_obrigatorios = ["timestamp", "usuario", "acao", "bssid", "ssid", "resultado", "detalhes"]
    if all(campo in primeiro_log for campo in campos_obrigatorios):
        print(f"  ✓ Estrutura JSON válida")
    else:
        print(f"  ✗ Faltam campos na estrutura!")
        return False

    # Exibir primeiro evento
    print(f"  → Exemplo: {json.dumps(logs[0], indent=2)}")

    print("  ✓ Teste de auditoria PASSOU")
    return True


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')

    success = True
    success = test_crypto() and success
    success = test_audit() and success

    if success:
        print("\n✅ TODOS OS TESTES PASSARAM!")
        sys.exit(0)
    else:
        print("\n❌ ALGUNS TESTES FALHARAM")
        sys.exit(1)
