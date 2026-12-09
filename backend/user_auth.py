#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
  USER AUTHENTICATION MANAGER — Gerenciar senhas de usuário criptografadas
==============================================================================

UserAuthManager:
- Salva senha de usuário criptografada em ~/.analisador/user_pass
- Carrega e descriptografa a senha
- Permite "lembrar" ou "esquecer" senha

Segurança:
- Usa cryptography.Fernet (cifra simétrica)
- Chave derivada de hardware (MAC address + username)
- Arquivo com permissões 600
"""

import os
import logging
from pathlib import Path
from typing import Optional

try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2
    from cryptography.hazmat.backends import default_backend
    import base64
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False


logger = logging.getLogger("backend.UserAuthManager")


class UserAuthManager:
    """Gerencia autenticação de usuário com armazenamento criptografado."""

    def __init__(self, config_dir: Optional[Path] = None):
        """
        Inicializa gerenciador de autenticação de usuário.

        Args:
            config_dir: Diretório para armazenar senha (padrão: ~/.analisador)
        """
        self.config_dir = Path(config_dir or Path.home() / ".analisador")
        self.config_dir.mkdir(parents=True, exist_ok=True)

        self.password_file = self.config_dir / "user_pass"
        self.key_file = self.config_dir / "user_key"

        # Verificar se crypto está disponível
        if not CRYPTO_AVAILABLE:
            logger.warning("cryptography não instalado - será usado armazenamento sem encriptação")

        # Inicializar/carregar chave
        self._init_or_load_key()

    def _get_hardware_id(self) -> bytes:
        """Gera ID único baseado em hardware (MAC address)."""
        try:
            import uuid
            import pwd
            # Tentar obter MAC address da primeira interface de rede
            mac = uuid.getnode()
            username = pwd.getpwuid(os.getuid()).pw_name
            return f"{mac}:{username}:user_auth".encode('utf-8')
        except Exception as e:
            logger.warning(f"Erro ao obter ID de hardware: {e}")
            # Fallback: usar hostname
            return os.uname()[1].encode('utf-8')

    def _init_or_load_key(self) -> None:
        """Inicializa ou carrega a chave de criptografia."""
        if not CRYPTO_AVAILABLE:
            self.cipher = None
            return

        try:
            if self.key_file.exists():
                # Carregar chave existente
                with open(self.key_file, 'rb') as f:
                    key = f.read()
                self.cipher = Fernet(key)
                logger.debug("Chave de criptografia de usuário carregada")
            else:
                # Gerar nova chave derivada de hardware
                hardware_id = self._get_hardware_id()

                kdf = PBKDF2(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=b"analisador_user_auth_v1",
                    iterations=100000,
                    backend=default_backend()
                )

                key_material = kdf.derive(hardware_id)
                key = base64.urlsafe_b64encode(key_material)

                # Salvar chave com permissões restritas
                self.key_file.write_bytes(key)
                os.chmod(str(self.key_file), 0o600)

                self.cipher = Fernet(key)
                logger.debug("Nova chave de criptografia de usuário criada")
        except Exception as e:
            logger.error(f"Erro ao inicializar chave: {e}")
            raise

    def salvar_senha(self, username: str, senha: str) -> bool:
        """
        Salva senha de usuário criptografada.

        Args:
            username: nome do usuário
            senha: Senha em texto plano

        Returns:
            True se salvo com sucesso, False caso contrário
        """
        try:
            # Armazenar como JSON: {"username": username, "password": senha}
            import json
            dados = json.dumps({"username": username, "password": senha})

            if not CRYPTO_AVAILABLE:
                # Fallback: salvar com permissões restritas (sem encriptação)
                logger.warning("Salvando senha sem encriptação (cryptography não disponível)")
                self.password_file.write_text(dados)
                os.chmod(str(self.password_file), 0o600)
                return True

            # Encriptar e salvar
            senha_criptografada = self.cipher.encrypt(dados.encode('utf-8'))
            self.password_file.write_bytes(senha_criptografada)
            os.chmod(str(self.password_file), 0o600)

            logger.info(f"Senha de usuário '{username}' salva com sucesso")
            return True
        except Exception as e:
            logger.error(f"Erro ao salvar senha: {e}")
            return False

    def carregar_senha(self) -> Optional[tuple]:
        """
        Carrega e descriptografa senha de usuário.

        Returns:
            Tupla (username, senha) ou None se não encontrado/erro
        """
        try:
            if not self.password_file.exists():
                logger.debug("Arquivo de senha não existe")
                return None

            if not CRYPTO_AVAILABLE:
                # Fallback: ler sem descriptografia
                import json
                dados = self.password_file.read_text().strip()
                dados_dict = json.loads(dados)
                return (dados_dict.get("username"), dados_dict.get("password"))

            # Descriptografar
            import json
            senha_criptografada = self.password_file.read_bytes()
            dados = self.cipher.decrypt(senha_criptografada).decode('utf-8')
            dados_dict = json.loads(dados)

            logger.debug("Senha de usuário carregada com sucesso")
            return (dados_dict.get("username"), dados_dict.get("password"))
        except Exception as e:
            logger.error(f"Erro ao carregar senha: {e}")
            return None

    def deletar_senha(self) -> bool:
        """
        Deleta senha salva.

        Returns:
            True se deletado com sucesso
        """
        try:
            if self.password_file.exists():
                self.password_file.unlink()
                logger.info("Senha de usuário deletada")
            return True
        except Exception as e:
            logger.error(f"Erro ao deletar senha: {e}")
            return False

    def tem_senha_salva(self) -> bool:
        """Verifica se tem senha salva."""
        return self.password_file.exists()
