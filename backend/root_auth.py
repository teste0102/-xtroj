#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
  ROOT AUTHENTICATION MANAGER — Gerenciar senhas root criptografadas
==============================================================================

RootAuthManager:
- Salva senha root criptografada em ~/.analisador/root_pass
- Carrega e descriptografa a senha
- Testa conexão com sudo -v
- Executa comandos com sudo usando a senha

Segurança:
- Usa cryptography.Fernet (cifra simétrica)
- Chave derivada de hardware (MAC address + username)
- Arquivo com permissões 600
"""

import os
import logging
import subprocess
import tempfile
from pathlib import Path
from typing import Optional, Tuple
import uuid
import pwd

try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2
    from cryptography.hazmat.backends import default_backend
    import base64
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False


logger = logging.getLogger("backend.RootAuthManager")


class RootAuthManager:
    """Gerencia autenticação e execução de comandos com root."""

    def __init__(self, config_dir: Optional[Path] = None):
        """
        Inicializa gerenciador de autenticação root.
        
        Args:
            config_dir: Diretório para armazenar senha (padrão: ~/.analisador)
        """
        self.config_dir = Path(config_dir or Path.home() / ".analisador")
        self.config_dir.mkdir(parents=True, exist_ok=True)
        
        self.password_file = self.config_dir / "root_pass"
        self.key_file = self.config_dir / "root_key"
        
        # Verificar se crypto está disponível
        if not CRYPTO_AVAILABLE:
            logger.warning("cryptography não instalado - será usado armazenamento sem encriptação")
        
        # Inicializar/carregar chave
        self._init_or_load_key()

    def _get_hardware_id(self) -> str:
        """Gera ID único baseado em hardware (MAC address)."""
        try:
            # Tentar obter MAC address da primeira interface de rede
            mac = uuid.getnode()
            username = pwd.getpwuid(os.getuid()).pw_name
            return f"{mac}:{username}".encode('utf-8')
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
                logger.debug("Chave de criptografia carregada")
            else:
                # Gerar nova chave derivada de hardware
                hardware_id = self._get_hardware_id()
                
                kdf = PBKDF2(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=b"analisador_root_auth_v1",
                    iterations=100000,
                    backend=default_backend()
                )
                
                key_material = kdf.derive(hardware_id)
                key = base64.urlsafe_b64encode(key_material)
                
                # Salvar chave com permissões restritas
                self.key_file.write_bytes(key)
                os.chmod(str(self.key_file), 0o600)
                
                self.cipher = Fernet(key)
                logger.debug("Nova chave de criptografia criada")
        except Exception as e:
            logger.error(f"Erro ao inicializar chave: {e}")
            raise

    def salvar_senha(self, senha: str) -> bool:
        """
        Salva senha root criptografada.
        
        Args:
            senha: Senha root em texto plano
            
        Returns:
            True se salvo com sucesso, False caso contrário
        """
        try:
            if not CRYPTO_AVAILABLE:
                # Fallback: salvar com permissões restritas (sem encriptação)
                logger.warning("Salvando senha sem encriptação (cryptography não disponível)")
                self.password_file.write_text(senha)
                os.chmod(str(self.password_file), 0o600)
                return True

            # Encriptar e salvar
            senha_criptografada = self.cipher.encrypt(senha.encode('utf-8'))
            self.password_file.write_bytes(senha_criptografada)
            os.chmod(str(self.password_file), 0o600)
            
            logger.info("Senha root salva com sucesso")
            return True
        except Exception as e:
            logger.error(f"Erro ao salvar senha: {e}")
            return False

    def carregar_senha(self) -> Optional[str]:
        """
        Carrega e descriptografa senha root.
        
        Returns:
            Senha em texto plano ou None se não encontrado/erro
        """
        try:
            if not self.password_file.exists():
                logger.debug("Arquivo de senha não existe")
                return None

            if not CRYPTO_AVAILABLE:
                # Fallback: ler sem descriptografia
                return self.password_file.read_text().strip()

            # Descriptografar
            senha_criptografada = self.password_file.read_bytes()
            senha = self.cipher.decrypt(senha_criptografada).decode('utf-8')
            
            logger.debug("Senha root carregada com sucesso")
            return senha
        except Exception as e:
            logger.error(f"Erro ao carregar senha: {e}")
            return None

    def testar_conexao(self, senha: Optional[str] = None) -> Tuple[bool, str]:
        """
        Testa conexão sudo com a senha.
        
        Args:
            senha: Senha para testar (usa a salva se None)
            
        Returns:
            (sucesso, mensagem)
        """
        if senha is None:
            senha = self.carregar_senha()
        
        if not senha:
            return False, "Nenhuma senha fornecida"

        try:
            # Usar echo para passar a senha via stdin
            # sudo -v valida sem executar comando
            proc = subprocess.run(
                ["sudo", "-v"],
                input=f"{senha}\n".encode('utf-8'),
                capture_output=True,
                timeout=5
            )
            
            if proc.returncode == 0:
                logger.info("Teste de sudo bem-sucedido")
                return True, "Conexão sudo testada com sucesso"
            else:
                erro = proc.stderr.decode('utf-8', errors='ignore').strip()
                logger.warning(f"Teste de sudo falhou: {erro}")
                return False, f"Falha ao testar sudo: {erro}"
        except subprocess.TimeoutExpired:
            logger.error("Timeout ao testar sudo")
            return False, "Timeout ao testar conexão"
        except Exception as e:
            logger.error(f"Erro ao testar sudo: {e}")
            return False, f"Erro: {str(e)}"

    def executar_com_sudo(self, comando: list, senha: Optional[str] = None) -> Tuple[bool, str]:
        """
        Executa comando com sudo usando a senha.
        
        Args:
            comando: Lista com comando e argumentos (ex: ["tcpdump", "-i", "eth0"])
            senha: Senha para usar (usa a salva se None)
            
        Returns:
            (sucesso, output/erro)
        """
        if not isinstance(comando, list):
            return False, "Comando deve ser uma lista"

        if senha is None:
            senha = self.carregar_senha()
        
        if not senha:
            return False, "Nenhuma senha fornecida"

        try:
            # Preparar comando com sudo
            full_comando = ["sudo", "-S"] + comando
            
            # Executar com senha via stdin
            proc = subprocess.run(
                full_comando,
                input=f"{senha}\n".encode('utf-8'),
                capture_output=True,
                timeout=30
            )
            
            if proc.returncode == 0:
                output = proc.stdout.decode('utf-8', errors='ignore')
                logger.debug(f"Comando sudo executado com sucesso")
                return True, output
            else:
                erro = proc.stderr.decode('utf-8', errors='ignore')
                logger.warning(f"Erro ao executar comando: {erro}")
                return False, erro
        except subprocess.TimeoutExpired:
            logger.error("Timeout ao executar comando")
            return False, "Timeout ao executar comando"
        except FileNotFoundError:
            logger.error("sudo não encontrado")
            return False, "sudo não encontrado no sistema"
        except Exception as e:
            logger.error(f"Erro ao executar comando: {e}")
            return False, f"Erro: {str(e)}"

    def deletar_senha(self) -> bool:
        """
        Deleta senha salva.
        
        Returns:
            True se deletado com sucesso
        """
        try:
            if self.password_file.exists():
                self.password_file.unlink()
                logger.info("Senha root deletada")
            return True
        except Exception as e:
            logger.error(f"Erro ao deletar senha: {e}")
            return False

    def tem_senha_salva(self) -> bool:
        """Verifica se tem senha salva."""
        return self.password_file.exists()
