#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
  CAMADA 12: HSM Integration - Hardware Security Module
==============================================================================

  Suporta:
  - YubiKey (5, NEO, Fido2)
  - Thales Luna HSM
  - SoftHSM (desenvolvimento/teste)
  - Outros via PKCS#11

  Master Key nunca sai do hardware:
  - Chave reside NO HSM
  - Operações cripto executadas NO HSM
  - Apenas resultado retorna

  Instalação:
    # SoftHSM (desenvolvimento):
    sudo apt-get install softhsm2 libpcsclite-dev
    pip install PyKCS11

    # YubiKey:
    sudo apt-get install libpcsclite-dev pcscd
    # Instalar driver YubiKey

==============================================================================
"""

import hashlib
import json
import logging
import os
import sys
from pathlib import Path
from typing import Optional, Dict

try:
    # Instalar: pip install PyKCS11
    import PyKCS11
except ImportError:
    print("ERRO: PyKCS11 não instalado")
    print("Execute: pip install PyKCS11")
    print("Ubuntu: sudo apt-get install libpcsclite-dev softhsm2")
    sys.exit(1)


class HSMManager:
    """Gerenciador de Hardware Security Module via PKCS#11"""

    def __init__(self,
                 lib_path: Optional[str] = None,
                 slot_id: int = 0,
                 pin: Optional[str] = None,
                 hsm_type: str = "softhsm"):
        """
        Inicializa gerenciador HSM

        Args:
            lib_path: Caminho para biblioteca PKCS#11
                     - YubiKey: /usr/lib/x86_64-linux-gnu/libykcs11.so
                     - SoftHSM: /usr/lib/softhsm/libsofthsm2.so
                     - Luna: /opt/thales/hsm/lib/liblunaclient.so
            slot_id: ID do slot (0 = primeiro disponível)
            pin: PIN do HSM
            hsm_type: tipo de HSM (yubikey, softhsm, luna, generic)
        """
        self.lib_path = lib_path or self._get_default_lib(hsm_type)
        self.slot_id = slot_id
        self.pin = pin or os.getenv("HSM_PIN", "1234")
        self.hsm_type = hsm_type
        self.logger = logging.getLogger(__name__)

        self.lib = None
        self.session = None
        self.key_id = None

    def _get_default_lib(self, hsm_type: str) -> str:
        """Obtém caminho padrão da biblioteca para tipo HSM"""
        paths = {
            'yubikey': '/usr/lib/x86_64-linux-gnu/libykcs11.so',
            'softhsm': '/usr/lib/softhsm/libsofthsm2.so',
            'luna': '/opt/thales/hsm/lib/liblunaclient.so',
        }
        return paths.get(hsm_type, paths['softhsm'])

    def connect(self) -> bool:
        """Conecta ao HSM"""
        try:
            if not os.path.exists(self.lib_path):
                self.logger.error(f"Biblioteca PKCS#11 não encontrada: {self.lib_path}")
                return False

            self.lib = PyKCS11.PyKCS11Lib()
            self.lib.load(self.lib_path)

            # Listar slots disponíveis
            slots = self.lib.getSlotList()
            if not slots:
                self.logger.error("Nenhum slot HSM disponível")
                return False

            if self.slot_id >= len(slots):
                self.logger.error(f"Slot {self.slot_id} não existe (max: {len(slots)-1})")
                return False

            # Abrir sessão
            self.session = self.lib.openSession(slots[self.slot_id])

            # Login com PIN (se necessário)
            try:
                self.session.login(self.pin)
            except PyKCS11.PyKCS11Error:
                # Alguns HSMs não requerem login
                pass

            self.logger.info(f"✓ Conectado ao HSM: {self.hsm_type} (slot {self.slot_id})")
            return True

        except PyKCS11.PyKCS11Error as e:
            self.logger.error(f"Erro ao conectar HSM: {e}")
            return False
        except Exception as e:
            self.logger.error(f"Erro ao conectar HSM: {e}")
            return False

    def disconnect(self) -> bool:
        """Desconecta do HSM"""
        try:
            if self.session:
                try:
                    self.session.logout()
                except:
                    pass
                self.session.closeSession()
            self.logger.info("✓ Desconectado do HSM")
            return True
        except Exception as e:
            self.logger.error(f"Erro ao desconectar: {e}")
            return False

    def generate_key(self,
                    key_label: str = "BruteForceKey",
                    key_size: int = 256) -> bool:
        """
        Gera chave AES NO HSM (nunca sai do hardware)

        Args:
            key_label: Rótulo da chave
            key_size: Tamanho (128, 192, 256)
        """
        try:
            if not self.session:
                self.logger.error("Sessão HSM não ativa")
                return False

            # Template da chave AES
            key_template = [
                PyKCS11.Attribute(PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY),
                PyKCS11.Attribute(PyKCS11.CKA_TOKEN, True),  # Persistent
                PyKCS11.Attribute(PyKCS11.CKA_PRIVATE, True),
                PyKCS11.Attribute(PyKCS11.CKA_SENSITIVE, True),
                PyKCS11.Attribute(PyKCS11.CKA_DECRYPT, True),
                PyKCS11.Attribute(PyKCS11.CKA_ENCRYPT, True),
                PyKCS11.Attribute(PyKCS11.CKA_WRAP, True),
                PyKCS11.Attribute(PyKCS11.CKA_UNWRAP, True),
                PyKCS11.Attribute(PyKCS11.CKA_LABEL, key_label),
                PyKCS11.Attribute(PyKCS11.CKA_VALUE_LEN, key_size // 8),
            ]

            # Gerar chave AES no HSM
            key = self.session.generateKey(PyKCS11.CKM_AES_KEY_GEN, key_template)
            self.key_id = key

            self.logger.info(f"✓ Chave AES-{key_size} gerada no HSM: {key_label}")
            return True

        except PyKCS11.PyKCS11Error as e:
            self.logger.error(f"Erro ao gerar chave: {e}")
            return False
        except Exception as e:
            self.logger.error(f"Erro ao gerar chave: {e}")
            return False

    def find_key(self, key_label: str) -> bool:
        """Encontra chave existente no HSM"""
        try:
            if not self.session:
                return False

            template = [
                PyKCS11.Attribute(PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY),
                PyKCS11.Attribute(PyKCS11.CKA_LABEL, key_label),
            ]

            keys = self.session.findObjects(template)
            if keys:
                self.key_id = keys[0]
                self.logger.info(f"✓ Chave encontrada no HSM: {key_label}")
                return True

            self.logger.warning(f"Chave não encontrada: {key_label}")
            return False

        except PyKCS11.PyKCS11Error as e:
            self.logger.error(f"Erro ao procurar chave: {e}")
            return False

    def encrypt_data(self, plaintext: bytes) -> Optional[bytes]:
        """
        Criptografa dados usando chave NO HSM

        Args:
            plaintext: Dados a criptografar

        Returns:
            Dados criptografados (executado no HSM)
        """
        try:
            if not self.session or not self.key_id:
                self.logger.error("HSM não pronto para criptografia")
                return None

            # Usar AES-128-ECB no HSM
            mechanism = PyKCS11.Mechanism(PyKCS11.CKM_AES_ECB)
            ciphertext = self.session.encrypt(self.key_id, plaintext, mechanism)

            self.logger.debug(f"✓ Dados criptografados no HSM ({len(plaintext)} -> {len(ciphertext)} bytes)")
            return bytes(ciphertext)

        except PyKCS11.PyKCS11Error as e:
            self.logger.error(f"Erro ao criptografar: {e}")
            return None

    def decrypt_data(self, ciphertext: bytes) -> Optional[bytes]:
        """
        Descriptografa dados usando chave NO HSM

        Args:
            ciphertext: Dados criptografados

        Returns:
            Dados descriptografados
        """
        try:
            if not self.session or not self.key_id:
                self.logger.error("HSM não pronto para descriptografia")
                return None

            mechanism = PyKCS11.Mechanism(PyKCS11.CKM_AES_ECB)
            plaintext = self.session.decrypt(self.key_id, ciphertext, mechanism)

            self.logger.debug(f"✓ Dados descriptografados no HSM ({len(ciphertext)} -> {len(plaintext)} bytes)")
            return bytes(plaintext)

        except PyKCS11.PyKCS11Error as e:
            self.logger.error(f"Erro ao descriptografar: {e}")
            return None

    def get_hsm_info(self) -> Dict:
        """Obtém informações do HSM"""
        try:
            if not self.lib:
                return {}

            slots = self.lib.getSlotList()
            slot_info = self.lib.getSlotInfo(slots[self.slot_id] if slots else 0)

            return {
                "hsm_type": self.hsm_type,
                "slots_available": len(slots),
                "current_slot": self.slot_id,
                "slot_description": str(slot_info.slotDescription) if hasattr(slot_info, 'slotDescription') else "N/A",
                "connected": self.session is not None,
            }

        except Exception as e:
            self.logger.error(f"Erro ao obter info HSM: {e}")
            return {}


class SecureKeyManager:
    """Gerenciador de chaves com suporte a HSM"""

    def __init__(self, use_hsm: bool = True, hsm_type: str = "softhsm"):
        self.use_hsm = use_hsm
        self.hsm = None
        self.logger = logging.getLogger(__name__)

        if use_hsm:
            self.hsm = HSMManager(hsm_type=hsm_type)
            if not self.hsm.connect():
                self.logger.warning("Falha ao conectar HSM, usando criptografia local")
                self.use_hsm = False
            elif not self.hsm.find_key("BruteForceKey"):
                # Tentar gerar chave
                if self.hsm.generate_key():
                    self.logger.info("✓ Chave gerada no HSM")
                else:
                    self.use_hsm = False

    def encrypt_password(self, password: str) -> Optional[str]:
        """Criptografa senha usando HSM ou localmente"""
        try:
            plaintext = password.encode()[:64]  # AES limita tamanho
            plaintext = plaintext.ljust(64, b'\x00')  # Padding

            if self.use_hsm and self.hsm:
                ciphertext = self.hsm.encrypt_data(plaintext)
                if ciphertext:
                    return ciphertext.hex()

            # Fallback: usar cryptography local
            from cryptography.fernet import Fernet
            cipher = Fernet(Fernet.generate_key())
            ciphertext = cipher.encrypt(password.encode())
            return ciphertext.hex()

        except Exception as e:
            self.logger.error(f"Erro ao criptografar: {e}")
            return None

    def decrypt_password(self, encrypted_hex: str) -> Optional[str]:
        """Descriptografa senha"""
        try:
            ciphertext = bytes.fromhex(encrypted_hex)

            if self.use_hsm and self.hsm:
                plaintext = self.hsm.decrypt_data(ciphertext)
                if plaintext:
                    return plaintext.rstrip(b'\x00').decode('utf-8', errors='ignore')

            # Fallback: usar cryptography local
            from cryptography.fernet import Fernet
            cipher = Fernet.generate_key())
            plaintext = cipher.decrypt(ciphertext)
            return plaintext.decode()

        except Exception as e:
            self.logger.error(f"Erro ao descriptografar: {e}")
            return None

    def get_hsm_status(self) -> Dict:
        """Status do HSM"""
        if self.hsm:
            status = self.hsm.get_hsm_info()
            status['use_hsm'] = self.use_hsm
            return status
        return {"use_hsm": False, "error": "HSM não disponível"}

    def cleanup(self):
        """Limpar recursos"""
        if self.hsm:
            self.hsm.disconnect()


def main():
    """Teste do HSM"""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    print("\n[1] Testando HSM Integration...")

    # Criar gerenciador
    manager = SecureKeyManager(use_hsm=True, hsm_type="softhsm")

    # Status
    status = manager.get_hsm_status()
    print(f"\nStatus HSM:")
    print(json.dumps(status, indent=2, ensure_ascii=False))

    # Testar criptografia
    if manager.use_hsm:
        print(f"\n[2] Testando Criptografia no HSM...")

        senha = "minha_senha_secreta_123"
        encrypted = manager.encrypt_password(senha)
        print(f"Senha original: {senha}")
        print(f"Criptografada: {encrypted[:32]}..." if encrypted else "Erro na criptografia")

        # Testar descriptografia
        if encrypted:
            decrypted = manager.decrypt_password(encrypted)
            print(f"Descriptografada: {decrypted}")

            if decrypted == senha:
                print("✓ Teste de criptografia PASSOU")
            else:
                print("❌ Teste de criptografia FALHOU")
    else:
        print("⚠️ HSM não disponível, usando fallback local")

    # Cleanup
    manager.cleanup()
    print("\n✓ Teste concluído")


if __name__ == "__main__":
    main()
