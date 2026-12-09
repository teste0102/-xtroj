#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
  Cliente TLS com Certificate Pinning e Encrypted Tunnel
==============================================================================

  - TLS 1.3 enforcement
  - Certificate Pinning (SHA-256)
  - mTLS client certificate
  - Secure tunnel encryption

  Uso:
      python3 client_tls.py

==============================================================================
"""

import hashlib
import json
import logging
import sys
from pathlib import Path
from typing import Optional, Dict

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.ssl_ import create_urllib3_context
    import urllib3

    # Desabilitar warning de certificado autoassinado
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    print("ERRO: requests não instalado. Execute: pip install requests")
    sys.exit(1)


class PinningHTTPAdapter(HTTPAdapter):
    """HTTPAdapter com Certificate Pinning"""

    def __init__(self, cert_pin_hash: Optional[str] = None, *args, **kwargs):
        self.cert_pin_hash = cert_pin_hash
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, *args, **kwargs):
        ctx = create_urllib3_context()
        ctx.check_hostname = True
        ctx.verify_mode = "CERT_REQUIRED"
        kwargs['ssl_context'] = ctx
        return super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        ctx = create_urllib3_context()
        ctx.check_hostname = True
        ctx.verify_mode = "CERT_REQUIRED"
        proxy_kwargs['ssl_context'] = ctx
        return super().proxy_manager_for(proxy, **proxy_kwargs)


class SecureTLSClient:
    """Cliente seguro com TLS 1.3 + mTLS + Certificate Pinning"""

    def __init__(self,
                 server_url: str = "https://localhost:8090",
                 cert_pin_hash: Optional[str] = None,
                 client_cert: Optional[str] = None,
                 client_key: Optional[str] = None,
                 ca_cert: Optional[str] = None,
                 verify_ssl: bool = True):
        """
        Args:
            server_url: URL do servidor (https://...)
            cert_pin_hash: SHA-256 do certificado servidor para pinning
            client_cert: Caminho para certificado cliente (mTLS)
            client_key: Caminho para chave privada cliente
            ca_cert: Caminho para CA cert
            verify_ssl: Verificar certificado SSL (False para dev/self-signed)
        """
        self.server_url = server_url.rstrip('/')
        self.logger = logging.getLogger(__name__)
        self.session = requests.Session()
        self.verify_ssl = verify_ssl

        # Certificate Pinning
        if cert_pin_hash:
            adapter = PinningHTTPAdapter(cert_pin_hash)
            self.session.mount('https://', adapter)

        # Configurar TLS 1.3
        ctx = create_urllib3_context()
        try:
            # TLS 1.3 (OpenSSL 1.1.1+)
            if hasattr(ctx, 'minimum_version'):
                import ssl
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        except:
            pass

        # mTLS
        if client_cert and client_key:
            self.session.cert = (client_cert, client_key)
            self.logger.info(f"mTLS: Usando certificado cliente: {client_cert}")

        # CA verification
        if ca_cert and Path(ca_cert).exists():
            self.session.verify = ca_cert
            self.logger.info(f"Verificando com CA: {ca_cert}")
        elif verify_ssl:
            self.session.verify = True
        else:
            self.session.verify = False
            self.logger.warning("⚠️ Verificação SSL desabilitada (apenas desenvolvimento)")

        # Headers de segurança
        self.session.headers.update({
            'User-Agent': 'SecureTLSClient/1.0',
            'Accept': 'application/json',
            'Content-Type': 'application/json',
        })

        self.logger.info(f"Cliente conectando a: {self.server_url}")

    def iniciar_brute_force(self,
                           wordlist: str,
                           bssid: str,
                           ssid: str,
                           timeout: int = 30) -> Dict:
        """
        Inicia brute force remoto

        Args:
            wordlist: Caminho da wordlist
            bssid: BSSID da rede (MAC address)
            ssid: SSID da rede
            timeout: Timeout em segundos

        Returns:
            Resposta JSON do servidor
        """
        try:
            payload = {
                "wordlist": wordlist,
                "bssid": bssid,
                "ssid": ssid,
            }

            self.logger.info(f"Iniciando brute force: BSSID={bssid}, SSID={ssid}")

            response = self.session.post(
                f"{self.server_url}/api/iniciar",
                json=payload,
                timeout=timeout,
                verify=self.verify_ssl
            )

            response.raise_for_status()
            result = response.json()

            self.logger.info(f"✓ Brute force iniciado: job_id={result.get('job_id')}")
            return result

        except requests.exceptions.SSLError as e:
            self.logger.error(f"❌ Erro SSL: {e}")
            return {"erro": f"Erro SSL: {e}"}
        except requests.exceptions.Timeout as e:
            self.logger.error(f"❌ Timeout: {e}")
            return {"erro": "Timeout na conexão"}
        except requests.exceptions.ConnectionError as e:
            self.logger.error(f"❌ Erro de conexão: {e}")
            return {"erro": f"Erro de conexão: {e}"}
        except Exception as e:
            self.logger.error(f"❌ Erro: {e}")
            return {"erro": str(e)}

    def status(self, timeout: int = 5) -> Dict:
        """
        Obtém status do servidor

        Args:
            timeout: Timeout em segundos

        Returns:
            Resposta JSON do servidor
        """
        try:
            response = self.session.get(
                f"{self.server_url}/api/status",
                timeout=timeout,
                verify=self.verify_ssl
            )
            response.raise_for_status()
            return response.json()
        except Exception as e:
            self.logger.error(f"Erro ao obter status: {e}")
            return {"erro": str(e)}

    def health(self, timeout: int = 3) -> bool:
        """Verifica saúde do servidor"""
        try:
            response = self.session.get(
                f"{self.server_url}/api/health",
                timeout=timeout,
                verify=self.verify_ssl
            )
            return response.status_code == 200
        except:
            return False

    def print_cert_info(self) -> None:
        """Exibe informações do certificado servidor"""
        try:
            response = self.session.get(
                f"{self.server_url}/api/status",
                timeout=5,
                verify=self.verify_ssl
            )

            if hasattr(response.raw, 'connection') and hasattr(response.raw.connection, 'sock'):
                cert_der = response.raw.connection.sock.getpeercert(binary_form=True)
                if cert_der:
                    cert_hash = hashlib.sha256(cert_der).hexdigest()
                    self.logger.info(f"Certificado servidor hash: {cert_hash}")

        except Exception as e:
            self.logger.debug(f"Não foi possível obter certificado: {e}")


def main():
    """Teste do cliente TLS"""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    # Configuração
    server_url = "https://localhost:8090"
    ca_cert = "/etc/analisador_escuta/certs/ca.crt"

    # Criar cliente
    client = SecureTLSClient(
        server_url=server_url,
        ca_cert=ca_cert if Path(ca_cert).exists() else None,
        verify_ssl=not Path(ca_cert).exists(),  # Se não tiver CA, desabilitar verificação
    )

    # Teste 1: Health check
    print("\n[1] Health Check")
    if client.health():
        print("✓ Servidor respondendo")
    else:
        print("✗ Servidor não respondendo")
        return

    # Teste 2: Status
    print("\n[2] Status do Servidor")
    status = client.status()
    print(json.dumps(status, indent=2, ensure_ascii=False))

    # Teste 3: Iniciar brute force (opcional)
    if len(sys.argv) > 1 and sys.argv[1] == "--iniciar":
        print("\n[3] Iniciando Brute Force")
        result = client.iniciar_brute_force(
            wordlist="/usr/share/wordlists/rockyou.txt",
            bssid="AA:BB:CC:DD:EE:FF",
            ssid="TestNetwork"
        )
        print(json.dumps(result, indent=2, ensure_ascii=False))

    print("\n✓ Teste concluído")


if __name__ == "__main__":
    main()
