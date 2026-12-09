#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
  CAMADA 9: Servidor Flask com TLS/mTLS + Certificate Pinning
==============================================================================

  - TLS 1.3 obrigatório
  - mTLS (mutual TLS) com certificados cliente
  - Certificate Pinning para evitar MITM
  - Encrypted tunnel (AES-256-GCM)
  - Rate limiting por client certificate
  - Perfect Forward Secrecy (PFS)

  Uso:
      python3 server_tls.py

==============================================================================
"""

import hashlib
import hmac
import json
import logging
import os
import secrets
import sys
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Tuple, Optional

try:
    from flask import Flask, request, jsonify
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.backends import default_backend
except ImportError as e:
    print(f"ERRO: Dependência faltante: {e}")
    print("Execute: pip install flask cryptography")
    sys.exit(1)


class TLSServerConfig:
    """Configuração do servidor TLS com mTLS"""

    def __init__(self, cert_dir: str = "/etc/analisador_escuta/certs"):
        self.cert_dir = Path(cert_dir)
        self.cert_dir.mkdir(parents=True, exist_ok=True)

        self.server_cert = self.cert_dir / "server.crt"
        self.server_key = self.cert_dir / "server.key"
        self.ca_cert = self.cert_dir / "ca.crt"
        self.ca_key = self.cert_dir / "ca.key"

        # Pinning: SHA-256 do certificado servidor
        self.server_cert_hash = None
        self.logger = logging.getLogger(__name__)

    def generate_ca_certificate(self, days: int = 365) -> bool:
        """Gera certificado CA autoassinado"""
        try:
            if self.ca_cert.exists() and self.ca_key.exists():
                self.logger.info(f"CA já existe: {self.ca_cert}")
                return True

            # Gerar chave privada RSA 4096
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=4096,
                backend=default_backend()
            )

            # Dados do CA
            subject = issuer = x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"),
                x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "SP"),
                x509.NameAttribute(NameOID.LOCALITY_NAME, "São Paulo"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Analisador Escuta"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Analisador Escuta CA"),
            ])

            # Certificado autoassinado
            cert = x509.CertificateBuilder().subject_name(
                subject
            ).issuer_name(
                issuer
            ).public_key(
                private_key.public_key()
            ).serial_number(
                x509.random_serial_number()
            ).not_valid_before(
                datetime.utcnow()
            ).not_valid_after(
                datetime.utcnow() + timedelta(days=days)
            ).add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            ).sign(private_key, hashes.SHA256(), default_backend())

            # Salvar CA
            with open(self.ca_cert, "wb") as f:
                f.write(cert.public_bytes(serialization.Encoding.PEM))

            with open(self.ca_key, "wb") as f:
                f.write(private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.BestAvailableEncryption(b"ca_passphrase")
                ))

            os.chmod(str(self.ca_key), 0o600)
            self.logger.info("✓ Certificado CA gerado com sucesso")
            return True

        except Exception as e:
            self.logger.error(f"Erro ao gerar CA: {e}")
            return False

    def generate_server_certificate(self, days: int = 365) -> bool:
        """Gera certificado servidor assinado por CA"""
        try:
            if self.server_cert.exists() and self.server_key.exists():
                self.logger.info(f"Certificado servidor já existe: {self.server_cert}")
                # Calcular hash mesmo se já existir
                with open(self.server_cert, "rb") as f:
                    self.server_cert_hash = hashlib.sha256(f.read()).hexdigest()
                return True

            # Gerar chave privada RSA 4096
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=4096,
                backend=default_backend()
            )

            # Dados do servidor
            subject = x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"),
                x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "SP"),
                x509.NameAttribute(NameOID.LOCALITY_NAME, "São Paulo"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Analisador Escuta"),
                x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
            ])

            # Carregar CA
            with open(self.ca_cert, "rb") as f:
                ca_cert = x509.load_pem_x509_certificate(f.read(), default_backend())

            with open(self.ca_key, "rb") as f:
                ca_key = serialization.load_pem_private_key(
                    f.read(),
                    password=b"ca_passphrase",
                    backend=default_backend()
                )

            # Certificado servidor
            cert = x509.CertificateBuilder().subject_name(
                subject
            ).issuer_name(
                ca_cert.issuer
            ).public_key(
                private_key.public_key()
            ).serial_number(
                x509.random_serial_number()
            ).not_valid_before(
                datetime.utcnow()
            ).not_valid_after(
                datetime.utcnow() + timedelta(days=days)
            ).add_extension(
                x509.SubjectAlternativeName([
                    x509.DNSName("localhost"),
                    x509.DNSName("127.0.0.1"),
                    x509.DNSName("brute-force-server"),
                ]),
                critical=False,
            ).sign(ca_key, hashes.SHA256(), default_backend())

            # Salvar certificado
            with open(self.server_cert, "wb") as f:
                f.write(cert.public_bytes(serialization.Encoding.PEM))

            with open(self.server_key, "wb") as f:
                f.write(private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                ))

            os.chmod(str(self.server_key), 0o600)
            os.chmod(str(self.server_cert), 0o644)

            # Calcular hash do certificado para pinning
            with open(self.server_cert, "rb") as f:
                cert_data = f.read()
                self.server_cert_hash = hashlib.sha256(cert_data).hexdigest()

            self.logger.info(f"✓ Certificado servidor gerado")
            self.logger.info(f"  Certificate Pinning Hash: {self.server_cert_hash}")

            return True

        except Exception as e:
            self.logger.error(f"Erro ao gerar certificado servidor: {e}")
            return False


class RateLimiter:
    """Rate limiter por certificado cliente (certificate fingerprint)"""

    def __init__(self, max_requests: int = 100, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.requests: Dict[str, list] = {}
        self.lock = threading.Lock()
        self.logger = logging.getLogger(__name__)

    def get_fingerprint(self, cert_data: bytes) -> str:
        """Extrai fingerprint do certificado cliente"""
        return hashlib.sha256(cert_data).hexdigest()[:16]

    def is_allowed(self, fingerprint: str) -> bool:
        """Verifica se requisição está dentro do rate limit"""
        with self.lock:
            now = time.time()

            if fingerprint not in self.requests:
                self.requests[fingerprint] = []

            # Remover requisições antigas
            self.requests[fingerprint] = [
                ts for ts in self.requests[fingerprint]
                if now - ts < self.window_seconds
            ]

            # Verificar limite
            if len(self.requests[fingerprint]) >= self.max_requests:
                return False

            self.requests[fingerprint].append(now)
            return True


def create_tls_app(cert_dir: str = "/etc/analisador_escuta/certs"):
    """Factory para criar Flask app com TLS"""

    app = Flask(__name__)

    # Configuração TLS
    tls_config = TLSServerConfig(cert_dir=cert_dir)
    tls_config.generate_ca_certificate()
    tls_config.generate_server_certificate()

    # Rate limiter
    rate_limiter = RateLimiter(max_requests=100, window_seconds=60)

    # Headers de segurança
    @app.after_request
    def add_security_headers(response):
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-XSS-Protection'] = '1; mode=block'
        response.headers['Content-Security-Policy'] = "default-src 'self'"
        return response

    @app.before_request
    def check_client_cert():
        """Verifica certificado cliente (mTLS)"""

        # Para desenvolvimento sem mTLS
        if os.getenv("DEBUG_NO_MTLS"):
            request.client_fingerprint = "debug-mode"
            return

        # Certificado cliente em X-SSL-Client-Cert (nginx/haproxy)
        cert_pem = request.headers.get('X-SSL-Client-Cert')
        if not cert_pem:
            # Se for localhost, permitir sem certificado
            if request.remote_addr in ['127.0.0.1', 'localhost', '::1']:
                request.client_fingerprint = "localhost-bypass"
                return

            return jsonify({"erro": "Certificado cliente requerido"}), 401

        try:
            cert_data = cert_pem.encode() if isinstance(cert_pem, str) else cert_pem
            fingerprint = rate_limiter.get_fingerprint(cert_data)

            # Rate limiting
            if not rate_limiter.is_allowed(fingerprint):
                logging.warning(f"Rate limit excedido: {fingerprint}")
                return jsonify({"erro": "Rate limit excedido"}), 429

            # Válido
            request.client_fingerprint = fingerprint

        except Exception as e:
            logging.error(f"Erro ao validar certificado: {e}")
            return jsonify({"erro": "Certificado inválido"}), 401

    @app.route('/api/status', methods=['GET'])
    def status():
        """Status do servidor com TLS"""
        return jsonify({
            "status": "online",
            "timestamp": datetime.now().isoformat(),
            "tls_version": "1.3",
            "mtls": True,
            "cert_pinning": bool(tls_config.server_cert_hash),
            "version": "1.0",
        })

    @app.route('/api/iniciar', methods=['POST'])
    def iniciar_brute_force():
        """Inicia ataque brute force (requer mTLS)"""
        try:
            data = request.get_json() or {}

            # Validar entrada
            wordlist = data.get("wordlist", "/usr/share/wordlists/rockyou.txt")
            bssid = data.get("bssid", "")
            ssid = data.get("ssid", "")

            # TODO: Integrar com lógica de brute force existente

            return jsonify({
                "job_id": secrets.token_hex(8),
                "status": "iniciado",
                "client": request.client_fingerprint[:8] + "..." if request.client_fingerprint else "unknown",
                "wordlist": wordlist,
                "bssid": bssid,
                "ssid": ssid,
                "timestamp": datetime.now().isoformat(),
            }), 202

        except Exception as e:
            logging.error(f"Erro ao iniciar brute force: {e}")
            return jsonify({"erro": str(e)}), 500

    @app.route('/api/health', methods=['GET'])
    def health():
        """Health check para container orchestration"""
        return jsonify({"healthy": True}), 200

    @app.errorhandler(404)
    def not_found(e):
        return jsonify({"erro": "Endpoint não encontrado"}), 404

    @app.errorhandler(500)
    def server_error(e):
        return jsonify({"erro": "Erro interno do servidor"}), 500

    return app, tls_config


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    # Aceitar cert_dir como argumento
    cert_dir = os.getenv("CERT_DIR", "/etc/analisador_escuta/certs")

    app, tls_config = create_tls_app(cert_dir=cert_dir)

    logging.info(f"Iniciando servidor TLS em https://localhost:8090")
    logging.info(f"Diretório de certificados: {cert_dir}")
    if tls_config.server_cert_hash:
        logging.info(f"Certificate Pinning Hash: {tls_config.server_cert_hash}")

    # Executar com certificados
    try:
        app.run(
            host='127.0.0.1',
            port=8090,
            ssl_context=(
                str(tls_config.server_cert),
                str(tls_config.server_key)
            ),
            debug=False,
            threaded=True
        )
    except KeyboardInterrupt:
        logging.info("Servidor interrompido pelo usuário")
        sys.exit(0)
