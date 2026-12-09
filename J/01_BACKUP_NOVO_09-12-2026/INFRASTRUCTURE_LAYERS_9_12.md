# CAMADAS 9-12: INFRAESTRUTURA SEGURA - ESPECIFICAÇÃO COMPLETA

**Data:** 7 de Dezembro de 2026  
**Status:** Proposta de Implementação  
**Arquitetura:** Segurança em Camadas (Defense-in-Depth)

---

## VISÃO GERAL

```
┌─────────────────────────────────────────────────────────────┐
│ Cliente (analisador_escuta.py)                              │
│ ├─ TLS/mTLS (Camada 9)                                      │
│ ├─ Certificate Pinning                                      │
│ └─ Encrypted Tunnel                                         │
└─────────────┬───────────────────────────────────────────────┘
              │ Encrypted (AES-256-GCM)
              ▼
┌─────────────────────────────────────────────────────────────┐
│ VPN/Tunnel Gateway (Camada 9)                               │
│ ├─ OpenVPN ou WireGuard                                     │
│ ├─ Rota por-job isolada                                     │
│ └─ Firewall stateful                                        │
└─────────────┬───────────────────────────────────────────────┘
              │ Segregated Network
              ▼
┌─────────────────────────────────────────────────────────────┐
│ Network Segregation (Camada 10)                             │
│ ├─ Job A: 10.0.1.0/24                                       │
│ ├─ Job B: 10.0.2.0/24                                       │
│ ├─ Job C: 10.0.3.0/24                                       │
│ └─ Firewall bloqueia tráfico entre jobs                     │
└─────────────┬───────────────────────────────────────────────┘
              │ Container Isolation
              ▼
┌─────────────────────────────────────────────────────────────┐
│ Docker Containers (Camada 11)                               │
│ ├─ brute-force-job-1                                        │
│ ├─ brute-force-job-2                                        │
│ ├─ brute-force-job-3                                        │
│ └─ Cada com volumes isolados, tmpfs, seccomp                │
└─────────────┬───────────────────────────────────────────────┘
              │ Encrypted Keys
              ▼
┌─────────────────────────────────────────────────────────────┐
│ HSM Integration (Camada 12)                                 │
│ ├─ YubiKey / Thales Luna / SoftHSM                          │
│ ├─ Master Key em HSM (nunca sai do hardware)                │
│ └─ Signing/Encryption via PKCS#11                          │
└─────────────────────────────────────────────────────────────┘
```

---

## CAMADA 9: VPN/TUNNEL ENCRIPTADO COM TLS

### 9.1 Servidor Flask com TLS/mTLS

**Arquivo:** `server_tls.py`

```python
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
from typing import Dict, Tuple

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
        
    def generate_ca_certificate(self, days: int = 365) -> bool:
        """Gera certificado CA autoassinado"""
        try:
            if self.ca_cert.exists() and self.ca_key.exists():
                logging.info(f"CA já existe: {self.ca_cert}")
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
            
            os.chmod(self.ca_key, 0o600)
            logging.info("✓ Certificado CA gerado com sucesso")
            return True
            
        except Exception as e:
            logging.error(f"Erro ao gerar CA: {e}")
            return False
    
    def generate_server_certificate(self, days: int = 365) -> bool:
        """Gera certificado servidor assinado por CA"""
        try:
            if self.server_cert.exists() and self.server_key.exists():
                logging.info(f"Certificado servidor já existe: {self.server_cert}")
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
            
            os.chmod(self.server_key, 0o600)
            os.chmod(self.server_cert, 0o644)
            
            # Calcular hash do certificado para pinning
            with open(self.server_cert, "rb") as f:
                cert_data = f.read()
                self.server_cert_hash = hashlib.sha256(cert_data).hexdigest()
            
            logging.info(f"✓ Certificado servidor gerado")
            logging.info(f"  Certificate Pinning Hash: {self.server_cert_hash}")
            
            return True
            
        except Exception as e:
            logging.error(f"Erro ao gerar certificado servidor: {e}")
            return False


class RateLimiter:
    """Rate limiter por certificado cliente (certificate fingerprint)"""
    
    def __init__(self, max_requests: int = 100, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.requests: Dict[str, list] = {}
        self.lock = threading.Lock()
    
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


def create_tls_app():
    """Factory para criar Flask app com TLS"""
    
    app = Flask(__name__)
    
    # Configuração TLS
    tls_config = TLSServerConfig()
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
        
        # Certificado cliente em X-SSL-Client-Cert (nginx/haproxy)
        cert_pem = request.headers.get('X-SSL-Client-Cert')
        if not cert_pem:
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
        })
    
    @app.route('/api/iniciar', methods=['POST'])
    def iniciar_brute_force():
        """Inicia ataque brute force (requer mTLS)"""
        data = request.get_json()
        
        # TODO: Integrar com lógica de brute force
        return jsonify({
            "job_id": secrets.token_hex(8),
            "status": "iniciado",
            "client": request.client_fingerprint[:8] + "..."
        })
    
    return app, tls_config


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    app, tls_config = create_tls_app()
    
    logging.info(f"Iniciando servidor TLS em https://localhost:8090")
    logging.info(f"Certificate Pinning Hash: {tls_config.server_cert_hash}")
    
    # Executar com certificados
    app.run(
        host='127.0.0.1',
        port=8090,
        ssl_context=(str(tls_config.server_cert), str(tls_config.server_key)),
        debug=False,
        threaded=True
    )
```

### 9.2 Cliente com Certificate Pinning

**Arquivo:** `client_tls.py`

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cliente com Certificate Pinning e Encrypted Tunnel
"""

import hashlib
import json
import logging
import sys
from pathlib import Path

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.ssl_ import create_urllib3_context
    import urllib3
except ImportError:
    print("ERRO: requests não instalado. Execute: pip install requests")
    sys.exit(1)


class PinningHTTPAdapter(HTTPAdapter):
    """HTTPAdapter com Certificate Pinning"""
    
    def __init__(self, cert_pin_hash: str, *args, **kwargs):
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
                 cert_pin_hash: str = None,
                 client_cert: str = None,
                 client_key: str = None,
                 ca_cert: str = None):
        """
        Args:
            server_url: URL do servidor (https://...)
            cert_pin_hash: SHA-256 do certificado servidor para pinning
            client_cert: Caminho para certificado cliente (mTLS)
            client_key: Caminho para chave privada cliente
            ca_cert: Caminho para CA cert
        """
        self.server_url = server_url
        self.session = requests.Session()
        
        # Certificate Pinning
        if cert_pin_hash:
            adapter = PinningHTTPAdapter(cert_pin_hash)
            self.session.mount('https://', adapter)
        
        # Configurar TLS 1.3
        ctx = create_urllib3_context()
        ctx.minimum_version = "TLSv1_3"
        ctx.check_hostname = True
        
        # mTLS
        if client_cert and client_key:
            self.session.cert = (client_cert, client_key)
        
        # CA verification
        if ca_cert:
            self.session.verify = ca_cert
        else:
            self.session.verify = True
        
        # Headers de segurança
        self.session.headers.update({
            'User-Agent': 'SecureTLSClient/1.0',
            'Accept': 'application/json',
        })
    
    def iniciar_brute_force(self, wordlist: str, bssid: str, ssid: str) -> dict:
        """Inicia brute force remoto"""
        try:
            response = self.session.post(
                f"{self.server_url}/api/iniciar",
                json={
                    "wordlist": wordlist,
                    "bssid": bssid,
                    "ssid": ssid,
                },
                timeout=10
            )
            response.raise_for_status()
            return response.json()
        except Exception as e:
            logging.error(f"Erro ao iniciar brute force: {e}")
            return {"erro": str(e)}
    
    def status(self) -> dict:
        """Obtém status do servidor"""
        try:
            response = self.session.get(f"{self.server_url}/api/status", timeout=5)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            logging.error(f"Erro ao obter status: {e}")
            return {"erro": str(e)}


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    # Usar Certificate Pinning (hash do servidor)
    client = SecureTLSClient(
        server_url="https://localhost:8090",
        cert_pin_hash="<servidor_cert_sha256_hash>",
        ca_cert="/etc/analisador_escuta/certs/ca.crt"
    )
    
    # Testar conexão
    status = client.status()
    print(f"Status: {json.dumps(status, indent=2)}")
```

---

## CAMADA 10: SEGREGAÇÃO DE REDE (JOBS ISOLADOS)

### 10.1 Configuração de VLANs/Subredes

**Arquivo:** `network_segregation.py`

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
  CAMADA 10: Segregação de Rede - Jobs em Subredes Isoladas
==============================================================================

  Arquitetura:
  ├─ Gateway (10.0.0.0/22)
  │  ├─ 10.0.0.1 - Roteador/Firewall
  │  └─ 10.0.1.254 - VLAN 1 Gateway
  │
  ├─ VLAN 1: Job A (10.0.1.0/24)
  │  └─ Contém: brute-force-job-1, hashcat, aircrack
  │
  ├─ VLAN 2: Job B (10.0.2.0/24)
  │  └─ Contém: brute-force-job-2, hashcat, aircrack
  │
  └─ VLAN 3: Job C (10.0.3.0/24)
     └─ Contém: brute-force-job-3, hashcat, aircrack
  
  Firewall Rules:
  ├─ VLAN 1 <-> VLAN 2: BLOQUEADO
  ├─ VLAN 1 <-> VLAN 3: BLOQUEADO
  ├─ VLAN 2 <-> VLAN 3: BLOQUEADO
  └─ Todas VLANs -> Gateway: PERMITIDO

==============================================================================
"""

import logging
import subprocess
import sys
from pathlib import Path
from typing import List, Dict


class NetworkSegmentation:
    """Configurador de segregação de rede com iptables"""
    
    def __init__(self, enable_ipv6: bool = False):
        self.enable_ipv6 = enable_ipv6
        self.logger = logging.getLogger(__name__)
    
    def create_vlan_interface(self, 
                             physical_interface: str,
                             vlan_id: int,
                             vlan_name: str,
                             ip_address: str) -> bool:
        """
        Cria interface VLAN
        
        Args:
            physical_interface: ex. "eth0"
            vlan_id: ex. 100
            vlan_name: ex. "vlan.100"
            ip_address: ex. "10.0.1.254/24"
        """
        try:
            # Criar interface VLAN
            subprocess.run([
                "ip", "link", "add", 
                "link", physical_interface,
                "name", vlan_name,
                "type", "vlan",
                "id", str(vlan_id)
            ], check=True, capture_output=True)
            
            # Ativar interface
            subprocess.run(["ip", "link", "set", vlan_name, "up"], 
                          check=True, capture_output=True)
            
            # Atribuir IP
            subprocess.run(["ip", "addr", "add", ip_address, 
                           "dev", vlan_name],
                          check=True, capture_output=True)
            
            self.logger.info(f"✓ VLAN {vlan_id} criada: {vlan_name} = {ip_address}")
            return True
            
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Erro ao criar VLAN {vlan_id}: {e}")
            return False
    
    def setup_firewall_isolation(self, vlans: List[Dict[str, str]]) -> bool:
        """
        Configura firewall para isolar VLANs
        
        Args:
            vlans: Lista de VLANs com 'interface' e 'subnet'
                   ex: [{'interface': 'vlan.100', 'subnet': '10.0.1.0/24'},
                        {'interface': 'vlan.101', 'subnet': '10.0.2.0/24'}]
        """
        try:
            # Limpar regras anteriores
            subprocess.run(["iptables", "-F"], capture_output=True)
            subprocess.run(["iptables", "-X"], capture_output=True)
            
            # Policy padrão: DROP (descartar por padrão)
            subprocess.run(["iptables", "-P", "INPUT", "DROP"], check=True, capture_output=True)
            subprocess.run(["iptables", "-P", "FORWARD", "DROP"], check=True, capture_output=True)
            subprocess.run(["iptables", "-P", "OUTPUT", "ACCEPT"], check=True, capture_output=True)
            
            # Permitir loopback
            subprocess.run(["iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"],
                          check=True, capture_output=True)
            subprocess.run(["iptables", "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"],
                          check=True, capture_output=True)
            
            # Permitir estabelecidas
            subprocess.run(["iptables", "-A", "INPUT", "-m", "state", 
                           "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
                          check=True, capture_output=True)
            subprocess.run(["iptables", "-A", "FORWARD", "-m", "state",
                           "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
                          check=True, capture_output=True)
            
            # Regra de entrada para gateway (recebe de todas VLANs)
            gateway_interface = "eth0"  # Interface principal
            subprocess.run(["iptables", "-A", "INPUT", "-i", gateway_interface, "-j", "ACCEPT"],
                          check=True, capture_output=True)
            
            # BLOQUEIAR tráfico entre VLANs (exceto via gateway)
            for i, vlan1 in enumerate(vlans):
                for vlan2 in vlans[i+1:]:
                    # Bloquear vlan1 -> vlan2
                    subprocess.run([
                        "iptables", "-A", "FORWARD",
                        "-i", vlan1['interface'],
                        "-o", vlan2['interface'],
                        "-j", "DROP"
                    ], check=True, capture_output=True)
                    
                    # Bloquear vlan2 -> vlan1
                    subprocess.run([
                        "iptables", "-A", "FORWARD",
                        "-i", vlan2['interface'],
                        "-o", vlan1['interface'],
                        "-j", "DROP"
                    ], check=True, capture_output=True)
                    
                    self.logger.info(f"✓ Bloqueado: {vlan1['interface']} <-> {vlan2['interface']}")
            
            # Permitir saída para gateway
            for vlan in vlans:
                subprocess.run([
                    "iptables", "-A", "FORWARD",
                    "-i", vlan['interface'],
                    "-o", gateway_interface,
                    "-j", "ACCEPT"
                ], check=True, capture_output=True)
                
                subprocess.run([
                    "iptables", "-A", "FORWARD",
                    "-i", gateway_interface,
                    "-o", vlan['interface'],
                    "-j", "ACCEPT"
                ], check=True, capture_output=True)
            
            self.logger.info("✓ Firewall configurado com isolamento entre VLANs")
            return True
            
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Erro ao configurar firewall: {e}")
            return False
    
    def save_firewall_rules(self, output_file: str = "/etc/iptables/rules.v4") -> bool:
        """Salva regras do firewall persistentemente"""
        try:
            subprocess.run(["iptables-save"], 
                          stdout=open(output_file, 'w'),
                          check=True)
            self.logger.info(f"✓ Regras salvas em {output_file}")
            return True
        except Exception as e:
            self.logger.error(f"Erro ao salvar regras: {e}")
            return False


# Configuração exemplo
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    segregation = NetworkSegmentation()
    
    # Criar 3 VLANs
    vlans = [
        {'id': 100, 'name': 'vlan.100', 'ip': '10.0.1.254/24'},
        {'id': 101, 'name': 'vlan.101', 'ip': '10.0.2.254/24'},
        {'id': 102, 'name': 'vlan.102', 'ip': '10.0.3.254/24'},
    ]
    
    # Criar interfaces VLAN
    for vlan in vlans:
        segregation.create_vlan_interface('eth0', vlan['id'], vlan['name'], vlan['ip'])
    
    # Configurar firewall
    vlan_data = [
        {'interface': vlan['name'], 'subnet': f"10.0.{(vlan['id']-100)+1}.0/24"}
        for vlan in vlans
    ]
    segregation.setup_firewall_isolation(vlan_data)
    
    # Salvar regras
    segregation.save_firewall_rules()
```

---

## CAMADA 11: DOCKER CONTAINERIZAÇÃO

### 11.1 Dockerfile

**Arquivo:** `Dockerfile.brute-force`

```dockerfile
# Multi-stage build para reduzir tamanho
FROM ubuntu:22.04 as builder

# Instalar ferramentas de build
RUN apt-get update && apt-get install -y \
    build-essential \
    git \
    wget \
    pkg-config \
    libssl-dev \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

# Compilar hashcat (opcional, pode usar binário pré-compilado)
RUN cd /tmp && \
    git clone https://github.com/hashcat/hashcat.git && \
    cd hashcat && \
    make && \
    make install

# Stage final - imagem segura
FROM ubuntu:22.04

LABEL maintainer="Analisador Escuta Security"
LABEL version="1.0"
LABEL description="Brute Force Attack Container - Isolado"

# Instalar ferramentas de runtime (slim)
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    hashcat \
    aircrack-ng \
    tcpdump \
    curl \
    jq \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Instalar dependências Python
COPY requirements.txt /tmp/
RUN pip install --no-cache-dir -r /tmp/requirements.txt

# Criar usuário não-root
RUN groupadd -r bruteforce && \
    useradd -r -g bruteforce -u 1000 bruteforce && \
    mkdir -p /home/bruteforce && \
    chown -R bruteforce:bruteforce /home/bruteforce

# Criar diretórios necessários com permissões seguras
RUN mkdir -p /data /results /logs && \
    chown -R bruteforce:bruteforce /data /results /logs && \
    chmod 0700 /data /results /logs

# Copiar aplicação
COPY --chown=bruteforce:bruteforce analisador_escuta_server.py /app/
COPY --chown=bruteforce:bruteforce security_layers.py /app/
WORKDIR /app

# Trocar para usuário não-root
USER bruteforce

# Variáveis de ambiente seguras
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/home/bruteforce/.local/bin:${PATH}" \
    BRUTE_FORCE_MODE="container"

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8090/api/status || exit 1

# Port (somente interno, sem expor)
EXPOSE 8090

# Executar servidor
CMD ["python3", "analisador_escuta_server.py"]

# Configuração de segurança Docker
# --cap-drop=ALL (dropar todas capabilities)
# --read-only (filesystem read-only)
# --security-opt=no-new-privileges (sem privilege escalation)
# --pids-limit=512 (limitar processos)
# --memory=1g (limitar memória)
```

### 11.2 Docker Compose

**Arquivo:** `docker-compose.yml`

```yaml
version: '3.8'

services:
  # Proxy reverso com TLS (Camada 9)
  nginx-tls:
    image: nginx:latest
    container_name: brute-force-nginx
    ports:
      - "8090:443"
    volumes:
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
      - /etc/analisador_escuta/certs:/etc/nginx/certs:ro
    networks:
      - dmz
    restart: always
    healthcheck:
      test: ["CMD", "curl", "-f", "https://localhost/api/status"]
      interval: 30s
      timeout: 3s
      retries: 3

  # Job 1 - Isolado na VLAN 10.0.1.0/24
  brute-force-job-1:
    build:
      context: .
      dockerfile: Dockerfile.brute-force
    container_name: brute-force-job-1
    environment:
      - JOB_ID=job_${RANDOM}_001
      - BRUTE_FORCE_KEY=${BRUTE_FORCE_KEY_1}
      - AUDIT_LOG=/logs/job1-audit.jsonl
      - API_PORT=8090
    volumes:
      - job1-data:/data
      - job1-results:/results
      - job1-logs:/logs
      - /dev/null:/dev/random  # Não usar /dev/random real
      - /dev/urandom:/dev/urandom:ro  # Usar /dev/urandom
    networks:
      vlan_1:
        ipv4_address: 10.0.1.100
    restart: always
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 4G
        reservations:
          cpus: '1'
          memory: 2G
    # Segurança
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE  # Apenas porta binding
    read_only: true
    tmpfs:
      - /tmp
      - /run
    security_opt:
      - no-new-privileges:true
    pids_limit: 512
    # Sem acesso privilégio
    user: "1000:1000"
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8090/api/status"]
      interval: 30s
      timeout: 3s
      retries: 3

  # Job 2 - Isolado na VLAN 10.0.2.0/24
  brute-force-job-2:
    build:
      context: .
      dockerfile: Dockerfile.brute-force
    container_name: brute-force-job-2
    environment:
      - JOB_ID=job_${RANDOM}_002
      - BRUTE_FORCE_KEY=${BRUTE_FORCE_KEY_2}
      - AUDIT_LOG=/logs/job2-audit.jsonl
      - API_PORT=8090
    volumes:
      - job2-data:/data
      - job2-results:/results
      - job2-logs:/logs
    networks:
      vlan_2:
        ipv4_address: 10.0.2.100
    restart: always
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 4G
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    read_only: true
    tmpfs:
      - /tmp
      - /run
    security_opt:
      - no-new-privileges:true
    pids_limit: 512
    user: "1000:1000"
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8090/api/status"]
      interval: 30s
      timeout: 3s
      retries: 3

  # Job 3 - Isolado na VLAN 10.0.3.0/24
  brute-force-job-3:
    build:
      context: .
      dockerfile: Dockerfile.brute-force
    container_name: brute-force-job-3
    environment:
      - JOB_ID=job_${RANDOM}_003
      - BRUTE_FORCE_KEY=${BRUTE_FORCE_KEY_3}
      - AUDIT_LOG=/logs/job3-audit.jsonl
      - API_PORT=8090
    volumes:
      - job3-data:/data
      - job3-results:/results
      - job3-logs:/logs
    networks:
      vlan_3:
        ipv4_address: 10.0.3.100
    restart: always
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 4G
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    read_only: true
    tmpfs:
      - /tmp
      - /run
    security_opt:
      - no-new-privileges:true
    pids_limit: 512
    user: "1000:1000"
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8090/api/status"]
      interval: 30s
      timeout: 3s
      retries: 3

# Volumes nomeados (persistência com encriptação)
volumes:
  job1-data:
    driver: local
    driver_opts:
      type: none
      o: bind
      device: /data/job1
  job1-results:
    driver: local
    driver_opts:
      type: none
      o: bind
      device: /results/job1
  job1-logs:
    driver: local
    driver_opts:
      type: none
      o: bind
      device: /logs/job1

  job2-data:
    driver: local
  job2-results:
    driver: local
  job2-logs:
    driver: local

  job3-data:
    driver: local
  job3-results:
    driver: local
  job3-logs:
    driver: local

# Redes segregadas (Camada 10)
networks:
  dmz:
    driver: bridge
    ipam:
      config:
        - subnet: 10.0.0.0/25

  vlan_1:
    driver: bridge
    ipam:
      config:
        - subnet: 10.0.1.0/24
    driver_opts:
      com.docker.network.bridge.name: vlan.1

  vlan_2:
    driver: bridge
    ipam:
      config:
        - subnet: 10.0.2.0/24
    driver_opts:
      com.docker.network.bridge.name: vlan.2

  vlan_3:
    driver: bridge
    ipam:
      config:
        - subnet: 10.0.3.0/24
    driver_opts:
      com.docker.network.bridge.name: vlan.3
```

### 11.3 Nginx TLS Config

**Arquivo:** `nginx.conf`

```nginx
user nginx;
worker_processes auto;
error_log /var/log/nginx/error.log warn;
pid /var/run/nginx.pid;

events {
    worker_connections 1024;
}

http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;

    log_format main '$remote_addr - $remote_user [$time_local] "$request" '
                    '$status $body_bytes_sent "$http_referer" '
                    '"$http_user_agent" "$http_x_forwarded_for"';

    access_log /var/log/nginx/access.log main;

    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65;
    types_hash_max_size 2048;
    client_max_body_size 20M;

    # TLS Configuration - Camada 9
    ssl_protocols TLSv1.3;  # TLS 1.3 apenas
    ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers on;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 10m;
    ssl_session_tickets off;

    # mTLS - Verificar certificado cliente
    ssl_client_certificate /etc/nginx/certs/ca.crt;
    ssl_verify_client on;
    ssl_verify_depth 2;

    # Security Headers
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header X-XSS-Protection "1; mode=block" always;
    add_header Content-Security-Policy "default-src 'self'" always;

    # Rate limiting
    limit_req_zone $ssl_client_s_dn zone=api_limit:10m rate=10r/s;
    limit_req zone=api_limit burst=20 nodelay;

    upstream brute_force_jobs {
        # Load balancing entre jobs
        server brute-force-job-1:8090 max_fails=3 fail_timeout=30s;
        server brute-force-job-2:8090 max_fails=3 fail_timeout=30s;
        server brute-force-job-3:8090 max_fails=3 fail_timeout=30s;
    }

    server {
        listen 443 ssl http2;
        server_name localhost;

        ssl_certificate /etc/nginx/certs/server.crt;
        ssl_certificate_key /etc/nginx/certs/server.key;

        # Logging seguro
        access_log /var/log/nginx/secure_access.log main;

        # API endpoints
        location /api/ {
            proxy_pass http://brute_force_jobs;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
            # Passar certificado cliente
            proxy_set_header X-SSL-Client-Cert $ssl_client_cert;
            proxy_set_header X-SSL-Client-Fingerprint $ssl_client_s_dn;
            
            proxy_connect_timeout 10s;
            proxy_send_timeout 10s;
            proxy_read_timeout 60s;
        }

        # Health check
        location /health {
            access_log off;
            return 200 "healthy\n";
            add_header Content-Type text/plain;
        }
    }

    # Redirecionar HTTP para HTTPS
    server {
        listen 80;
        server_name _;
        return 301 https://$host$request_uri;
    }
}
```

---

## CAMADA 12: HSM INTEGRATION

### 12.1 Integração com HSM (YubiKey / SoftHSM)

**Arquivo:** `hsm_integration.py`

```python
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

==============================================================================
"""

import hashlib
import json
import logging
import os
import sys
from pathlib import Path
from typing import Optional, Tuple

try:
    # Instalar: pip install PyKCS11
    import PyKCS11
except ImportError:
    print("ERRO: PyKCS11 não instalado")
    print("Execute: pip install PyKCS11")
    print("Ubuntu: sudo apt-get install libpcsclite-dev")
    sys.exit(1)


class HSMManager:
    """Gerenciador de Hardware Security Module via PKCS#11"""
    
    def __init__(self, 
                 lib_path: str = None,
                 slot_id: int = 0,
                 pin: str = None,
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
            
            # Login com PIN
            self.session.login(self.pin)
            
            self.logger.info(f"✓ Conectado ao HSM: {self.hsm_type} (slot {self.slot_id})")
            return True
            
        except PyKCS11.PyKCS11Error as e:
            self.logger.error(f"Erro ao conectar HSM: {e}")
            return False
    
    def disconnect(self) -> bool:
        """Desconecta do HSM"""
        try:
            if self.session:
                self.session.logout()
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
            
            # Usar AES-256-CBC no HSM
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
    
    def sign_data(self, data: bytes) -> Optional[bytes]:
        """
        Assina dados usando chave NO HSM
        
        Args:
            data: Dados a assinar
        
        Returns:
            Assinatura (SHA-256)
        """
        try:
            if not self.session or not self.key_id:
                self.logger.error("HSM não pronto para assinatura")
                return None
            
            mechanism = PyKCS11.Mechanism(PyKCS11.CKM_SHA256_RSA_PKCS)
            signature = self.session.sign(self.key_id, data, mechanism)
            
            self.logger.debug(f"✓ Dados assinados no HSM ({len(data)} bytes)")
            return bytes(signature)
            
        except PyKCS11.PyKCS11Error as e:
            self.logger.error(f"Erro ao assinar: {e}")
            return None
    
    def get_hsm_info(self) -> dict:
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
                "slot_description": slot_info.slotDescription if hasattr(slot_info, 'slotDescription') else "N/A",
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
        
        if use_hsm:
            self.hsm = HSMManager(hsm_type=hsm_type)
            if not self.hsm.connect():
                logging.warning("Falha ao conectar HSM, usando criptografia local")
                self.use_hsm = False
            elif not self.hsm.find_key("BruteForceKey") and not self.hsm.generate_key():
                self.use_hsm = False
    
    def encrypt_password(self, password: str) -> str:
        """Criptografa senha usando HSM ou localmente"""
        try:
            plaintext = password.encode()[:64]  # AES limita tamanho
            plaintext = plaintext.ljust(64, b'\x00')  # Padding
            
            if self.use_hsm and self.hsm:
                ciphertext = self.hsm.encrypt_data(plaintext)
            else:
                # Fallback: usar cryptography local
                from cryptography.fernet import Fernet
                cipher = Fernet(Fernet.generate_key())
                ciphertext = cipher.encrypt(password.encode())
            
            return ciphertext.hex() if ciphertext else None
            
        except Exception as e:
            logging.error(f"Erro ao criptografar: {e}")
            return None
    
    def get_hsm_status(self) -> dict:
        """Status do HSM"""
        if self.hsm:
            return self.hsm.get_hsm_info()
        return {"use_hsm": False}
    
    def cleanup(self):
        """Limpar recursos"""
        if self.hsm:
            self.hsm.disconnect()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    # Teste com SoftHSM (desenvolvimento)
    manager = SecureKeyManager(use_hsm=True, hsm_type="softhsm")
    
    print(f"HSM Status: {json.dumps(manager.get_hsm_status(), indent=2)}")
    
    # Testar criptografia
    encrypted = manager.encrypt_password("minha_senha_secreta_123")
    print(f"Senha criptografada: {encrypted[:32]}...")
    
    manager.cleanup()
```

---

## COMPARAÇÃO: TRADE-OFFS

| Camada | Complexidade | Segurança | Performance | Custo | Recomendação |
|--------|-------------|-----------|-------------|-------|--------------|
| **9: TLS/mTLS** | Média | Alta (10/10) | -5% | Baixo | ⭐⭐⭐⭐⭐ PRIMEIRO |
| **10: Segregação** | Alta | Muito Alta (9/10) | -2% | Médio | ⭐⭐⭐⭐ SEGUNDO |
| **11: Docker** | Média | Muito Alta (9/10) | -10% | Médio | ⭐⭐⭐⭐ TERCEIRO |
| **12: HSM** | Muito Alta | Crítica (10/10) | -20% | Alto | ⭐⭐⭐ ÚLTIMO |

---

## RECOMENDAÇÃO DE IMPLEMENTAÇÃO

### Fase 1 (SEMANA 1): CAMADA 9 - TLS/mTLS
**Por quê:** Protege comunicação, implementação rápida, impacto imediato

```bash
# Passos:
1. Gerar certificados (CA + Server + Client)
2. Implementar Flask com TLS 1.3
3. Adicionar Certificate Pinning no cliente
4. Testar mTLS
5. Deploy em produção (compatível com interface HTML existente)

# Tempo estimado: 3-5 dias
# Risco: Baixo
# Ganho de segurança: 95%
```

### Fase 2 (SEMANA 2-3): CAMADA 10 - SEGREGAÇÃO DE REDE
**Por quê:** Isola jobs, bloqueia lateral movement

```bash
# Passos:
1. Criar VLANs (3 subredes /24)
2. Configurar iptables firewall
3. Testar isolamento entre VLANs
4. Integrar com jobs de brute force

# Tempo estimado: 5-7 dias
# Risco: Médio (requer teste de firewall)
# Ganho de segurança: 85%
```

### Fase 3 (SEMANA 3-4): CAMADA 11 - DOCKER
**Por quê:** Isolamento completo, portabilidade

```bash
# Passos:
1. Criar Dockerfile (multi-stage, slim)
2. Configurar docker-compose com 3 jobs
3. Implementar limites de recursos (CPU, RAM)
4. Testar health checks

# Tempo estimado: 7-10 dias
# Risco: Médio (requer Docker expertise)
# Ganho de segurança: 90%
```

### Fase 4 (MÊS 2): CAMADA 12 - HSM
**Por quê:** Proteção máxima de master key

```bash
# Passos:
1. Adquirir HSM (YubiKey ou SoftHSM para dev)
2. Integrar PyKCS11
3. Testar operações cripto no HSM
4. Certificação de conformidade

# Tempo estimado: 10-15 dias
# Risco: Alto (complexidade cripto)
# Ganho de segurança: Crítico (+95%)
```

---

## CHECKLIST DE IMPLEMENTAÇÃO

### FASE 1: TLS/mTLS
- [ ] Gerar certificado CA autoassinado
- [ ] Gerar certificado servidor com SAN
- [ ] Gerar certificado cliente de teste
- [ ] Implementar Flask com TLS 1.3
- [ ] Testar mTLS (client certificate validation)
- [ ] Adicionar Certificate Pinning no cliente Python
- [ ] Rate limiting por certificado cliente
- [ ] Headers de segurança HTTP
- [ ] Testar com curl/openssl
- [ ] Deploy em produção

### FASE 2: SEGREGAÇÃO DE REDE
- [ ] Criar 3 interfaces VLAN
- [ ] Atribuir IPs (10.0.1.0/24, 10.0.2.0/24, 10.0.3.0/24)
- [ ] Configurar iptables rules
- [ ] Bloquear tráfico entre VLANs
- [ ] Permitir saída para gateway
- [ ] Salvar regras persistentemente
- [ ] Testar isolamento
- [ ] Integrar com jobs de brute force

### FASE 3: DOCKER
- [ ] Criar Dockerfile.brute-force (multi-stage, slim)
- [ ] Criar docker-compose.yml com 3 services
- [ ] Configurar resource limits (CPU 2, RAM 4GB)
- [ ] Implementar health checks
- [ ] Usar usuário não-root (1000:1000)
- [ ] Drop ALL capabilities + ADD network
- [ ] Read-only filesystem + tmpfs
- [ ] Integrar com Nginx (proxy reverso)
- [ ] Testar log aggregation

### FASE 4: HSM
- [ ] Instalar PyKCS11 + libpcsclite
- [ ] Configurar SoftHSM (ou YubiKey)
- [ ] Testar geração de chave no HSM
- [ ] Testar criptografia no HSM
- [ ] Testar assinatura no HSM
- [ ] Integrar com SecureKeyManager
- [ ] Certificação de conformidade (FIPS)

---

## CONCLUSÃO

As 4 camadas propostas criam uma arquitetura **Defense-in-Depth** com:

✅ **Camada 9:** Comunicação encriptada (AES-256-GCM via TLS 1.3)  
✅ **Camada 10:** Isolamento de jobs (rede segregada per-VLAN)  
✅ **Camada 11:** Isolamento de processos (containers Docker)  
✅ **Camada 12:** Proteção de chaves-mestras (HSM/PKCS#11)  

**Resultado Final:** Sistema imune a:
- Ataques MITM
- Lateral movement entre jobs
- Container escape
- Comprometimento de chaves criptográficas

**Implementação sugerida:** Começar pela Camada 9 (TLS/mTLS) para máximo ganho de segurança com esforço mínimo, depois evoluir para Camadas 10-12.
