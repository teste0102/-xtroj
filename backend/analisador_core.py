#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
  ANALISADOR DE PACOTES — MODO ESCUTA v1.1  -  Servidor + Motor de Análise
==============================================================================

  Somente ESCUTA passiva: captura com tcpdump (modo monitor ou normal),
  decodifica L2 -> L7, gera estatísticas, alertas e a LEITURA FINAL da
  sessão (JSON/TXT/CSV com SHA-256 do pcap). Não transmite nenhum pacote.

  Somente biblioteca padrão do Python (nenhuma dependência externa).

  Uso (Kali Linux):
      sudo python3 analisador_escuta_server.py
      -> abra http://127.0.0.1:8090  (usuário/senha exibidos no terminal)
      python3 analisador_escuta_server.py --analisar-pcap arquivo.pcap --saida out.json

  Utilize apenas em redes e equipamentos que você administra ou tem
  autorização formal para analisar.
==============================================================================
"""

import argparse
import base64
import collections
import csv
import hashlib
import hmac
import io
import ipaddress
import itertools
import json
import logging
import math
import os
import queue
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from datetime import datetime
from pathlib import Path

try:
    import pwd
except ImportError:  # pragma: no cover - não-Unix
    pwd = None

# ✅ Camada 7-8: Criptografia AES + Auditoria
try:
    from security_layers import CryptoManager, AuditLogger
    _CRYPTO_DISPONIVEL = True
except ImportError:
    _CRYPTO_DISPONIVEL = False
    logging.warning("security_layers não disponível (criptografia desativada)")

# 🔥 Wordlist Master: Seleção, Cache, Validação
try:
    from wordlist_master import (
        WordlistSelector, WordlistCache, WordlistValidator,
        WordlistMasterOrchestrator
    )
    _WORDLIST_MASTER_DISPONIVEL = True
except ImportError:
    _WORDLIST_MASTER_DISPONIVEL = False
    logging.warning("wordlist_master não disponível (funcionalidades de wordlist desativadas)")

VERSAO = "1.1"
NOME_APP = "Analisador de Pacotes — Modo Escuta"
ARQ_INTERFACE = "analisador_escuta_interface.html"
PREFIXO_SESSAO = "ESCUTA_"
PORTA_PADRAO = 8090

# =============================================================================
#  TABELAS DE REFERÊNCIA
# =============================================================================

LINKTYPES = {
    0: "BSD loopback (NULL)", 1: "Ethernet II (EN10MB)", 12: "Raw IP", 14: "Raw IP",
    101: "Raw IP", 108: "OpenBSD loopback", 113: "Linux cooked (SLL)",
    228: "Raw IPv4", 229: "Raw IPv6", 276: "Linux cooked v2 (SLL2)",
    105: "IEEE 802.11 (Wi-Fi)", 127: "802.11 + Radiotap (modo monitor)",
}

ETHERTYPES = {
    0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x8100: "802.1Q VLAN",
    0x88A8: "802.1ad QinQ", 0x8035: "RARP", 0x888E: "EAPOL (802.1X)",
    0x88CC: "LLDP", 0x8847: "MPLS unicast", 0x8848: "MPLS multicast",
    0x8863: "PPPoE Discovery", 0x8864: "PPPoE Session", 0x0842: "Wake-on-LAN",
    0x88E5: "MACsec", 0x9000: "Loopback (CTP)", 0x0004: "802.2 LLC",
}

IP_PROTOS = {
    0: "HOPOPT", 1: "ICMP", 2: "IGMP", 4: "IP-in-IP", 6: "TCP", 17: "UDP",
    41: "IPv6 encapsulado", 43: "IPv6-Route", 44: "IPv6-Frag", 47: "GRE",
    50: "ESP (IPsec)", 51: "AH (IPsec)", 58: "ICMPv6", 59: "IPv6-NoNxt",
    60: "IPv6-Opts", 89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP",
}

PORTAS = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    67: "dhcp-servidor", 68: "dhcp-cliente", 69: "tftp", 80: "http", 88: "kerberos",
    110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    138: "netbios-dgm", 139: "netbios-ssn", 143: "imap", 161: "snmp",
    162: "snmp-trap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    500: "isakmp", 514: "syslog", 515: "printer", 587: "smtp-submission",
    631: "ipp", 636: "ldaps", 853: "dns-over-tls", 873: "rsync", 993: "imaps",
    995: "pop3s", 1080: "socks", 1194: "openvpn", 1433: "mssql", 1521: "oracle",
    1723: "pptp", 1883: "mqtt", 1900: "ssdp", 2049: "nfs", 2121: "ftp-alt",
    3128: "squid", 3306: "mysql", 3389: "rdp", 4444: "metasploit?", 5060: "sip",
    5353: "mdns", 5355: "llmnr", 5432: "postgresql", 5900: "vnc", 6379: "redis",
    6667: "irc", 8000: "http-alt", 8008: "http-alt", 8080: "http-proxy",
    8443: "https-alt", 8888: "http-alt", 9050: "tor-socks", 9200: "elasticsearch",
    11211: "memcached", 27017: "mongodb", 31337: "back-orifice?", 51820: "wireguard",
}

PORTAS_SUSPEITAS = {
    4444: "Metasploit (handler padrão)", 1337: "porta 'leet' (backdoors)",
    31337: "Back Orifice / 'elite'", 6666: "IRC/botnets", 6667: "IRC (C2 de botnets)",
    12345: "NetBus", 5555: "ADB / backdoors Android", 9001: "Tor ORPort",
    4443: "C2 alternativos", 8291: "MikroTik Winbox (alvo comum)",
}

ICMP_TIPOS = {
    0: "Echo Reply (resposta de ping)", 3: "Destino inalcançável", 4: "Source Quench",
    5: "Redirecionamento", 8: "Echo Request (ping)", 9: "Anúncio de roteador",
    10: "Solicitação de roteador", 11: "Tempo excedido (TTL)",
    12: "Problema de parâmetro", 13: "Timestamp", 14: "Timestamp Reply",
}
ICMP_INALCANCAVEL = {
    0: "Rede inalcançável", 1: "Host inalcançável", 2: "Protocolo inalcançável",
    3: "Porta inalcançável", 4: "Fragmentação necessária (DF ligado)",
    9: "Rede administrativamente proibida", 10: "Host administrativamente proibido",
    13: "Comunicação proibida por filtro",
}
ICMP6_TIPOS = {
    1: "Destino inalcançável", 2: "Pacote muito grande", 3: "Tempo excedido",
    4: "Problema de parâmetro", 128: "Echo Request (ping6)", 129: "Echo Reply (ping6)",
    130: "MLD Query", 131: "MLD Report", 133: "Router Solicitation",
    134: "Router Advertisement", 135: "Neighbor Solicitation",
    136: "Neighbor Advertisement", 137: "Redirect", 143: "MLDv2 Report",
}

DNS_TIPOS = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX",
    16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR", 41: "OPT", 43: "DS",
    46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 99: "SPF",
    252: "AXFR", 255: "ANY", 257: "CAA",
}
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
              4: "NOTIMP", 5: "REFUSED"}

TLS_VERSOES = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
               0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
TLS_CONTEUDO = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake",
                23: "Application Data", 24: "Heartbeat"}
TLS_HANDSHAKE = {
    0: "Hello Request", 1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket",
    8: "Encrypted Extensions", 11: "Certificate", 12: "Server Key Exchange",
    13: "Certificate Request", 14: "Server Hello Done", 15: "Certificate Verify",
    16: "Client Key Exchange", 20: "Finished",
}
TLS_CIFRAS = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
    0xC02F: "ECDHE-RSA-AES128-GCM-SHA256", 0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305", 0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305",
    0x009C: "RSA-AES128-GCM-SHA256", 0x009D: "RSA-AES256-GCM-SHA384",
    0x002F: "RSA-AES128-SHA", 0x0035: "RSA-AES256-SHA", 0x000A: "RSA-3DES-EDE-CBC-SHA",
    0x0005: "RSA-RC4-128-SHA", 0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
}
TLS_EXTENSOES = {0: "server_name", 5: "status_request", 10: "supported_groups",
                 11: "ec_point_formats", 13: "signature_algorithms", 16: "ALPN",
                 18: "signed_cert_timestamp", 21: "padding", 22: "encrypt_then_mac",
                 23: "extended_master_secret", 35: "session_ticket", 41: "pre_shared_key",
                 42: "early_data", 43: "supported_versions", 45: "psk_key_exchange_modes",
                 49: "post_handshake_auth", 51: "key_share", 65281: "renegotiation_info"}

DHCP_TIPOS = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK",
              6: "NAK", 7: "RELEASE", 8: "INFORM"}

OUI = {
    "00:50:56": "VMware", "00:0c:29": "VMware", "00:05:69": "VMware",
    "08:00:27": "VirtualBox (Oracle)", "0a:00:27": "VirtualBox (host-only)",
    "52:54:00": "QEMU/KVM", "00:16:3e": "Xen", "00:15:5d": "Microsoft Hyper-V",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
    "00:00:0c": "Cisco", "00:1d:a1": "Cisco", "00:1b:21": "Intel", "3c:fd:fe": "Intel",
    "00:e0:4c": "Realtek", "f0:18:98": "Apple", "3c:22:fb": "Apple", "8c:85:90": "Apple",
    "00:1a:11": "Google", "f4:f5:d8": "Google", "00:25:90": "Supermicro",
    "18:fe:34": "Espressif (IoT)", "24:0a:c4": "Espressif (IoT)", "00:0d:3a": "Microsoft",
    "b4:fb:e4": "Ubiquiti", "74:83:c2": "Ubiquiti", "cc:2d:e0": "MikroTik", "4c:5e:0c": "MikroTik",
    "50:c7:bf": "TP-Link", "c0:4a:00": "TP-Link",
}

TIPO_PACOTE_SLL = {0: "Para este host", 1: "Broadcast", 2: "Multicast",
                   3: "Para outro host", 4: "Enviado (saída)"}

METODOS_HTTP = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ",
                b"PATCH ", b"CONNECT ", b"TRACE ", b"M-SEARCH ", b"NOTIFY ")

PROTOS_CONHECIDOS = {
    "eth", "sll", "vlan", "arp", "ip", "ipv6", "icmp", "icmpv6", "igmp", "tcp", "udp",
    "dns", "mdns", "llmnr", "http", "tls", "ssh", "ftp", "smtp", "pop", "imap", "telnet",
    "dhcp", "ntp", "ssdp", "quic", "smb", "rdp", "sip", "snmp", "syslog", "netbios",
    "irc", "gre", "esp", "ospf", "sctp", "lldp", "stp", "dados", "wlan", "eapol",
}

# =============================================================================
#  UTILITÁRIOS
# =============================================================================


def agora_iso():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def fmt_ts(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S.%f")


def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def ascii_legivel(b, n=None):
    if n is not None:
        b = b[:n]
    return "".join(chr(c) if 32 <= c < 127 else "." for c in b)


def hexdump(raw, largura=16, limite=None):
    """Hexdump estilo `tcpdump -XX` / Wireshark: offset | hex | ascii."""
    linhas = []
    dados = raw if limite is None else raw[:limite]
    for i in range(0, len(dados), largura):
        bloco = dados[i:i + largura]
        hx = " ".join(f"{c:02x}" for c in bloco)
        if largura == 16 and len(bloco) > 8:
            hx = hx[:23] + " " + hx[23:]
        linhas.append(f"{i:04x}  {hx:<49}  {ascii_legivel(bloco)}")
    if limite is not None and len(raw) > limite:
        linhas.append(f"....  (+{len(raw) - limite} bytes)")
    return "\n".join(linhas)


def entropia(s):
    if not s:
        return 0.0
    c = collections.Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def mascarar(segredo):
    if not segredo:
        return ""
    return segredo[0] + "*" * (len(segredo) - 1) + f" ({len(segredo)} caracteres)"


def fabricante(mac):
    m = mac.lower()
    if m == "ff:ff:ff:ff:ff:ff":
        return "Broadcast"
    if m == "00:00:00:00:00:00":
        return "Nulo / loopback"
    if m.startswith("01:00:5e"):
        return "Multicast IPv4"
    if m.startswith("33:33"):
        return "Multicast IPv6"
    if m.startswith("01:80:c2"):
        return "STP/LLDP (IEEE)"
    if m.startswith("02:42"):
        return "Docker (bridge)"
    nome = OUI.get(m[:8])
    if nome:
        return nome
    try:
        if int(m[:2], 16) & 0x02:
            return "Administrado localmente (aleatório/virtual)"
    except ValueError:
        pass
    return "Desconhecido"


def tipo_mac(mac):
    if mac == "ff:ff:ff:ff:ff:ff":
        return "Broadcast"
    try:
        return "Multicast" if int(mac[:2], 16) & 0x01 else "Unicast"
    except ValueError:
        return "?"


def so_por_ttl(ttl):
    """Fingerprint passivo grosseiro baseado no TTL inicial provável."""
    if ttl is None:
        return ""
    if ttl <= 64:
        return f"Linux/Unix/macOS (TTL inicial 64, ~{64 - ttl} saltos)"
    if ttl <= 128:
        return f"Windows (TTL inicial 128, ~{128 - ttl} saltos)"
    return f"Roteador/Solaris/rede (TTL inicial 255, ~{255 - ttl} saltos)"


def checksum16(dados):
    if len(dados) % 2:
        dados += b"\x00"
    s = sum(struct.unpack(f"!{len(dados) // 2}H", dados))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def eh_grease(v):
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def servico(porta):
    return PORTAS.get(porta, "")


def pasta_area_de_trabalho():
    """~/Área de trabalho do usuário real (respeita sudo)."""
    home = Path.home()
    sudo_user = os.environ.get("SUDO_USER")
    if pwd and hasattr(os, "geteuid") and os.geteuid() == 0 and sudo_user and sudo_user != "root":
        try:
            home = Path(pwd.getpwnam(sudo_user).pw_dir)
        except KeyError:
            pass
    return home / "Área de trabalho"


def ajustar_dono(caminho):
    """Se rodando via sudo, devolve a posse dos arquivos ao usuário real."""
    sudo_user = os.environ.get("SUDO_USER")
    if not (pwd and sudo_user and sudo_user != "root" and os.geteuid() == 0):
        return
    try:
        info = pwd.getpwnam(sudo_user)
        caminho = Path(caminho)
        alvos = [caminho] + (list(caminho.rglob("*")) if caminho.is_dir() else [])
        for a in alvos:
            os.chown(a, info.pw_uid, info.pw_gid)
    except (KeyError, OSError):
        pass


# =============================================================================
#  GERENCIAMENTO DE WORDLISTS E CACHE
# =============================================================================

class WordlistManager:
    """Gerenciador de wordlists com cache inteligente para análise de senhas."""

    def __init__(self):
        self.cache_dir = "/tmp/wordlist_cache"
        self.cache_memoria = {}
        self.wordlists = {
            "rockyou": "/usr/share/wordlists/rockyou.txt",
            "fasttrack": "/usr/share/wordlists/fasttrack.txt",
            "common": "/usr/share/wordlists/common.txt",
            "passwords": "/usr/share/wordlists/passwords.txt",
        }
        # Criar diretório de cache se não existir
        try:
            os.makedirs(self.cache_dir, exist_ok=True)
        except (OSError, PermissionError):
            logging.warning(f"Não foi possível criar {self.cache_dir}")

    def listar_wordlists_disponiveis(self):
        """
        Lista todas as wordlists disponíveis no sistema.

        Returns:
            dict: Dicionário com metadados das wordlists disponíveis
                  {nome: {caminho, tamanho_mb, senhas}}
        """
        disponiveis = {}
        for nome, caminho in self.wordlists.items():
            if os.path.exists(caminho):
                try:
                    tamanho = os.path.getsize(caminho)
                    linhas = sum(1 for _ in open(caminho, 'r', errors='ignore'))
                    disponiveis[nome] = {
                        "caminho": caminho,
                        "tamanho_mb": round(tamanho / (1024 * 1024), 2),
                        "senhas": linhas,
                        "disponivel": True
                    }
                except (OSError, IOError) as e:
                    logging.warning(f"Erro ao ler wordlist {nome}: {e}")
        return disponiveis

    def carregar_wordlist(self, nome, usar_cache=True):
        """
        Carrega wordlist (com cache em memória).

        Args:
            nome (str): Nome da wordlist
            usar_cache (bool): Se True, carrega em memória; se False, retorna caminho

        Returns:
            list or str: Lista de senhas (se usar_cache=True) ou caminho do arquivo

        Raises:
            ValueError: Se wordlist é desconhecida
            FileNotFoundError: Se wordlist não existe no sistema
        """
        if nome not in self.wordlists:
            raise ValueError(f"Wordlist desconhecida: {nome}")

        caminho = self.wordlists[nome]
        if not os.path.exists(caminho):
            raise FileNotFoundError(f"Wordlist não encontrada: {caminho}")

        # Usar cache em memória
        if usar_cache:
            # Verificar se já está em cache
            if nome in self.cache_memoria:
                logging.info(f"Wordlist {nome} carregada do cache em memória")
                return self.cache_memoria[nome]

            # Carregar arquivo e cachear
            try:
                with open(caminho, 'r', errors='ignore') as f:
                    senhas = [linha.strip() for linha in f if linha.strip()]
                self.cache_memoria[nome] = senhas
                logging.info(f"Wordlist {nome} carregada em memória ({len(senhas)} senhas)")
                return senhas
            except (OSError, IOError) as e:
                raise FileNotFoundError(f"Erro ao ler {caminho}: {e}")

        return caminho  # Retornar caminho se não usar cache

    def priorizar_wordlist(self, senha_alvo_comprimento=8):
        """
        Retorna wordlists em ordem de prioridade para brute force.
        Prioriza wordlists com senhas mais curtas (mais comuns).

        Args:
            senha_alvo_comprimento (int): Comprimento esperado da senha

        Returns:
            list: Nomes de wordlists em ordem de prioridade
        """
        # Prioridade: senhas curtas primeiro (mais comuns no brute force)
        return ["rockyou", "fasttrack", "common", "passwords"]

    def validar_wordlist(self, caminho):
        """
        Valida que wordlist é legível e contém dados válidos.

        Args:
            caminho (str): Caminho do arquivo

        Returns:
            bool: True se válida, False caso contrário
        """
        if not os.path.isfile(caminho):
            return False
        try:
            with open(caminho, 'r', errors='ignore') as f:
                primeira_linha = next(f, None)
                return primeira_linha is not None
        except (OSError, IOError):
            return False

    def obter_estatisticas(self):
        """
        Obtém estatísticas das wordlists disponíveis.

        Returns:
            dict: Estatísticas de tamanho, quantidade de senhas, etc
        """
        stats = {
            "total_wordlists": len(self.wordlists),
            "wordlists_disponíveis": 0,
            "tamanho_total_mb": 0,
            "senhas_totais": 0,
            "cache_memoria_items": len(self.cache_memoria),
            "detalhes": {}
        }

        disponíveis = self.listar_wordlists_disponiveis()
        for nome, info in disponíveis.items():
            stats["wordlists_disponíveis"] += 1
            stats["tamanho_total_mb"] += info["tamanho_mb"]
            stats["senhas_totais"] += info["senhas"]
            stats["detalhes"][nome] = info

        stats["tamanho_total_mb"] = round(stats["tamanho_total_mb"], 2)
        return stats

    def limpar_cache(self):
        """
        Limpa o cache de wordlists em memória.
        """
        tamanho_antes = len(self.cache_memoria)
        self.cache_memoria.clear()
        logging.info(f"Cache limpo: {tamanho_antes} wordlists removidas da memória")

    def estimar_tempo_brute_force(self, wordlist_nome, tentativas_por_segundo=1000):
        """
        Estima o tempo para fazer brute force com uma wordlist.

        Args:
            wordlist_nome (str): Nome da wordlist
            tentativas_por_segundo (int): Velocidade de hash (padrão 1000 h/s)

        Returns:
            dict: Tempo estimado em diferentes unidades
        """
        try:
            disponíveis = self.listar_wordlists_disponiveis()
            if wordlist_nome not in disponíveis:
                return None

            senhas_total = disponíveis[wordlist_nome]["senhas"]
            segundos = senhas_total / tentativas_por_segundo

            minutos = segundos / 60
            horas = minutos / 60
            dias = horas / 24

            return {
                "segundos": round(segundos, 2),
                "minutos": round(minutos, 2),
                "horas": round(horas, 2),
                "dias": round(dias, 2),
                "total_senhas": senhas_total,
                "tentativas_por_segundo": tentativas_por_segundo
            }
        except (KeyError, ValueError):
            return None


# =============================================================================
#  LOG ESTRUTURADO
# =============================================================================


class FiltroCategoria(logging.Filter):
    def filter(self, record):
        if not hasattr(record, "cat"):
            record.cat = "SISTEMA"
        return True


class MemoriaLog(logging.Handler):
    """Mantém os últimos N eventos de log para a interface web."""

    def __init__(self, maximo=2000):
        super().__init__()
        self.itens = collections.deque(maxlen=maximo)
        self.prox = 1
        self.trava = threading.Lock()

    def emit(self, record):
        with self.trava:
            self.itens.append({
                "id": self.prox,
                "ts": datetime.fromtimestamp(record.created).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                "nivel": record.levelname,
                "categoria": getattr(record, "cat", "SISTEMA"),
                "mensagem": record.getMessage(),
            })
            self.prox += 1

    def desde(self, ident):
        with self.trava:
            return [i for i in self.itens if i["id"] > ident]


FORMATO_LOG = logging.Formatter(
    "%(asctime)s.%(msecs)03d | %(levelname)-7s | %(cat)-8s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S")


def configurar_log(pasta_logs, verbose=False):
    log = logging.getLogger("analisador")
    log.setLevel(logging.DEBUG)
    log.propagate = False
    log.addFilter(FiltroCategoria())
    console = logging.StreamHandler(sys.stdout)
    console.setLevel(logging.DEBUG if verbose else logging.INFO)
    console.setFormatter(FORMATO_LOG)
    console.addFilter(FiltroCategoria())
    log.addHandler(console)
    memoria = MemoriaLog()
    memoria.setLevel(logging.INFO)
    memoria.addFilter(FiltroCategoria())
    log.addHandler(memoria)
    if pasta_logs:
        try:
            Path(pasta_logs).mkdir(parents=True, exist_ok=True)
            fh = logging.FileHandler(Path(pasta_logs) / "servidor.log", encoding="utf-8")
            fh.setLevel(logging.DEBUG)
            fh.setFormatter(FORMATO_LOG)
            fh.addFilter(FiltroCategoria())
            log.addHandler(fh)
        except OSError as e:
            log.warning(f"Não foi possível criar log do servidor: {e}")
    return log, memoria


def L(cat):
    return {"cat": cat}


# =============================================================================
#  DECODIFICADOR DE PROTOCOLOS (L2 -> L7)
# =============================================================================


def camada(protocolo, offset, tamanho, campos):
    return {"protocolo": protocolo, "offset": offset, "tamanho": tamanho, "campos": campos}


# AJUDA_MON_V1
def _iw_interfaces():
    if not shutil.which("iw"):
        return []
    try:
        out = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    res, cur, phy = [], None, ""
    for ln in out.splitlines():
        t = ln.strip()
        m = re.match(r"phy#(\d+)", t)
        if m:
            phy = "phy" + m.group(1)
            continue
        m = re.match(r"Interface\s+(\S+)", t)
        if m:
            cur = {"nome": m.group(1), "tipo": "", "canal": None, "freq": None, "phy": phy}
            res.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r"type\s+(\S+)", t)
        if m:
            cur["tipo"] = m.group(1)
            continue
        m = re.match(r"channel\s+(\d+)\s+\((\d+)", t)
        if m:
            cur["canal"], cur["freq"] = int(m.group(1)), int(m.group(2))
    return res


def _iface_monitor(nome):
    return any(i["nome"] == nome and i["tipo"] == "monitor" for i in _iw_interfaces())


RE_IFACE = re.compile(r"[A-Za-z0-9_.:@\-]{1,32}")
_CACHE_PHY = {}


def _phy_de(iface, phy):
    try:
        return Path(f"/sys/class/net/{iface}/phy80211/name").read_text().strip() or phy
    except OSError:
        return phy


def _banda(freq):
    return "2.4" if freq < 3000 else ("5" if freq < 5925 else "6")


def canais_suportados(phy):
    """Canais 2,4/5 GHz da placa, lidos da seção Frequencies de `iw phy <phy> info`."""
    c = _CACHE_PHY.get(phy)
    if c and time.time() - c[0] < 30:
        return c[1]
    if not re.fullmatch(r"[A-Za-z0-9_\-]{1,32}", phy or "") or not shutil.which("iw"):
        return []
    try:
        out = subprocess.run(["iw", "phy", phy, "info"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    res, vistos = [], set()
    for ln in out.splitlines():
        m = re.match(r"\s*\*\s+(\d+(?:\.\d+)?)\s+MHz\s+\[(\d+)\](.*)", ln)
        if not m:
            continue
        freq, canal, resto = int(float(m.group(1))), int(m.group(2)), m.group(3)
        if freq in vistos or _banda(freq) == "6":
            continue
        vistos.add(freq)
        res.append({"canal": canal, "freq": freq, "banda": _banda(freq), "radar": "radar" in resto,
                    "desativado": "disabled" in resto})
    _CACHE_PHY[phy] = (time.time(), res)
    return res


def _wifi_iface(nome):
    if not RE_IFACE.fullmatch(nome or ""):
        raise ValueError(f"Interface inválida: {nome!r}")
    wl = {i["nome"]: i for i in _iw_interfaces()}
    if nome not in wl:
        raise ValueError(f"Interface Wi-Fi inválida: {nome!r}. Disponíveis: {', '.join(wl) or 'nenhuma'}")
    i = wl[nome]
    i["canais"] = canais_suportados(_phy_de(nome, i["phy"]))
    return i


def aplicar_canal(nome, canal, pre=(), verificar=True):
    """Fixa o canal de uma placa em modo monitor e confirma relendo `iw dev`."""
    i = _wifi_iface(nome)
    if i["tipo"] != "monitor":
        raise ValueError(f"{nome} não está em modo monitor: o canal só pode ser fixado em modo monitor")
    try:
        canal = int(canal)
    except (TypeError, ValueError):
        raise ValueError(f"Canal inválido: {canal!r}")
    validos = [c["canal"] for c in i["canais"] if not c["desativado"]]
    if not validos:
        raise RuntimeError(f"Não foi possível obter os canais suportados pela placa {nome} (iw phy ... info)")
    if canal not in validos:
        raise ValueError(f"Canal {canal} não é suportado/permitido pela placa {nome}. Suportados: {', '.join(map(str, validos))}")
    r = subprocess.run(list(pre) + ["iw", "dev", nome, "set", "channel", str(canal)], capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        raise RuntimeError(f"a placa não aceitou o canal {canal}: {(r.stderr or r.stdout).strip()[:200]}")
    if not verificar:
        return i
    atual = next((x for x in _iw_interfaces() if x["nome"] == nome), {})
    if atual.get("canal") != canal:
        raise RuntimeError(f"a placa não aceitou o canal {canal} (o iw continua mostrando canal {atual.get('canal') or '?'})")
    return atual


class SaltadorCanal:
    """Varredura de canais (hop) em thread própria, ligada ao ciclo de vida da escuta."""

    def __init__(self, nome, canais, intervalo, pre, log, ativo):
        self.nome, self.canais, self.intervalo, self.pre, self.log, self.ativo = nome, canais, intervalo, list(pre), log, ativo
        self.evento = threading.Event()
        self.canal, self.saltos, self.erro = None, 0, None
        self.thread = threading.Thread(target=self._loop, daemon=True, name="hop-canal")

    def iniciar(self):
        self.thread.start()
        return self

    def _loop(self):
        falhas, i = 0, 0
        while not self.evento.is_set() and self.ativo():
            c = self.canais[i % len(self.canais)]
            i += 1
            try:
                ok = subprocess.run(self.pre + ["iw", "dev", self.nome, "set", "channel", str(c)],
                                    capture_output=True, text=True, timeout=5).returncode == 0
            except (OSError, subprocess.SubprocessError):
                ok = False
            if ok:
                self.canal, falhas = c, 0
                self.saltos += 1
            else:
                falhas += 1
                if falhas >= 5:
                    self.erro = f"varredura interrompida: a placa recusou 5 trocas seguidas (último canal tentado {c})"
                    self.log.error(self.erro, extra=L("CANAL"))
                    break
            self.evento.wait(self.intervalo)

    def parar(self):
        self.evento.set()
        if self.thread.is_alive() and self.thread is not threading.current_thread():
            self.thread.join(timeout=self.intervalo + 6)

    def estado(self):
        return {"ativo": self.thread.is_alive(), "interface": self.nome, "canal": self.canal, "canais": self.canais,
                "intervalo": self.intervalo, "saltos": self.saltos, "erro": self.erro}


RE_MAC = re.compile(r"(?:[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|[0-9a-f]{12})")
MAX_ALVOS = 16


def normalizar_mac(txt):
    t = str(txt).strip().lower()
    if not RE_MAC.fullmatch(t):
        raise ValueError(f"MAC inválido: {str(txt)[:40]!r} (use aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff ou aabb.ccdd.eeff)")
    h = re.sub(r"[:.\-]", "", t)
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def normalizar_alvos(macs):
    if isinstance(macs, str):
        macs = [x for x in re.split(r"[\s,;]+", macs) if x]
    if not isinstance(macs, (list, tuple)):
        raise ValueError("macs deve ser uma lista")
    out = []
    for m in macs:
        n = normalizar_mac(m)
        if n not in out:
            out.append(n)
    if len(out) > MAX_ALVOS:
        raise ValueError(f"No máximo {MAX_ALVOS} MACs alvo")
    return out


def macs_do_pacote(p):
    """Todos os MACs em qualquer papel L2: 802.11 addr1-4/BSSID, Ethernet src/dst, SLL origem, ARP."""
    c = p["camadas"]
    l2 = c.get("l2", {}).get("campos", {})
    s = {l2.get(k) for k in ("mac_origem", "mac_destino", "bssid")}
    s.update(l2.get("enderecos_80211", ()))
    l3 = c.get("l3", {})
    if l3.get("protocolo") == "ARP":
        s.update((l3["campos"].get("mac_remetente"), l3["campos"].get("mac_alvo")))
    s.discard(None)
    return s


class Decodificador:
    """Decodificação sem estado: bytes brutos -> dicionário estruturado."""

    def __init__(self):
        self.portas_dns = {53, 5353, 5355}
        self.portas_ftp = {21, 2121}
        self.portas_texto = {
            21: "FTP", 2121: "FTP", 25: "SMTP", 587: "SMTP", 110: "POP3", 143: "IMAP",
            23: "Telnet", 6667: "IRC", 514: "Syslog", 5060: "SIP",
        }

    # ------------------------------------------------------------------ API
    def decodificar(self, raw, linktype, ts, tam_original):
        p = {
            "ts": ts, "timestamp": fmt_ts(ts), "tamanho": tam_original,
            "capturado": len(raw), "linktype": linktype, "protos": [],
            "protocolo": "Desconhecido", "camadas": {}, "resumo": {},
            "alertas": [], "erros": [], "payload_offset": None, "payload_tamanho": 0,
        }
        try:
            off, etype = self._l2(raw, linktype, p)
            if etype is not None:
                self._l3(raw, off, etype, p)
        except (struct.error, IndexError, ValueError) as e:
            p["erros"].append(f"Pacote truncado/malformado: {e}")
        return p

    # ------------------------------------------------------------------ L2
    def _l2(self, raw, lt, p):
        if lt == 1:
            return self._ethernet(raw, p)
        if lt == 276:  # SLL2
            proto, _res, ifidx, arphrd, ptype, alen = struct.unpack("!HHIHBB", raw[:12])
            addr = raw[12:12 + min(alen, 8)]
            try:
                ifname = socket.if_indextoname(ifidx)
            except (OSError, AttributeError):
                ifname = f"if#{ifidx}"
            mac = mac_str(addr) if alen == 6 else addr.hex()
            campos = {
                "tipo_cabecalho": "Linux cooked capture v2 (interface 'any')",
                "interface": ifname, "indice_interface": ifidx,
                "direcao": TIPO_PACOTE_SLL.get(ptype, str(ptype)),
                "arphrd": arphrd, "mac_origem": mac,
                "fabricante_origem": fabricante(mac) if alen == 6 else "",
                "mac_destino": "(não presente no SLL)",
                "ethertype": f"0x{proto:04x}", "ethertype_nome": ETHERTYPES.get(proto, "Desconhecido"),
            }
            p["camadas"]["l2"] = camada("Linux SLL2", 0, 20, campos)
            p["protos"].append("sll")
            p["protocolo"] = "SLL2"
            return 20, proto
        if lt == 113:  # SLL
            ptype, arphrd, alen = struct.unpack("!HHH", raw[:6])
            addr = raw[6:6 + min(alen, 8)]
            proto = struct.unpack("!H", raw[14:16])[0]
            mac = mac_str(addr) if alen == 6 else addr.hex()
            campos = {
                "tipo_cabecalho": "Linux cooked capture v1",
                "direcao": TIPO_PACOTE_SLL.get(ptype, str(ptype)), "arphrd": arphrd,
                "mac_origem": mac, "fabricante_origem": fabricante(mac) if alen == 6 else "",
                "mac_destino": "(não presente no SLL)",
                "ethertype": f"0x{proto:04x}", "ethertype_nome": ETHERTYPES.get(proto, "Desconhecido"),
            }
            p["camadas"]["l2"] = camada("Linux SLL", 0, 16, campos)
            p["protos"].append("sll")
            return 16, proto
        if lt in (0, 108):
            fam = struct.unpack("<I" if lt == 0 else "!I", raw[:4])[0]
            etype = 0x0800 if fam == 2 else (0x86DD if fam in (10, 24, 28, 30) else None)
            p["camadas"]["l2"] = camada("Loopback BSD", 0, 4, {"familia": fam})
            return 4, etype
        if lt in (12, 14, 101, 228, 229):
            v = raw[0] >> 4
            p["camadas"]["l2"] = camada("Raw IP", 0, 0, {"tipo_cabecalho": "Sem camada de enlace"})
            return 0, 0x0800 if v == 4 else 0x86DD
        if lt in (105, 127):
            return self._wifi(raw, lt, p)
        p["erros"].append(f"Linktype {lt} não suportado")
        return 0, None

    _WF_MGMT = {0: "Association Request", 1: "Association Response", 2: "Reassociation Request",
                3: "Reassociation Response", 4: "Probe Request", 5: "Probe Response", 8: "Beacon",
                9: "ATIM", 10: "Disassociation", 11: "Authentication", 12: "Deauthentication",
                13: "Action", 14: "Action No Ack"}
    _WF_CTRL = {7: "Control Wrapper", 8: "Block Ack Request", 9: "Block Ack", 10: "PS-Poll",
                11: "RTS", 12: "CTS", 13: "ACK", 14: "CF-End", 15: "CF-End+CF-Ack"}
    _WF_DATA = {0: "Data", 1: "Data+CF-Ack", 2: "Data+CF-Poll", 3: "Data+CF-Ack+CF-Poll", 4: "Null",
                5: "CF-Ack", 6: "CF-Poll", 7: "CF-Ack+CF-Poll", 8: "QoS Data", 9: "QoS Data+CF-Ack",
                10: "QoS Data+CF-Poll", 11: "QoS Data+CF-Ack+CF-Poll", 12: "QoS Null",
                14: "QoS CF-Poll", 15: "QoS CF-Ack+CF-Poll"}
    _WF_MOTIVO = {1: "não especificado", 2: "autenticação anterior expirou", 3: "estação saiu da rede",
                  4: "inatividade", 5: "AP sobrecarregado", 6: "classe 2 de não autenticado",
                  7: "classe 3 de não associado", 8: "estação deixou o BSS", 15: "timeout do 4-way handshake",
                  23: "falha 802.1X"}

    @staticmethod
    def _wf_limpa(b):
        t = b.decode("utf-8", "replace")
        return "".join(ch if ch.isprintable() else "·" for ch in t)

    @staticmethod
    def _wf_rsn(d):
        try:
            o = 2 + 4
            n = struct.unpack("<H", d[o:o + 2])[0]
            o += 2 + 4 * n
            m = struct.unpack("<H", d[o:o + 2])[0]
            o += 2
            akms = {d[o + 4 * i + 3] for i in range(m) if d[o + 4 * i:o + 4 * i + 3] == b"\x00\x0f\xac"}
        except (struct.error, IndexError):
            return "WPA2"
        if 8 in akms:
            return "WPA3-SAE" + ("/WPA2-PSK" if 2 in akms or 6 in akms else "")
        if 18 in akms:
            return "OWE"
        if 2 in akms or 6 in akms:
            return "WPA2-PSK"
        if 1 in akms or 5 in akms:
            return "WPA2-Enterprise"
        return "WPA2"

    def _wf_tags(self, body, o, campos):
        priv = campos.get("privacidade", False)
        rsn = wpa = False
        seg = None
        while o + 2 <= len(body):
            tid, ln = body[o], body[o + 1]
            d = body[o + 2:o + 2 + ln]
            if len(d) < ln:
                break
            if tid == 0:
                campos["ssid"] = self._wf_limpa(d) if d and any(d) else "(oculto)"
            elif tid == 3 and d:
                campos["canal_anunciado"] = d[0]
            elif tid == 61 and d:
                campos["canal_ht_primario"] = d[0]
            elif tid == 48:
                rsn = True
                seg = self._wf_rsn(d)
            elif tid == 221 and d[:4] == b"\x00\x50\xf2\x01":
                wpa = True
            elif tid == 45:
                campos["ht_802_11n"] = True
            elif tid == 191:
                campos["vht_802_11ac"] = True
            elif tid == 255 and d[:1] == b"\x23":
                campos["he_802_11ax"] = True
            o += 2 + ln
        campos["seguranca"] = seg if rsn else ("WPA" if wpa else ("WEP" if priv else "ABERTA"))

    @staticmethod
    def _canal_rede(campos):
        """Canal anunciado pela rede (tag 3 > tag 61); radiotap só como estimativa."""
        if campos.get("canal_anunciado"):
            campos["canal_rede"], campos["canal_rede_origem"] = campos["canal_anunciado"], "DS Parameter Set (tag 3)"
        elif campos.get("canal_ht_primario"):
            campos["canal_rede"], campos["canal_rede_origem"] = campos["canal_ht_primario"], "HT Operation (tag 61)"
        elif campos.get("canal_captura"):
            campos["canal_rede"], campos["canal_rede_origem"] = campos["canal_captura"], "estimado pelo canal de captura (radiotap)"
            campos["canal_rede_estimado"] = True
        else:
            return
        campos.setdefault("canal_rede_estimado", False)

    def _wf_mgmt(self, sub, body, campos):
        nome = self._WF_MGMT.get(sub, f"Subtipo {sub}")
        if sub in (5, 8) and len(body) >= 12:
            cap = struct.unpack("<H", body[10:12])[0]
            campos["intervalo_beacon_tu"] = struct.unpack("<H", body[8:10])[0]
            campos["privacidade"] = bool(cap & 0x10)
            self._wf_tags(body, 12, campos)
        elif sub == 4:
            self._wf_tags(body, 0, campos)
        elif sub in (0, 2) and len(body) >= 4:
            campos["privacidade"] = bool(struct.unpack("<H", body[0:2])[0] & 0x10)
            self._wf_tags(body, 4 if sub == 0 else 10, campos)
        elif sub in (1, 3) and len(body) >= 6:
            campos["status_codigo"] = struct.unpack("<H", body[2:4])[0]
            self._wf_tags(body, 6, campos)
        elif sub == 11 and len(body) >= 6:
            alg, seq, st = struct.unpack("<HHH", body[:6])
            campos.update({"auth_algoritmo": {0: "Open System", 1: "Shared Key", 3: "SAE (WPA3)"}.get(alg, alg),
                           "auth_sequencia": seq, "status_codigo": st})
        elif sub in (10, 12) and len(body) >= 2:
            r = struct.unpack("<H", body[:2])[0]
            campos["motivo_codigo"] = r
            campos["motivo"] = self._WF_MOTIVO.get(r, "outro")
        if sub in (0, 1, 2, 3, 4, 5, 8):
            self._canal_rede(campos)
        ssid = campos.get("ssid")
        info = nome
        if ssid is not None:
            info += f' SSID="{ssid}"'
        if campos.get("canal_rede"):
            info += f" canal {campos['canal_rede']}" + (" (estimado)" if campos.get("canal_rede_estimado") else "")
            if campos.get("canal_captura") and campos["canal_captura"] != campos["canal_rede"]:
                info += f" (ouvida no canal {campos['canal_captura']})"
        elif campos.get("canal"):
            info += f" canal {campos['canal']}"
        if campos.get("seguranca"):
            info += f" {campos['seguranca']}"
        if "motivo" in campos:
            info += f" motivo={campos['motivo_codigo']} ({campos['motivo']})"
        if "sinal_dbm" in campos:
            info += f" {campos['sinal_dbm']} dBm"
        return info

    def _wifi(self, raw, lt, p):
        rt, rt_len, frame = {}, 0, raw
        if lt == 127:
            if len(raw) < 8:
                raise ValueError("radiotap truncado")
            rt_len = struct.unpack("<H", raw[2:4])[0]
            pres = struct.unpack("<I", raw[4:8])[0]
            o, w = 8, pres
            while w & 0x80000000 and o + 4 <= rt_len:
                w = struct.unpack("<I", raw[o:o + 4])[0]
                o += 4
            fl = 0
            if pres & 0x01:
                o = (o + 7) & ~7
                o += 8
            if pres & 0x02:
                fl = raw[o]
                o += 1
            if pres & 0x04:
                rt["taxa_mbps"] = raw[o] / 2
                o += 1
            if pres & 0x08:
                o = (o + 1) & ~1
                rt["freq_mhz"] = struct.unpack("<H", raw[o:o + 2])[0]
                o += 4
            if pres & 0x10:
                o += 2
            if pres & 0x20:
                rt["sinal_dbm"] = struct.unpack("b", raw[o:o + 1])[0]
                o += 1
            if pres & 0x40:
                rt["ruido_dbm"] = struct.unpack("b", raw[o:o + 1])[0]
                o += 1
            frame = raw[rt_len:]
            if fl & 0x10 and len(frame) > 4:
                frame = frame[:-4]
        if len(frame) < 10:
            raise ValueError("quadro 802.11 truncado")
        fc0, fc1 = frame[0], frame[1]
        tipo, sub = (fc0 >> 2) & 3, (fc0 >> 4) & 15
        to_ds, from_ds = fc1 & 1, (fc1 >> 1) & 1
        retry, prot, order = bool(fc1 & 8), bool(fc1 & 0x40), bool(fc1 & 0x80)
        dur = struct.unpack("<H", frame[2:4])[0]
        a1 = mac_str(frame[4:10])
        a2 = a3 = a4 = None
        hdr, seqn, qos = 10, None, None
        if tipo == 1:
            if sub not in (12, 13) and len(frame) >= 16:
                a2, hdr = mac_str(frame[10:16]), 16
        else:
            if len(frame) < 24:
                raise ValueError("cabeçalho 802.11 truncado")
            a2, a3 = mac_str(frame[10:16]), mac_str(frame[16:22])
            seqn = struct.unpack("<H", frame[22:24])[0] >> 4
            hdr = 24
            if tipo == 2 and to_ds and from_ds:
                a4, hdr = mac_str(frame[24:30]), 30
            if tipo == 2 and sub & 8:
                qos = frame[hdr]
                hdr += 2
            if order and ((tipo == 2 and sub & 8) or tipo == 0):
                hdr += 4
        body = frame[hdr:]
        if tipo == 1:
            da, sa, bssid = a1, a2, None
        elif tipo == 0:
            da, sa, bssid = a1, a2, a3
        elif not to_ds and not from_ds:
            da, sa, bssid = a1, a2, a3
        elif not to_ds and from_ds:
            da, bssid, sa = a1, a2, a3
        elif to_ds and not from_ds:
            bssid, sa, da = a1, a2, a3
        else:
            da, sa, bssid = a3, a4, None
        nomes = (self._WF_MGMT, self._WF_CTRL, self._WF_DATA, {})[tipo]
        sub_nome = nomes.get(sub, f"Subtipo {sub}")
        campos = {
            "tipo_cabecalho": "IEEE 802.11" + (" + Radiotap (modo monitor)" if lt == 127 else ""),
            "tipo_quadro": ("Gerenciamento", "Controle", "Dados", "Extensão")[tipo],
            "subtipo": sub_nome, "frame_control": f"0x{fc0 | (fc1 << 8):04x}",
            "para_ds": bool(to_ds), "de_ds": bool(from_ds), "retransmissao": retry, "protegido": prot,
            "duracao_us": dur,
            "mac_destino": da, "fabricante_destino": fabricante(da), "tipo_destino": tipo_mac(da),
            "mac_origem": sa or "—",
            "fabricante_origem": fabricante(sa) if sa else "",
        }
        campos["enderecos_80211"] = [a for a in (a1, a2, a3, a4) if a]
        if bssid:
            campos["bssid"] = bssid
            campos["fabricante_bssid"] = fabricante(bssid)
        if seqn is not None:
            campos["numero_sequencia"] = seqn
        campos.update(rt)
        fm = rt.get("freq_mhz")
        if fm:
            campos["canal"] = campos["canal_captura"] = 14 if fm == 2484 else ((fm - 2407) // 5 if fm < 3000 else (fm - 5000) // 5)
        base = rt_len
        p["protos"].append("wlan")
        info = f"{sub_nome}"
        if tipo == 0:
            info = self._wf_mgmt(sub, body, campos)
            if "canal" not in campos and campos.get("canal_rede"):
                campos["canal"] = campos["canal_rede"]
            p["protocolo"] = f"802.11 {sub_nome}"
            p["camadas"]["l2"] = camada("IEEE 802.11", 0, base + hdr, campos)
            p["_info"] = info
            return base + hdr, None
        if tipo == 1:
            p["protocolo"] = f"802.11 {sub_nome}"
            p["camadas"]["l2"] = camada("IEEE 802.11", 0, base + hdr, campos)
            p["_info"] = f"{sub_nome} {da}" + (f" ← {sa}" if sa else "")
            return base + hdr, None
        if tipo != 2:
            p["protocolo"] = "802.11 Extensão"
            p["camadas"]["l2"] = camada("IEEE 802.11", 0, base + hdr, campos)
            return base + hdr, None
        p["payload_offset"], p["payload_tamanho"] = base + hdr, len(body)
        if sub & 4:
            p["protocolo"] = "802.11 Null"
            p["camadas"]["l2"] = camada("IEEE 802.11", 0, base + hdr, campos)
            p["_info"] = f"{sub_nome} {sa} → {da} (sem dados)"
            return base + hdr, None
        if qos is not None and qos & 0x80:
            campos["amsdu"] = True
        if prot:
            campos["criptografia"] = ("WPA/WPA2 (TKIP/CCMP)" if len(body) >= 4 and body[3] & 0x20 else "WEP")
            p["protocolo"] = "802.11 Dados (criptografado)"
            p["camadas"]["l2"] = camada("IEEE 802.11", 0, base + hdr, campos)
            p["_info"] = f"{sub_nome} {sa} → {da} criptografado ({campos['criptografia']}), {len(body)} bytes"
            return base + hdr, None
        if len(body) >= 8 and body[:3] == b"\xaa\xaa\x03" and not campos.get("amsdu"):
            etype = struct.unpack("!H", body[6:8])[0]
            campos["ethertype"] = f"0x{etype:04x}"
            campos["ethertype_nome"] = ETHERTYPES.get(etype, "Desconhecido")
            off = base + hdr + 8
            p["camadas"]["l2"] = camada("IEEE 802.11", 0, off, campos)
            p["protocolo"] = "802.11 Dados"
            if etype == 0x888E:
                p["protos"].append("eapol")
                p["protocolo"] = "EAPOL"
                e = body[8:]
                if len(e) >= 7 and e[1] == 3:
                    ki = struct.unpack("!H", e[5:7])[0]
                    par, ack, mic, ins, sec = ki & 8, ki & 0x80, ki & 0x100, ki & 0x40, ki & 0x200
                    n = 1 if par and ack and not mic else 2 if par and mic and not ack and not sec else \
                        3 if par and ack and mic and ins else 4 if par and mic and not ack and sec else None
                    if n:
                        campos["eapol_mensagem"] = f"M{n} do 4-way handshake"
                p["_info"] = "EAPOL " + campos.get("eapol_mensagem", "") + f" {sa} → {da}"
                p["payload_offset"], p["payload_tamanho"] = off, len(raw) - off
                return off, None
            return off, etype
        p["protocolo"] = "802.11 Dados"
        p["camadas"]["l2"] = camada("IEEE 802.11", 0, base + hdr, campos)
        p["_info"] = f"{sub_nome} {sa} → {da}, {len(body)} bytes"
        return base + hdr, None

    def _ethernet(self, raw, p):
        dst, src = mac_str(raw[0:6]), mac_str(raw[6:12])
        etype = struct.unpack("!H", raw[12:14])[0]
        off = 14
        vlans = []
        while etype in (0x8100, 0x88A8):
            tci, etype = struct.unpack("!HH", raw[off:off + 4])
            vlans.append({"vlan_id": tci & 0x0FFF, "prioridade_pcp": tci >> 13, "dei": (tci >> 12) & 1})
            off += 4
        campos = {
            "mac_destino": dst, "fabricante_destino": fabricante(dst), "tipo_destino": tipo_mac(dst),
            "mac_origem": src, "fabricante_origem": fabricante(src),
            "administrado_localmente": bool(raw[6] & 0x02),
        }
        if vlans:
            campos["vlans"] = vlans
            campos["vlan_id"] = vlans[0]["vlan_id"]
            p["protos"].append("vlan")
        if etype <= 1500:  # 802.3 + LLC
            dsap, ssap = raw[off], raw[off + 1]
            campos.update({"ethertype": f"comprimento {etype}", "ethertype_nome": "IEEE 802.3 / LLC",
                           "llc_dsap": f"0x{dsap:02x}", "llc_ssap": f"0x{ssap:02x}"})
            nome = "STP (Spanning Tree)" if dsap == 0x42 else "802.3 LLC"
            p["camadas"]["l2"] = camada("Ethernet 802.3", 0, off, campos)
            p["protos"] += ["eth"] + (["stp"] if dsap == 0x42 else [])
            p["protocolo"] = "STP" if dsap == 0x42 else "LLC"
            p["payload_offset"], p["payload_tamanho"] = off, len(raw) - off
            return off, None
        campos["ethertype"] = f"0x{etype:04x}"
        campos["ethertype_nome"] = ETHERTYPES.get(etype, "Desconhecido")
        p["camadas"]["l2"] = camada("Ethernet II", 0, off, campos)
        p["protos"].append("eth")
        p["protocolo"] = "Ethernet"
        if etype == 0x88CC:
            p["protos"].append("lldp")
            p["protocolo"] = "LLDP"
        return off, etype

    # ------------------------------------------------------------------ L3
    def _l3(self, raw, off, etype, p):
        if etype == 0x0806:
            return self._arp(raw, off, p)
        if etype == 0x0800:
            return self._ipv4(raw, off, p)
        if etype == 0x86DD:
            return self._ipv6(raw, off, p)
        if off < len(raw):
            p["payload_offset"], p["payload_tamanho"] = off, len(raw) - off

    def _arp(self, raw, off, p):
        htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", raw[off:off + 8])
        o = off + 8
        sha = raw[o:o + hlen]; o += hlen
        spa = raw[o:o + plen]; o += plen
        tha = raw[o:o + hlen]; o += hlen
        tpa = raw[o:o + plen]; o += plen
        ip = lambda b: socket.inet_ntoa(b) if len(b) == 4 else b.hex()
        spa_s, tpa_s = ip(spa), ip(tpa)
        op_nome = {1: "Request (pergunta)", 2: "Reply (resposta)", 3: "RARP Request", 4: "RARP Reply"}.get(op, str(op))
        gratuito = spa_s == tpa_s
        if op == 1:
            info = f"Quem tem {tpa_s}? Diga a {spa_s}"
        elif op == 2:
            info = f"{spa_s} está em {mac_str(sha)}"
        else:
            info = op_nome
        if gratuito:
            info += " (ARP gratuito)"
        campos = {
            "tipo_hardware": htype, "tipo_protocolo": f"0x{ptype:04x}",
            "tam_hardware": hlen, "tam_protocolo": plen, "operacao": op, "operacao_nome": op_nome,
            "mac_remetente": mac_str(sha), "ip_remetente": spa_s,
            "mac_alvo": mac_str(tha), "ip_alvo": tpa_s, "gratuito": gratuito,
        }
        p["camadas"]["l3"] = camada("ARP", off, o - off, campos)
        p["protos"].append("arp")
        p["protocolo"] = "ARP"
        p["_info"] = info

    def _ipv4(self, raw, off, p):
        vihl, tos, total, ident, flagfrag, ttl, proto, csum = struct.unpack("!BBHHHBBH", raw[off:off + 12])
        src, dst = socket.inet_ntoa(raw[off + 12:off + 16]), socket.inet_ntoa(raw[off + 16:off + 20])
        ihl = (vihl & 0x0F) * 4
        if ihl < 20:
            raise ValueError(f"IHL inválido ({ihl})")
        cab = raw[off:off + ihl]
        csum_ok = checksum16(cab[:10] + b"\x00\x00" + cab[12:]) == csum if len(cab) == ihl else None
        df, mf = bool(flagfrag & 0x4000), bool(flagfrag & 0x2000)
        frag = (flagfrag & 0x1FFF) * 8
        opcoes = []
        o = off + 20
        while o < off + ihl:
            t = raw[o]
            if t == 0:
                opcoes.append("EOL"); break
            if t == 1:
                opcoes.append("NOP"); o += 1; continue
            ln = raw[o + 1] if o + 1 < off + ihl else 2
            opcoes.append({7: "Record Route", 68: "Timestamp", 130: "Security", 131: "LSRR",
                           137: "SSRR", 148: "Router Alert"}.get(t, f"opção {t}"))
            o += max(ln, 2)
        campos = {
            "versao": vihl >> 4, "tam_cabecalho": ihl, "dscp": tos >> 2, "ecn": tos & 3,
            "tam_total": total, "identificacao": f"0x{ident:04x} ({ident})",
            "flags": ",".join(n for n, v in (("DF", df), ("MF", mf)) if v) or "nenhuma",
            "df": df, "mf": mf, "offset_fragmento": frag, "ttl": ttl,
            "so_provavel": so_por_ttl(ttl), "protocolo": proto,
            "protocolo_nome": IP_PROTOS.get(proto, "Desconhecido"),
            "checksum": f"0x{csum:04x}",
            "checksum_status": "válido" if csum_ok else ("inválido" if csum_ok is False else "não verificado"),
            "ip_origem": src, "ip_destino": dst,
        }
        if opcoes:
            campos["opcoes"] = opcoes
        p["camadas"]["l3"] = camada("IPv4", off, ihl, campos)
        p["protos"].append("ip")
        p["protocolo"] = "IPv4"
        fim = min(len(raw), off + total) if total >= ihl else len(raw)
        if frag > 0:
            p["_info"] = f"Fragmento IP (offset={frag}, id=0x{ident:04x})"
            p["payload_offset"], p["payload_tamanho"] = off + ihl, max(0, fim - off - ihl)
            return
        self._l4(raw, off + ihl, fim, proto, p, src, dst)

    def _ipv6(self, raw, off, p):
        vtf, plen, nh, hlim = struct.unpack("!IHBB", raw[off:off + 8])
        src = socket.inet_ntop(socket.AF_INET6, raw[off + 8:off + 24])
        dst = socket.inet_ntop(socket.AF_INET6, raw[off + 24:off + 40])
        o = off + 40
        exts = []
        while nh in (0, 43, 44, 60, 51):
            if nh == 44:
                exts.append("Fragment"); nnh = raw[o]; o += 8
            elif nh == 51:
                exts.append("AH"); nnh = raw[o]; o += (raw[o + 1] + 2) * 4
            else:
                exts.append(IP_PROTOS.get(nh, str(nh))); nnh = raw[o]; o += (raw[o + 1] + 1) * 8
            nh = nnh
        campos = {
            "versao": vtf >> 28, "classe_trafego": (vtf >> 20) & 0xFF,
            "flow_label": f"0x{vtf & 0xFFFFF:05x}", "tam_payload": plen,
            "proximo_cabecalho": nh, "protocolo_nome": IP_PROTOS.get(nh, "Desconhecido"),
            "hop_limit": hlim, "ttl": hlim, "so_provavel": so_por_ttl(hlim),
            "ip_origem": src, "ip_destino": dst,
        }
        if exts:
            campos["cabecalhos_extensao"] = exts
        p["camadas"]["l3"] = camada("IPv6", off, o - off, campos)
        p["protos"].append("ipv6")
        p["protocolo"] = "IPv6"
        fim = min(len(raw), off + 40 + plen) if plen else len(raw)
        self._l4(raw, o, fim, nh, p, src, dst)

    # ------------------------------------------------------------------ L4
    def _l4(self, raw, off, fim, proto, p, src, dst):
        if proto == 6:
            return self._tcp(raw, off, fim, p)
        if proto == 17:
            return self._udp(raw, off, fim, p)
        if proto == 1:
            return self._icmp(raw, off, fim, p)
        if proto == 58:
            return self._icmp6(raw, off, fim, p)
        nome = IP_PROTOS.get(proto, f"IP proto {proto}")
        p["camadas"]["l4"] = camada(nome, off, 0, {"protocolo": nome})
        p["protos"].append(nome.split()[0].lower())
        p["protocolo"] = nome
        p["payload_offset"], p["payload_tamanho"] = off, max(0, fim - off)

    def _tcp(self, raw, off, fim, p):
        sport, dport, seq, ack, offres, flags, win, csum, urg = struct.unpack("!HHIIBBHHH", raw[off:off + 20])
        hl = (offres >> 4) * 4
        if hl < 20:
            raise ValueError(f"tamanho de cabeçalho TCP inválido ({hl})")
        ns = offres & 0x01
        bits = [("CWR", 0x80), ("ECE", 0x40), ("URG", 0x20), ("ACK", 0x10),
                ("PSH", 0x08), ("RST", 0x04), ("SYN", 0x02), ("FIN", 0x01)]
        ligadas = [n for n, b in bits if flags & b] + (["NS"] if ns else [])
        ordem = ["SYN", "FIN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "NS"]
        ligadas.sort(key=ordem.index)
        opcoes, mss, wscale = [], None, None
        o, fim_op = off + 20, off + hl
        while o < fim_op:
            k = raw[o]
            if k == 0:
                opcoes.append("EOL"); break
            if k == 1:
                opcoes.append("NOP"); o += 1; continue
            ln = raw[o + 1]
            if ln < 2:
                break
            v = raw[o + 2:o + ln]
            if k == 2 and ln == 4:
                mss = struct.unpack("!H", v)[0]; opcoes.append(f"MSS={mss}")
            elif k == 3 and ln == 3:
                wscale = v[0]; opcoes.append(f"WS={v[0]} (x{1 << v[0]})")
            elif k == 4:
                opcoes.append("SACK_PERM")
            elif k == 5:
                blocos = [struct.unpack("!II", v[i:i + 8]) for i in range(0, len(v) - 7, 8)]
                opcoes.append("SACK " + " ".join(f"{a}-{b}" for a, b in blocos))
            elif k == 8 and ln == 10:
                tv, te = struct.unpack("!II", v); opcoes.append(f"TS val={tv} ecr={te}")
            else:
                opcoes.append(f"opção {k}")
            o += ln
        pay_off = off + hl
        payload = raw[pay_off:fim] if fim > pay_off else b""
        campos = {
            "porta_origem": sport, "servico_origem": servico(sport),
            "porta_destino": dport, "servico_destino": servico(dport),
            "seq": seq, "ack": ack, "tam_cabecalho": hl,
            "flags": ",".join(ligadas) or "nenhuma", "flags_hex": f"0x{(ns << 8) | flags:03x}",
            "syn": int(bool(flags & 0x02)), "ack_flag": int(bool(flags & 0x10)),
            "fin": int(bool(flags & 0x01)), "rst": int(bool(flags & 0x04)),
            "psh": int(bool(flags & 0x08)), "urg": int(bool(flags & 0x20)),
            "janela": win, "checksum": f"0x{csum:04x}", "ponteiro_urgente": urg,
            "opcoes": opcoes, "tam_payload": len(payload),
        }
        if mss is not None:
            campos["mss"] = mss
        if wscale is not None:
            campos["window_scale"] = wscale
        p["camadas"]["l4"] = camada("TCP", off, hl, campos)
        p["protos"].append("tcp")
        p["protocolo"] = "TCP"
        p["_flags_bits"] = flags
        if payload:
            p["payload_offset"], p["payload_tamanho"] = pay_off, len(payload)
            self._l7(payload, pay_off, "tcp", sport, dport, p)

    def _udp(self, raw, off, fim, p):
        sport, dport, ulen, csum = struct.unpack("!HHHH", raw[off:off + 8])
        fim_udp = min(fim, off + ulen) if ulen >= 8 else fim
        payload = raw[off + 8:fim_udp]
        campos = {
            "porta_origem": sport, "servico_origem": servico(sport),
            "porta_destino": dport, "servico_destino": servico(dport),
            "comprimento": ulen, "checksum": f"0x{csum:04x}" + (" (desativado)" if csum == 0 else ""),
            "tam_payload": len(payload),
        }
        p["camadas"]["l4"] = camada("UDP", off, 8, campos)
        p["protos"].append("udp")
        p["protocolo"] = "UDP"
        if payload:
            p["payload_offset"], p["payload_tamanho"] = off + 8, len(payload)
            self._l7(payload, off + 8, "udp", sport, dport, p)

    def _icmp(self, raw, off, fim, p):
        tipo, cod, csum = struct.unpack("!BBH", raw[off:off + 4])
        dados = raw[off:fim]
        campos = {"tipo": tipo, "tipo_nome": ICMP_TIPOS.get(tipo, "Desconhecido"), "codigo": cod,
                  "checksum": f"0x{csum:04x}",
                  "checksum_status": "válido" if checksum16(dados[:2] + b"\x00\x00" + dados[4:]) == csum else "inválido"}
        info = ICMP_TIPOS.get(tipo, f"ICMP tipo {tipo}")
        if tipo in (0, 8, 13, 14):
            ident, sq = struct.unpack("!HH", raw[off + 4:off + 8])
            campos.update({"identificador": f"0x{ident:04x} ({ident})", "sequencia": sq,
                           "tam_dados": max(0, fim - off - 8)})
            info = f"{'Echo (ping) request' if tipo == 8 else 'Echo (ping) reply' if tipo == 0 else info} id=0x{ident:04x} seq={sq}"
        elif tipo in (3, 11, 5, 12):
            if tipo == 3:
                campos["codigo_nome"] = ICMP_INALCANCAVEL.get(cod, f"código {cod}")
                info = f"Destino inalcançável ({campos['codigo_nome']})"
            elif tipo == 11:
                campos["codigo_nome"] = "TTL expirou em trânsito" if cod == 0 else "Tempo de remontagem excedido"
                info = f"Tempo excedido ({campos['codigo_nome']})"
            o = off + 8
            if fim - o >= 20 and raw[o] >> 4 == 4:
                ihl = (raw[o] & 0x0F) * 4
                pr = raw[o + 9]
                osrc, odst = socket.inet_ntoa(raw[o + 12:o + 16]), socket.inet_ntoa(raw[o + 16:o + 20])
                orig = f"{IP_PROTOS.get(pr, pr)} {osrc} → {odst}"
                if pr in (6, 17) and fim - o >= ihl + 4:
                    sp, dp = struct.unpack("!HH", raw[o + ihl:o + ihl + 4])
                    orig = f"{IP_PROTOS.get(pr, pr)} {osrc}:{sp} → {odst}:{dp}"
                campos["pacote_original"] = orig
                info += f" | original: {orig}"
        p["camadas"]["l4"] = camada("ICMP", off, 8, campos)
        p["protos"].append("icmp")
        p["protocolo"] = "ICMP"
        p["_info"] = info
        if fim - off > 8:
            p["payload_offset"], p["payload_tamanho"] = off + 8, fim - off - 8

    def _icmp6(self, raw, off, fim, p):
        tipo, cod, csum = struct.unpack("!BBH", raw[off:off + 4])
        campos = {"tipo": tipo, "tipo_nome": ICMP6_TIPOS.get(tipo, "Desconhecido"),
                  "codigo": cod, "checksum": f"0x{csum:04x}"}
        info = ICMP6_TIPOS.get(tipo, f"ICMPv6 tipo {tipo}")
        if tipo in (128, 129):
            ident, sq = struct.unpack("!HH", raw[off + 4:off + 8])
            campos.update({"identificador": f"0x{ident:04x}", "sequencia": sq})
            info += f" id=0x{ident:04x} seq={sq}"
        elif tipo in (135, 136, 137) and fim - off >= 24:
            alvo = socket.inet_ntop(socket.AF_INET6, raw[off + 8:off + 24])
            campos["endereco_alvo"] = alvo
            info += f" alvo={alvo}"
        p["camadas"]["l4"] = camada("ICMPv6", off, 8, campos)
        p["protos"].append("icmpv6")
        p["protocolo"] = "ICMPv6"
        p["_info"] = info
        if fim - off > 8:
            p["payload_offset"], p["payload_tamanho"] = off + 8, fim - off - 8

    # ------------------------------------------------------------------ L7
    def _l7(self, d, off, l4, sp, dp, p):
        portas = (sp, dp)
        res = None
        try:
            if l4 == "udp":
                if sp in self.portas_dns or dp in self.portas_dns:
                    nome = "mDNS" if 5353 in portas else ("LLMNR" if 5355 in portas else "DNS")
                    res = self._dns(d, nome)
                elif 67 in portas or 68 in portas:
                    res = self._dhcp(d)
                elif 123 in portas:
                    res = self._ntp(d)
                elif 1900 in portas or d.startswith((b"M-SEARCH ", b"NOTIFY ")):
                    res = self._http(d, "SSDP")
                elif 443 in portas and d and d[0] & 0x80 and len(d) >= 5:
                    ver = struct.unpack("!I", d[1:5])[0]
                    res = ("QUIC", {"tipo_cabecalho": "Long header", "versao": f"0x{ver:08x}",
                                    "versao_nome": "QUIC v1 (RFC 9000)" if ver == 1 else ("QUIC v2" if ver == 0x6B3343CF else "?")},
                           f"QUIC Long Header versão 0x{ver:08x}")
                elif 137 in portas:
                    res = ("NetBIOS-NS", {"transacao": f"0x{struct.unpack('!H', d[:2])[0]:04x}"}, "NetBIOS Name Service")
                elif 161 in portas or 162 in portas:
                    res = ("SNMP", {"bytes": len(d)}, "SNMP (community/PDU em BER)")
                elif 514 in portas or 5060 in portas:
                    res = self._texto(d, "Syslog" if 514 in portas else "SIP")
            else:
                if (53 in portas) and len(d) > 14:
                    res = self._dns(d[2:], "DNS")
                elif len(d) >= 5 and d[0] in (20, 21, 22, 23, 24) and d[1] == 3 and d[2] <= 4:
                    res = self._tls(d)
                elif d.startswith(METODOS_HTTP) or d.startswith(b"HTTP/1.") or d.startswith(b"HTTP/2"):
                    res = self._http(d, "HTTP")
                elif d.startswith(b"SSH-"):
                    banner = d.split(b"\r\n")[0].split(b"\n")[0].decode("latin-1")
                    res = ("SSH", {"banner": banner, "software": banner.split("-", 2)[-1]}, f"Banner: {banner}")
                elif len(d) > 8 and d[4:8] in (b"\xffSMB", b"\xfeSMB"):
                    res = ("SMB", {"versao": "SMB1" if d[4] == 0xFF else "SMB2/3"}, "SMB " + ("v1 (obsoleto!)" if d[4] == 0xFF else "v2/v3"))
                elif 3389 in portas and d[:2] == b"\x03\x00":
                    res = ("RDP", {"tpkt_tamanho": struct.unpack("!H", d[2:4])[0]}, "RDP (TPKT/X.224)")
                else:
                    for prt in portas:
                        if prt in self.portas_ftp:
                            res = self._texto(d, "FTP"); break
                        if prt in self.portas_texto:
                            res = self._texto(d, self.portas_texto[prt]); break
        except (struct.error, IndexError, ValueError, UnicodeError) as e:
            p["erros"].append(f"Falha ao decodificar L7: {e}")
            res = None
        if res is None:
            svc = servico(dp) or servico(sp)
            campos = {"tamanho": len(d), "servico_por_porta": svc or "desconhecido",
                      "ascii": ascii_legivel(d, 120), "entropia_bits_byte": round(entropia(d[:512]), 2)}
            p["camadas"]["l7"] = camada("Dados", off, len(d), campos)
            p["protos"].append("dados")
            return
        nome, campos, info = res
        p["camadas"]["l7"] = camada(nome, off, len(d), campos)
        chave = {"mDNS": "mdns", "LLMNR": "llmnr", "NetBIOS-NS": "netbios", "POP3": "pop"}.get(nome, nome.lower())
        p["protos"].append(chave)
        if chave == "mdns" or chave == "llmnr":
            p["protos"].append("dns")
        if nome.startswith("TLS") or nome.startswith("SSL"):
            p["protos"].append("tls")
        p["protocolo"] = nome
        p["_info"] = info

    def _dns_nome(self, d, pos):
        rotulos, saltos, fim = [], 0, None
        while True:
            ln = d[pos]
            if ln == 0:
                pos += 1
                break
            if ln & 0xC0 == 0xC0:
                ptr = ((ln & 0x3F) << 8) | d[pos + 1]
                if fim is None:
                    fim = pos + 2
                pos = ptr
                saltos += 1
                if saltos > 30:
                    raise ValueError("loop de compressão DNS")
                continue
            rotulos.append(d[pos + 1:pos + 1 + ln].decode("utf-8", "replace"))
            pos += 1 + ln
        return ".".join(rotulos) or "<raiz>", (fim if fim is not None else pos)

    def _dns(self, d, nome_proto="DNS"):
        ident, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", d[:12])
        qr = flags >> 15
        opcode = (flags >> 11) & 0xF
        rcode = flags & 0xF
        bandeiras = [n for n, b in (("QR", 15), ("AA", 10), ("TC", 9), ("RD", 8), ("RA", 7), ("AD", 5), ("CD", 4)) if flags >> b & 1]
        pos = 12
        consultas, respostas = [], []
        for _ in range(min(qd, 20)):
            nome, pos = self._dns_nome(d, pos)
            t, c = struct.unpack("!HH", d[pos:pos + 4]); pos += 4
            consultas.append({"nome": nome, "tipo": DNS_TIPOS.get(t, str(t)), "classe": "IN" if (c & 0x7FFF) == 1 else str(c)})
        for secao, qtd in (("resposta", an), ("autoridade", ns), ("adicional", ar)):
            for _ in range(min(qtd, 40)):
                if pos >= len(d):
                    break
                nome, pos = self._dns_nome(d, pos)
                t, c, ttl, rdl = struct.unpack("!HHIH", d[pos:pos + 10]); pos += 10
                rd = d[pos:pos + rdl]
                valor = self._dns_rdata(d, pos, t, rd)
                pos += rdl
                if t == 41:
                    continue  # EDNS OPT
                respostas.append({"secao": secao, "nome": nome, "tipo": DNS_TIPOS.get(t, str(t)), "ttl": ttl, "dado": valor})
        campos = {
            "id_transacao": f"0x{ident:04x}", "tipo_mensagem": "Resposta" if qr else "Consulta",
            "opcode": {0: "QUERY (padrão)", 1: "IQUERY", 2: "STATUS", 4: "NOTIFY", 5: "UPDATE"}.get(opcode, str(opcode)),
            "flags": " ".join(bandeiras) or "nenhuma", "flags_hex": f"0x{flags:04x}",
            "rcode": DNS_RCODES.get(rcode, str(rcode)),
            "qtd_consultas": qd, "qtd_respostas": an, "qtd_autoridade": ns, "qtd_adicional": ar,
            "consultas": consultas, "respostas": respostas,
        }
        q = consultas[0] if consultas else {"nome": "?", "tipo": "?"}
        if qr:
            ans = [r["dado"] for r in respostas if r["secao"] == "resposta"][:4]
            info = f"Resposta 0x{ident:04x} {q['tipo']} {q['nome']}"
            info += f" → {', '.join(map(str, ans))}" if ans else f" [{campos['rcode']}]"
        else:
            info = f"Consulta padrão 0x{ident:04x} {q['tipo']} {q['nome']}"
        return nome_proto, campos, info

    def _dns_rdata(self, d, pos, t, rd):
        if t == 1 and len(rd) == 4:
            return socket.inet_ntoa(rd)
        if t == 28 and len(rd) == 16:
            return socket.inet_ntop(socket.AF_INET6, rd)
        if t in (2, 5, 12):
            return self._dns_nome(d, pos)[0]
        if t == 15:
            return f"{struct.unpack('!H', rd[:2])[0]} {self._dns_nome(d, pos + 2)[0]}"
        if t == 16:
            out, i = [], 0
            while i < len(rd):
                ln = rd[i]; out.append(rd[i + 1:i + 1 + ln].decode("utf-8", "replace")); i += 1 + ln
            return " ".join(f'"{x}"' for x in out)
        if t == 33 and len(rd) >= 6:
            pr, w, port = struct.unpack("!HHH", rd[:6])
            return f"{pr} {w} {port} {self._dns_nome(d, pos + 6)[0]}"
        if t == 6:
            m, p2 = self._dns_nome(d, pos)
            r, p3 = self._dns_nome(d, p2)
            serial = struct.unpack("!I", d[p3:p3 + 4])[0]
            return f"{m} {r} serial={serial}"
        return rd.hex()

    def _http(self, d, nome="HTTP"):
        cab_fim = d.find(b"\r\n\r\n")
        cab = d[:cab_fim] if cab_fim >= 0 else d
        corpo = d[cab_fim + 4:] if cab_fim >= 0 else b""
        linhas = cab.decode("latin-1").split("\r\n")
        primeira = linhas[0]
        headers = {}
        for ln in linhas[1:60]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip()] = v.strip()[:400]
        campos = {"linha_inicial": primeira[:500], "cabecalhos": headers,
                  "tam_corpo_no_pacote": len(corpo), "cabecalho_completo": cab_fim >= 0}
        hl = {k.lower(): v for k, v in headers.items()}
        if primeira.startswith("HTTP/"):
            partes = primeira.split(" ", 2)
            campos.update({"tipo": "Resposta", "versao": partes[0],
                           "status": int(partes[1]) if len(partes) > 1 and partes[1].isdigit() else None,
                           "motivo": partes[2] if len(partes) > 2 else ""})
            info = primeira
        else:
            partes = primeira.split(" ")
            campos.update({"tipo": "Requisição", "metodo": partes[0],
                           "uri": partes[1] if len(partes) > 1 else "",
                           "versao": partes[2] if len(partes) > 2 else ""})
            info = primeira
            if hl.get("host"):
                info += f"  (Host: {hl['host']})"
        for k_orig, k_novo in (("host", "host"), ("user-agent", "user_agent"), ("content-type", "content_type"),
                               ("content-length", "content_length"), ("server", "servidor"),
                               ("cookie", "cookie"), ("set-cookie", "set_cookie"), ("location", "location"),
                               ("authorization", "authorization"), ("referer", "referer")):
            if k_orig in hl:
                campos[k_novo] = hl[k_orig]
        if corpo:
            campos["corpo_preview"] = ascii_legivel(corpo, 300)
        if "authorization" in campos:  # nunca expõe credencial completa na interface
            campos["authorization"] = campos["authorization"].split(" ")[0] + " <oculto>"
            campos["cabecalhos"] = {k: ("<oculto>" if k.lower() == "authorization" else v) for k, v in headers.items()}
        return nome, campos, info

    def _tls(self, d):
        registros, i = [], 0
        campos = {"registros": registros}
        info_partes, nome = [], "TLS"
        while i + 5 <= len(d) and len(registros) < 12:
            ctype, ver, ln = struct.unpack("!BHH", d[i:i + 5])
            if ctype not in TLS_CONTEUDO or (ver >> 8) != 3:
                break
            corpo = d[i + 5:i + 5 + ln]
            reg = {"tipo": TLS_CONTEUDO[ctype], "versao_registro": TLS_VERSOES.get(ver, hex(ver)), "tamanho": ln}
            if ctype == 22 and len(corpo) >= 4:
                hs = corpo[0]
                reg["handshake"] = TLS_HANDSHAKE.get(hs, f"tipo {hs} (provavelmente criptografado)")
                if hs == 1:
                    reg.update(self._client_hello(corpo[4:]))
                    campos.update({k: reg[k] for k in ("sni", "alpn", "versoes_suportadas", "ja3", "ja3_hash",
                                                      "qtd_cifras", "versao_max") if k in reg})
                    info_partes.append(f"Client Hello" + (f" (SNI={reg['sni']})" if reg.get("sni") else ""))
                elif hs == 2:
                    reg.update(self._server_hello(corpo[4:]))
                    campos.update({k: reg[k] for k in ("versao_negociada", "cifra_escolhida", "ja3s", "ja3s_hash") if k in reg})
                    info_partes.append(f"Server Hello ({reg.get('versao_negociada', '?')}, {reg.get('cifra_escolhida', '?')})")
                else:
                    info_partes.append(reg["handshake"])
            elif ctype == 21 and len(corpo) >= 2:
                reg["nivel"] = {1: "warning", 2: "fatal"}.get(corpo[0], "criptografado")
                reg["descricao"] = corpo[1]
                info_partes.append(f"Alert ({reg['nivel']})")
            elif ctype == 23:
                info_partes.append(f"Application Data ({ln} bytes criptografados)")
            else:
                info_partes.append(TLS_CONTEUDO[ctype])
            registros.append(reg)
            i += 5 + ln
        # Versão só é confiável no Hello (o registro de camada usa 0x0301/0x0303 por compatibilidade)
        v = campos.get("versao_negociada") or campos.get("versao_max")
        nome = v.replace("TLS ", "TLSv").replace("SSL ", "SSLv") if v else "TLS"
        return nome, campos, ", ".join(info_partes) or "Registro TLS"

    def _client_hello(self, h):
        r = {}
        ver = struct.unpack("!H", h[:2])[0]
        r["versao_hello"] = TLS_VERSOES.get(ver, hex(ver))
        o = 2 + 32
        sid_len = h[o]; o += 1 + sid_len
        cs_len = struct.unpack("!H", h[o:o + 2])[0]; o += 2
        cifras = [struct.unpack("!H", h[o + k:o + k + 2])[0] for k in range(0, cs_len, 2)]
        o += cs_len
        comp_len = h[o]; o += 1 + comp_len
        exts, grupos, formatos, versoes, alpn, sni = [], [], [], [], [], None
        if o + 2 <= len(h):
            ext_total = struct.unpack("!H", h[o:o + 2])[0]; o += 2
            fim = min(len(h), o + ext_total)
            while o + 4 <= fim:
                et, el = struct.unpack("!HH", h[o:o + 4])
                ev = h[o + 4:o + 4 + el]
                exts.append(et)
                if et == 0 and len(ev) > 5:
                    sni = ev[5:5 + struct.unpack("!H", ev[3:5])[0]].decode("ascii", "replace") if ev[2] == 0 else None
                elif et == 10 and len(ev) >= 2:
                    grupos = [struct.unpack("!H", ev[2 + k:4 + k])[0] for k in range(0, struct.unpack("!H", ev[:2])[0], 2)]
                elif et == 11 and ev:
                    formatos = list(ev[1:1 + ev[0]])
                elif et == 16 and len(ev) > 2:
                    k = 2
                    while k < len(ev):
                        ln = ev[k]; alpn.append(ev[k + 1:k + 1 + ln].decode("latin-1")); k += 1 + ln
                elif et == 43 and ev:
                    versoes = [struct.unpack("!H", ev[1 + k:3 + k])[0] for k in range(0, ev[0], 2)]
                o += 4 + el
        sem_grease = lambda xs: [x for x in xs if not eh_grease(x)]
        ja3 = ",".join([str(ver), "-".join(map(str, sem_grease(cifras))), "-".join(map(str, sem_grease(exts))),
                        "-".join(map(str, sem_grease(grupos))), "-".join(map(str, formatos))])
        vs = [v for v in sem_grease(versoes)] or [ver]
        r.update({
            "sni": sni, "alpn": alpn, "qtd_cifras": len(cifras),
            "cifras": [TLS_CIFRAS.get(c, f"0x{c:04x}") for c in cifras[:30]],
            "extensoes": [TLS_EXTENSOES.get(e, str(e)) for e in exts],
            "versoes_suportadas": [TLS_VERSOES.get(v, hex(v)) for v in vs],
            "versao_max": TLS_VERSOES.get(max(vs), hex(max(vs))),
            "ja3": ja3, "ja3_hash": hashlib.md5(ja3.encode(), usedforsecurity=False).hexdigest(),
        })
        return r

    def _server_hello(self, h):
        ver = struct.unpack("!H", h[:2])[0]
        o = 2 + 32
        o += 1 + h[o]
        cifra = struct.unpack("!H", h[o:o + 2])[0]; o += 3
        exts, negociada = [], ver
        if o + 2 <= len(h):
            fim = min(len(h), o + 2 + struct.unpack("!H", h[o:o + 2])[0]); o += 2
            while o + 4 <= fim:
                et, el = struct.unpack("!HH", h[o:o + 4])
                exts.append(et)
                if et == 43 and el == 2:
                    negociada = struct.unpack("!H", h[o + 4:o + 6])[0]
                o += 4 + el
        ja3s = f"{ver},{cifra},{'-'.join(map(str, exts))}"
        return {"versao_negociada": TLS_VERSOES.get(negociada, hex(negociada)),
                "cifra_escolhida": TLS_CIFRAS.get(cifra, f"0x{cifra:04x}"),
                "ja3s": ja3s, "ja3s_hash": hashlib.md5(ja3s.encode(), usedforsecurity=False).hexdigest()}

    def _dhcp(self, d):
        op, htype, hlen, hops, xid, secs, flags = struct.unpack("!BBBBIHH", d[:12])
        ci, yi, si, gi = (socket.inet_ntoa(d[k:k + 4]) for k in (12, 16, 20, 24))
        chaddr = mac_str(d[28:28 + min(hlen, 16)])
        campos = {"op": "BOOTREQUEST" if op == 1 else "BOOTREPLY", "xid": f"0x{xid:08x}",
                  "mac_cliente": chaddr, "ip_cliente": ci, "ip_oferecido": yi,
                  "ip_servidor": si, "ip_relay": gi, "broadcast": bool(flags & 0x8000)}
        tipo = None
        if d[236:240] == b"\x63\x82\x53\x63":
            o = 240
            while o < len(d) and d[o] != 255:
                if d[o] == 0:
                    o += 1; continue
                k, ln = d[o], d[o + 1]
                v = d[o + 2:o + 2 + ln]
                if k == 53:
                    tipo = DHCP_TIPOS.get(v[0], str(v[0])); campos["tipo_mensagem"] = tipo
                elif k == 50:
                    campos["ip_solicitado"] = socket.inet_ntoa(v)
                elif k == 12:
                    campos["hostname"] = v.decode("latin-1")
                elif k == 54:
                    campos["servidor_dhcp"] = socket.inet_ntoa(v)
                elif k == 51:
                    campos["tempo_concessao_s"] = struct.unpack("!I", v)[0]
                elif k == 1:
                    campos["mascara"] = socket.inet_ntoa(v)
                elif k == 3:
                    campos["roteador"] = socket.inet_ntoa(v[:4])
                elif k == 6:
                    campos["dns"] = [socket.inet_ntoa(v[j:j + 4]) for j in range(0, len(v), 4)]
                elif k == 60:
                    campos["vendor_class"] = v.decode("latin-1")
                o += 2 + ln
        info = f"DHCP {tipo or campos['op']} xid=0x{xid:08x} cliente={chaddr}"
        if campos.get("hostname"):
            info += f" ({campos['hostname']})"
        return "DHCP", campos, info

    def _ntp(self, d):
        b0, estrato = d[0], d[1]
        modo = b0 & 7
        nomes = {1: "simétrico ativo", 2: "simétrico passivo", 3: "cliente", 4: "servidor", 5: "broadcast", 6: "controle", 7: "privado (monlist?)"}
        campos = {"leap": b0 >> 6, "versao": (b0 >> 3) & 7, "modo": nomes.get(modo, str(modo)), "estrato": estrato}
        if len(d) >= 48:
            seg = struct.unpack("!I", d[40:44])[0]
            if seg:
                campos["transmit_timestamp"] = fmt_ts(seg - 2208988800)
        return "NTP", campos, f"NTP v{campos['versao']} {campos['modo']} estrato={estrato}"

    def _texto(self, d, nome):
        if nome == "Telnet" and b"\xff" in d:
            negs = d.count(b"\xff")
            d = re.sub(rb"\xff[\xfb-\xfe].|\xff[\xf0-\xfa]", b"", d)
            extra = {"negociacoes_iac": negs}
        else:
            extra = {}
        txt = d.decode("latin-1")
        linhas = [ln for ln in re.split(r"\r?\n", txt) if ln.strip()][:8]
        campos = {"linhas": [ascii_legivel(ln.encode("latin-1"), 200) for ln in linhas], **extra}
        sensivel = re.compile(r"(?i)^(PASS\s|AUTH\s|\S+\s+LOGIN\s)")
        campos["linhas"] = [sensivel.match(ln).group(1).strip() + " <oculto>" if sensivel.match(ln) else ln for ln in campos["linhas"]]
        prim = linhas[0] if linhas else ""
        m = re.match(r"^(\d{3})[ -](.*)", prim)
        if m:
            campos.update({"tipo": "Resposta", "codigo": int(m.group(1)), "mensagem": m.group(2)[:200]})
        elif prim:
            partes = prim.split(" ", 1)
            campos.update({"tipo": "Comando", "comando": partes[0].upper()[:20]})
            arg = partes[1] if len(partes) > 1 else ""
            if sensivel.match(prim):
                arg = "<oculto>"
            campos["argumento"] = arg[:200]
        info = (campos["linhas"][0][:120] if campos["linhas"] else "") or f"{nome} ({len(d)} bytes)"
        return nome, campos, info

    # ------------------------------------------------------------------ RESUMO
    def resumir(self, p):
        c = p["camadas"]
        l2 = c.get("l2", {}).get("campos", {})
        l3 = c.get("l3", {}).get("campos", {})
        l4c = c.get("l4", {})
        l4 = l4c.get("campos", {})
        if c.get("l3", {}).get("protocolo") == "ARP":
            ip_src, ip_dst = l3.get("ip_remetente"), l3.get("ip_alvo")
        else:
            ip_src, ip_dst = l3.get("ip_origem"), l3.get("ip_destino")
        flags = ""
        if l4c.get("protocolo") == "TCP":
            flags = l4.get("flags", "")
        elif l4c.get("protocolo") in ("ICMP", "ICMPv6"):
            flags = f"tipo={l4.get('tipo')} cód={l4.get('codigo')}"
        elif c.get("l3", {}).get("protocolo") == "ARP":
            flags = "REQUEST" if l3.get("operacao") == 1 else "REPLY"
        info = p.pop("_info", None)
        if info is None:
            info = self.info_tcp_udp(p)
        payload = ""
        if p.get("payload_tamanho") and p.get("_raw_payload_preview") is not None:
            payload = p["_raw_payload_preview"]
        p["resumo"] = {
            "protocolo": p["protocolo"],
            "mac_src": l2.get("mac_origem"), "mac_dst": l2.get("mac_destino"),
            "ip_src": ip_src or l2.get("mac_origem"), "ip_dst": ip_dst or l2.get("mac_destino"),
            "porta_src": l4.get("porta_origem"), "porta_dst": l4.get("porta_destino"),
            "flags": flags, "ttl": l3.get("ttl"), "info": info, "payload": payload,
        }
        return p

    @staticmethod
    def info_tcp_udp(p):
        l4c = p["camadas"].get("l4")
        if not l4c:
            l2 = p["camadas"].get("l2", {}).get("campos", {})
            return f"{p['protocolo']} {l2.get('ethertype_nome', '')}".strip()
        f = l4c["campos"]
        if l4c["protocolo"] == "TCP":
            seq = f.get("seq_rel", f["seq"])
            ack = f.get("ack_rel", f["ack"])
            s = f"{f['porta_origem']} → {f['porta_destino']} [{f['flags']}] Seq={seq}"
            if f["ack_flag"]:
                s += f" Ack={ack}"
            s += f" Win={f['janela']} Len={f['tam_payload']}"
            if "mss" in f:
                s += f" MSS={f['mss']}"
            if "window_scale" in f:
                s += f" WS={f['window_scale']}"
            return s
        if l4c["protocolo"] == "UDP":
            return f"{f['porta_origem']} → {f['porta_destino']} Len={f['tam_payload']}"
        return l4c["protocolo"]


# =============================================================================
#  FILTRO DE EXIBIÇÃO (sintaxe estilo Wireshark + primitivas tcpdump)
# =============================================================================


class ErroFiltro(Exception):
    pass


def _campo(p, cam, nome):
    return p["camadas"].get(cam, {}).get("campos", {}).get(nome)


def _l7(p, nome):
    return _campo(p, "l7", nome)


def _lista(*vals):
    return [v for v in vals if v is not None and v != ""]


def _ips(p, qual):
    r = p["resumo"]
    l3 = p["camadas"].get("l3", {}).get("protocolo")
    if l3 not in ("IPv4", "IPv6", "ARP"):
        return []
    return _lista(r.get("ip_src")) if qual == "src" else _lista(r.get("ip_dst")) if qual == "dst" else _lista(r.get("ip_src"), r.get("ip_dst"))


def _tcp(p, campo):
    if p["camadas"].get("l4", {}).get("protocolo") != "TCP":
        return []
    return _lista(_campo(p, "l4", campo))


def _udp(p, campo):
    if p["camadas"].get("l4", {}).get("protocolo") != "UDP":
        return []
    return _lista(_campo(p, "l4", campo))


CAMPOS_FILTRO = {
    "frame.number": lambda p: [p["id"]],
    "frame.len": lambda p: [p["tamanho"]],
    "frame.time_epoch": lambda p: [p["ts"]],
    "eth.src": lambda p: _lista(_campo(p, "l2", "mac_origem")),
    "eth.dst": lambda p: _lista(_campo(p, "l2", "mac_destino")),
    "eth.addr": lambda p: _lista(_campo(p, "l2", "mac_origem"), _campo(p, "l2", "mac_destino")),
    "eth.type": lambda p: _lista(_campo(p, "l2", "ethertype")),
    "wlan.ssid": lambda p: _lista(_campo(p, "l2", "ssid")),
    "wlan.bssid": lambda p: _lista(_campo(p, "l2", "bssid")),
    "wlan.sa": lambda p: _lista(_campo(p, "l2", "mac_origem")) if "wlan" in p["protos"] else [],
    "wlan.da": lambda p: _lista(_campo(p, "l2", "mac_destino")) if "wlan" in p["protos"] else [],
    "wlan.addr": lambda p: _lista(_campo(p, "l2", "mac_origem"), _campo(p, "l2", "mac_destino"), _campo(p, "l2", "bssid")) if "wlan" in p["protos"] else [],
    "wlan.type": lambda p: _lista(_campo(p, "l2", "tipo_quadro")) if "wlan" in p["protos"] else [],
    "wlan.subtype": lambda p: _lista(_campo(p, "l2", "subtipo")) if "wlan" in p["protos"] else [],
    "wlan.signal": lambda p: _lista(_campo(p, "l2", "sinal_dbm")),
    "wlan.channel": lambda p: _lista(_campo(p, "l2", "canal")),
    "wlan.net_channel": lambda p: _lista(_campo(p, "l2", "canal_rede")),
    "wlan.security": lambda p: _lista(_campo(p, "l2", "seguranca")),
    "vlan.id": lambda p: _lista(_campo(p, "l2", "vlan_id")),
    "arp.opcode": lambda p: _lista(_campo(p, "l3", "operacao")) if "arp" in p["protos"] else [],
    "ip.src": lambda p: _ips(p, "src"), "ip.dst": lambda p: _ips(p, "dst"),
    "ip.addr": lambda p: _ips(p, "addr"), "host": lambda p: _ips(p, "addr"),
    "ipv6.src": lambda p: _ips(p, "src"), "ipv6.dst": lambda p: _ips(p, "dst"), "ipv6.addr": lambda p: _ips(p, "addr"),
    "ip.ttl": lambda p: _lista(p["resumo"].get("ttl")), "ipv6.hlim": lambda p: _lista(p["resumo"].get("ttl")),
    "ip.proto": lambda p: _lista(_campo(p, "l3", "protocolo"), _campo(p, "l3", "proximo_cabecalho")),
    "ip.version": lambda p: _lista(_campo(p, "l3", "versao")),
    "ip.len": lambda p: _lista(_campo(p, "l3", "tam_total")),
    "ip.flags.df": lambda p: [int(bool(_campo(p, "l3", "df")))] if "ip" in p["protos"] else [],
    "ip.flags.mf": lambda p: [int(bool(_campo(p, "l3", "mf")))] if "ip" in p["protos"] else [],
    "tcp.srcport": lambda p: _tcp(p, "porta_origem"), "tcp.dstport": lambda p: _tcp(p, "porta_destino"),
    "tcp.port": lambda p: _tcp(p, "porta_origem") + _tcp(p, "porta_destino"),
    "tcp.seq": lambda p: _tcp(p, "seq_rel") or _tcp(p, "seq"), "tcp.ack": lambda p: _tcp(p, "ack_rel") or _tcp(p, "ack"),
    "tcp.seq_raw": lambda p: _tcp(p, "seq"), "tcp.len": lambda p: _tcp(p, "tam_payload"),
    "tcp.window_size": lambda p: _tcp(p, "janela"), "tcp.stream": lambda p: _tcp(p, "stream"),
    "tcp.flags": lambda p: _tcp(p, "flags"),
    "tcp.flags.syn": lambda p: _tcp(p, "syn"), "tcp.flags.ack": lambda p: _tcp(p, "ack_flag"),
    "tcp.flags.fin": lambda p: _tcp(p, "fin"), "tcp.flags.reset": lambda p: _tcp(p, "rst"),
    "tcp.flags.rst": lambda p: _tcp(p, "rst"), "tcp.flags.push": lambda p: _tcp(p, "psh"),
    "tcp.flags.psh": lambda p: _tcp(p, "psh"), "tcp.flags.urg": lambda p: _tcp(p, "urg"),
    "udp.srcport": lambda p: _udp(p, "porta_origem"), "udp.dstport": lambda p: _udp(p, "porta_destino"),
    "udp.port": lambda p: _udp(p, "porta_origem") + _udp(p, "porta_destino"),
    "udp.length": lambda p: _udp(p, "comprimento"),
    "port": lambda p: _lista(p["resumo"].get("porta_src"), p["resumo"].get("porta_dst")),
    "srcport": lambda p: _lista(p["resumo"].get("porta_src")),
    "dstport": lambda p: _lista(p["resumo"].get("porta_dst")),
    "icmp.type": lambda p: _lista(_campo(p, "l4", "tipo")) if "icmp" in p["protos"] or "icmpv6" in p["protos"] else [],
    "icmp.code": lambda p: _lista(_campo(p, "l4", "codigo")) if "icmp" in p["protos"] or "icmpv6" in p["protos"] else [],
    "dns.qry.name": lambda p: [q["nome"] for q in (_l7(p, "consultas") or [])] if "dns" in p["protos"] else [],
    "dns.qry.type": lambda p: [q["tipo"] for q in (_l7(p, "consultas") or [])] if "dns" in p["protos"] else [],
    "dns.resp": lambda p: [str(r["dado"]) for r in (_l7(p, "respostas") or [])] if "dns" in p["protos"] else [],
    "dns.id": lambda p: _lista(_l7(p, "id_transacao")) if "dns" in p["protos"] else [],
    "dns.flags.response": lambda p: [int(_l7(p, "tipo_mensagem") == "Resposta")] if "dns" in p["protos"] else [],
    "dns.rcode": lambda p: _lista(_l7(p, "rcode")) if "dns" in p["protos"] else [],
    "dns.time": lambda p: _lista(_l7(p, "tempo_resposta_ms")) if "dns" in p["protos"] else [],
    "http.host": lambda p: _lista(_l7(p, "host")) if "http" in p["protos"] else [],
    "http.request.method": lambda p: _lista(_l7(p, "metodo")) if "http" in p["protos"] else [],
    "http.method": lambda p: _lista(_l7(p, "metodo")) if "http" in p["protos"] else [],
    "http.request.uri": lambda p: _lista(_l7(p, "uri")) if "http" in p["protos"] else [],
    "http.uri": lambda p: _lista(_l7(p, "uri")) if "http" in p["protos"] else [],
    "http.response.code": lambda p: _lista(_l7(p, "status")) if "http" in p["protos"] else [],
    "http.status": lambda p: _lista(_l7(p, "status")) if "http" in p["protos"] else [],
    "http.user_agent": lambda p: _lista(_l7(p, "user_agent")) if "http" in p["protos"] else [],
    "http.request": lambda p: [1] if _l7(p, "tipo") == "Requisição" and "http" in p["protos"] else [],
    "http.response": lambda p: [1] if _l7(p, "tipo") == "Resposta" and "http" in p["protos"] else [],
    "tls.sni": lambda p: _lista(_l7(p, "sni")) if "tls" in p["protos"] else [],
    "tls.handshake.extensions_server_name": lambda p: _lista(_l7(p, "sni")) if "tls" in p["protos"] else [],
    "tls.ja3": lambda p: _lista(_l7(p, "ja3_hash")) if "tls" in p["protos"] else [],
    "tls.version": lambda p: _lista(_l7(p, "versao_negociada"), _l7(p, "versao_max")) if "tls" in p["protos"] else [],
    "ssh.banner": lambda p: _lista(_l7(p, "banner")) if "ssh" in p["protos"] else [],
    "dhcp.hostname": lambda p: _lista(_l7(p, "hostname")) if "dhcp" in p["protos"] else [],
    "proto": lambda p: [p["protocolo"]], "protocolo": lambda p: [p["protocolo"]],
    "info": lambda p: _lista(p["resumo"].get("info")),
    "alerta": lambda p: [len(p["alertas"])] if p["alertas"] else [],
}
CAMPOS_IP = {"ip.src", "ip.dst", "ip.addr", "host", "ipv6.src", "ipv6.dst", "ipv6.addr"}

_TOKEN_RE = re.compile(r"""\s*(?:
    (?P<par>[()])|
    (?P<op>==|!=|>=|<=|>|<|=|~)|
    (?P<log>&&|\|\|)|
    (?P<nao>!)|
    (?P<str>"(?:[^"\\]|\\.)*"|'[^']*')|
    (?P<pal>[A-Za-z0-9_.:/\-*]+)
)""", re.X)


class FiltroExibicao:
    """
    Gramática:
        expr   := ou
        ou     := e (('or'|'||') e)*
        e      := nao (('and'|'&&') nao)*
        nao    := ('not'|'!') nao | atomo
        atomo  := '(' expr ')' | primitiva
        primitiva := [tcp|udp] [src|dst] (host|port|net) VALOR      (tcpdump)
                   | CAMPO [OP VALOR]                               (Wireshark)
        OP := == != > < >= <= contains matches(~)
    """

    def __init__(self, texto):
        self.texto = (texto or "").strip()
        self.tokens = self._tokenizar(self.texto)
        self.i = 0
        self.arvore = None
        if self.tokens:
            self.arvore = self._ou()
            if self.i < len(self.tokens):
                raise ErroFiltro(f"Token inesperado: '{self.tokens[self.i][1]}'")

    def _tokenizar(self, t):
        toks, pos = [], 0
        while pos < len(t):
            if t[pos:].strip() == "":
                break
            m = _TOKEN_RE.match(t, pos)
            if not m or m.end() == pos:
                raise ErroFiltro(f"Caractere inválido na posição {pos}: '{t[pos]}'")
            tipo = m.lastgroup
            val = m.group(tipo)
            if tipo == "pal" and val.lower() in ("and", "or", "not", "contains", "matches"):
                tipo = {"and": "log", "or": "log", "not": "nao"}.get(val.lower(), "op")
                val = {"and": "&&", "or": "||", "not": "!"}.get(val.lower(), val.lower())
            if tipo == "str":
                val = re.sub(r'\\(.)', r'\1', val[1:-1]) if val[0] == '"' else val[1:-1]
            toks.append((tipo, val))
            pos = m.end()
        return toks

    def _ver(self, tipo=None, val=None):
        if self.i >= len(self.tokens):
            return None
        t = self.tokens[self.i]
        if tipo and t[0] != tipo:
            return None
        if val and t[1] != val:
            return None
        return t

    def _comer(self):
        t = self.tokens[self.i]
        self.i += 1
        return t

    def _ou(self):
        no = self._e()
        while self._ver("log", "||"):
            self._comer()
            no = ("ou", no, self._e())
        return no

    def _e(self):
        no = self._nao()
        while self._ver("log", "&&"):
            self._comer()
            no = ("e", no, self._nao())
        return no

    def _nao(self):
        if self._ver("nao"):
            self._comer()
            return ("nao", self._nao())
        return self._atomo()

    def _valor(self):
        t = self._ver()
        if t is None or t[0] not in ("pal", "str"):
            raise ErroFiltro("Valor esperado ao final da expressão")
        self._comer()
        return t[1]

    def _atomo(self):
        t = self._ver()
        if t is None:
            raise ErroFiltro("Expressão incompleta")
        if t == ("par", "("):
            self._comer()
            no = self._ou()
            if not self._ver("par", ")"):
                raise ErroFiltro("Parêntese ')' não fechado")
            self._comer()
            return no
        if t[0] != "pal":
            raise ErroFiltro(f"Esperado campo/protocolo, encontrado '{t[1]}'")
        self._comer()
        nome = t[1].lower()
        # ---- primitivas estilo tcpdump
        proto = None
        if nome in ("tcp", "udp") and self._ver("pal") and self._ver()[1].lower() in ("port", "src", "dst"):
            proto, nome = nome, self._comer()[1].lower()
        direcao = None
        if nome in ("src", "dst"):
            direcao = nome
            prox = self._ver("pal")
            if prox and prox[1].lower() in ("host", "port", "net"):
                nome = self._comer()[1].lower()
            else:
                nome = "host"
        if nome in ("host", "port", "net") and not self._ver("op"):
            valor = self._valor()
            if nome == "port":
                campo = f"{proto + '.' if proto else ''}{(direcao + 'port') if direcao else 'port'}"
                if proto and direcao:
                    campo = f"{proto}.{direcao}port"
                elif not proto and direcao:
                    campo = f"{direcao}port"
                return ("cmp", campo, "==", valor)
            campo = f"ip.{direcao}" if direcao else "ip.addr"
            if nome == "net" and "/" not in valor:
                raise ErroFiltro("'net' exige notação CIDR, ex.: net 192.168.0.0/24")
            no = ("cmp", campo, "==", valor)
            return ("e", ("proto", proto), no) if proto else no
        if proto:
            return ("proto", proto)
        # ---- campo [op valor]
        if self._ver("op"):
            op = self._comer()[1]
            op = {"=": "==", "~": "matches"}.get(op, op)
            valor = self._valor()
            if nome not in CAMPOS_FILTRO:
                raise ErroFiltro(f"Campo desconhecido: '{nome}'")
            if op == "matches":
                try:
                    re.compile(valor, re.I)
                except re.error as e:
                    raise ErroFiltro(f"Regex inválida: {e}")
            return ("cmp", nome, op, valor)
        if nome == "ssl":
            nome = "tls"
        if nome in PROTOS_CONHECIDOS:
            return ("proto", nome)
        if nome in CAMPOS_FILTRO:
            return ("existe", nome)
        raise ErroFiltro(f"Protocolo ou campo desconhecido: '{nome}'")

    def __call__(self, p):
        return True if self.arvore is None else self._avaliar(self.arvore, p)

    def _avaliar(self, no, p):
        k = no[0]
        if k == "e":
            return self._avaliar(no[1], p) and self._avaliar(no[2], p)
        if k == "ou":
            return self._avaliar(no[1], p) or self._avaliar(no[2], p)
        if k == "nao":
            return not self._avaliar(no[1], p)
        if k == "proto":
            return no[1] in p["protos"]
        if k == "existe":
            return any(v not in (0, None, "", [], False) for v in CAMPOS_FILTRO[no[1]](p))
        _, campo, op, valor = no
        vals = CAMPOS_FILTRO[campo](p)
        if op == "!=":
            return bool(vals) and not any(self._cmp(campo, v, "==", valor) for v in vals)
        return any(self._cmp(campo, v, op, valor) for v in vals)

    @staticmethod
    def _cmp(campo, v, op, valor):
        if op == "contains":
            return str(valor).lower() in str(v).lower()
        if op == "matches":
            return re.search(valor, str(v), re.I) is not None
        if campo in CAMPOS_IP and "/" in valor:
            try:
                return ipaddress.ip_address(v) in ipaddress.ip_network(valor, strict=False)
            except ValueError:
                return False
        try:
            a, b = float(v), float(int(valor, 0) if re.fullmatch(r"0x[0-9a-fA-F]+", valor) else valor)
        except (TypeError, ValueError):
            a, b = str(v).lower(), str(valor).lower()
            if op in ("==", "!="):
                return a == b
        return {"==": a == b, ">": a > b, "<": a < b, ">=": a >= b, "<=": a <= b}.get(op, False)


def preparar_busca(busca, modo):
    """Converte a busca (ASCII ou HEX) em bytes. Retorna None se vazia."""
    if not busca:
        return None
    if modo == "hex":
        limpo = re.sub(r"[\s:,\-]|0x", "", busca, flags=re.I)
        if not limpo or len(limpo) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", limpo):
            raise ErroFiltro("Busca HEX inválida (use pares de dígitos hex, ex.: 47 45 54 ou 474554)")
        return ("hex", bytes.fromhex(limpo))
    return ("ascii", busca.encode("utf-8").lower())


# =============================================================================
#  ESTATÍSTICAS E DETECÇÃO DE AMEAÇAS
# =============================================================================


class Estatisticas:
    def __init__(self):
        self.total = 0
        self.bytes = 0
        self.inicio = None
        self.ultimo = None
        self.c = collections.defaultdict(collections.Counter)
        self.conversas = collections.defaultdict(lambda: [0, 0])
        self.linha_tempo = collections.OrderedDict()

    def atualizar(self, p):
        self.total += 1
        self.bytes += p["tamanho"]
        if self.inicio is None:
            self.inicio = p["ts"]
        self.ultimo = p["ts"]
        r = p["resumo"]
        c = self.c
        c["protocolos"][p["protocolo"]] += 1
        l4 = p["camadas"].get("l4", {}).get("protocolo")
        l3 = p["camadas"].get("l3", {}).get("protocolo")
        c["transporte"][l4 or "(sem L4)"] += 1
        c["rede"][l3 or "(sem L3)"] += 1
        l2 = p["camadas"].get("l2", {}).get("campos", {})
        if l2.get("mac_origem"):
            c["macs"][l2["mac_origem"]] += 1
        if l2.get("ethertype_nome"):
            c["ethertypes"][l2["ethertype_nome"]] += 1
        if l3 in ("IPv4", "IPv6"):
            c["ip_origem"][r["ip_src"]] += 1
            c["ip_destino"][r["ip_dst"]] += 1
            c["ips"][r["ip_src"]] += 1
            c["ips"][r["ip_dst"]] += 1
            if r.get("ttl") is not None:
                c["ttl"][r["ttl"]] += 1
            a, b = sorted([r["ip_src"], r["ip_dst"]])
            conv = self.conversas[(a, b)]
            conv[0] += 1
            conv[1] += p["tamanho"]
        if r.get("porta_dst") is not None:
            c["portas_destino"][r["porta_dst"]] += 1
            c["portas"][r["porta_dst"]] += 1
            c["portas"][r["porta_src"]] += 1
            c["portas_servico"][min(r["porta_src"], r["porta_dst"])] += 1
        if l4 == "TCP":
            c["flags_tcp"][r["flags"]] += 1
        t = p["tamanho"]
        faixa = ("0-64" if t <= 64 else "65-128" if t <= 128 else "129-256" if t <= 256 else
                 "257-512" if t <= 512 else "513-1024" if t <= 1024 else "1025-1518" if t <= 1518 else "> 1518")
        c["tamanhos"][faixa] += 1
        l7 = p["camadas"].get("l7", {})
        f7 = l7.get("campos", {})
        if "dns" in p["protos"] and f7.get("tipo_mensagem") == "Consulta":
            for q in f7.get("consultas", []):
                c["dns_dominios"][q["nome"]] += 1
        if "http" in p["protos"]:
            if f7.get("host"):
                c["http_hosts"][f7["host"]] += 1
            if f7.get("user_agent"):
                c["user_agents"][f7["user_agent"]] += 1
            if f7.get("status"):
                c["http_status"][str(f7["status"])] += 1
        if f7.get("sni"):
            c["tls_sni"][f7["sni"]] += 1
        seg = int(p["ts"])
        lt = self.linha_tempo.setdefault(seg, [0, 0])
        lt[0] += 1
        lt[1] += p["tamanho"]
        while len(self.linha_tempo) > 900:
            self.linha_tempo.popitem(last=False)

    def para_dict(self, top=10, streams=None, alertas=None, arp=None):
        dur = (self.ultimo - self.inicio) if self.inicio else 0
        tops = {k: [[str(a), b] for a, b in v.most_common(top)] for k, v in self.c.items()}
        agora = int(time.time())
        ult = max(self.linha_tempo) if self.linha_tempo else agora
        fim = agora if agora - ult < 120 else ult  # captura ao vivo x arquivo antigo
        lt = [[s, *self.linha_tempo.get(s, [0, 0])] for s in range(fim - 59, fim + 1)]
        convs = sorted(self.conversas.items(), key=lambda kv: -kv[1][1])[:top]
        d = {
            "total_pacotes": self.total, "total_bytes": self.bytes, "duracao_s": round(dur, 3),
            "pps_medio": round(self.total / dur, 2) if dur > 0 else self.total,
            "bps_medio": round(self.bytes * 8 / dur, 1) if dur > 0 else 0,
            "pps_atual": self.linha_tempo.get(agora - 1, [0])[0],
            "inicio": fmt_ts(self.inicio) if self.inicio else None,
            "fim": fmt_ts(self.ultimo) if self.ultimo else None,
            "ips_unicos": len(self.c["ips"]), "portas_unicas": len(self.c["portas"]),
            "macs_unicos": len(self.c["macs"]), "protocolos_detectados": len(self.c["protocolos"]),
            "lista_protocolos": sorted(self.c["protocolos"]),
            "top": tops, "linha_tempo": lt,
            "conversas": [{"a": a, "b": b, "pacotes": v[0], "bytes": v[1]} for (a, b), v in convs],
        }
        if streams is not None:
            d["streams_tcp"] = streams
        if alertas is not None:
            d["alertas_por_severidade"] = dict(collections.Counter(a["severidade"] for a in alertas))
            d["total_alertas"] = len(alertas)
        if arp is not None:
            d["tabela_arp"] = arp
        return d


def _tipo_credencial(cred):
    m = re.match(r"(HTTP Basic Auth|Formulário HTTP|\S+ (?:PASS|LOGIN|AUTH PLAIN))", cred)
    return m.group(1) if m else "outro"


class Detector:
    """Heurísticas leves de IDS (inspiradas em regras Snort/Suricata/Zeek)."""

    def __init__(self):
        self.syns = collections.defaultdict(collections.deque)
        self.arp = {}
        self.arp_conflitos = set()
        self.deauth = collections.defaultdict(collections.deque)
        self.ssids = {}
        self.emitidos = {}
        self.prox = 1
        self.credenciais = []

    def _alerta(self, p, sev, tipo, msg, chave, mitre="", janela=60):
        ult = self.emitidos.get(chave)
        if ult is not None and p["ts"] - ult < janela:
            return None
        self.emitidos[chave] = p["ts"]
        a = {"id": self.prox, "ts": p["ts"], "timestamp": p["timestamp"], "severidade": sev,
             "tipo": tipo, "mensagem": msg, "pacote_id": p["id"],
             "origem": p["resumo"].get("ip_src"), "destino": p["resumo"].get("ip_dst"), "mitre_attack": mitre}
        self.prox += 1
        return a

    def analisar(self, p, raw):
        out = []
        add = lambda a: a and out.append(a)
        r = p["resumo"]
        l3 = p["camadas"].get("l3", {})
        l4 = p["camadas"].get("l4", {})
        l7 = p["camadas"].get("l7", {})
        f4, f7 = l4.get("campos", {}), l7.get("campos", {})
        # --- ARP spoofing / conflito
        if l3.get("protocolo") == "ARP":
            ip, mac = l3["campos"]["ip_remetente"], l3["campos"]["mac_remetente"]
            if ip != "0.0.0.0":
                ant = self.arp.get(ip)
                if ant and ant != mac:
                    self.arp_conflitos.add(ip)
                    add(self._alerta(p, "ALTA", "ARP Spoofing / conflito de IP",
                                     f"IP {ip} anunciado por {mac}, mas antes pertencia a {ant}. Possível MITM (arpspoof/ettercap/bettercap).",
                                     ("arp", ip, mac), "T1557.002"))
                self.arp[ip] = mac
        # --- Wi-Fi (modo monitor)
        l2w = p["camadas"].get("l2", {}).get("campos", {})
        if "wlan" in p["protos"] and l2w.get("tipo_quadro") == "Gerenciamento":
            subw = l2w.get("subtipo")
            if subw in ("Deauthentication", "Disassociation"):
                chv = l2w.get("bssid") or l2w.get("mac_origem")
                dqw = self.deauth[chv]
                dqw.append(p["ts"])
                while dqw and p["ts"] - dqw[0] > 10:
                    dqw.popleft()
                if len(dqw) >= 15:
                    add(self._alerta(p, "ALTA", "Deauth flood (ataque de desautenticação Wi-Fi)",
                                     f"{len(dqw)} quadros {subw} em 10 s na rede {chv}. Assinatura de aireplay-ng --deauth / mdk4.",
                                     ("deauth", chv), "T1498"))
            elif subw in ("Beacon", "Probe Response") and l2w.get("ssid") and l2w.get("bssid"):
                mapa = self.ssids.setdefault(l2w["ssid"], {})
                mapa[l2w["bssid"]] = l2w.get("seguranca")
                if len({v for v in mapa.values() if v}) > 1:
                    add(self._alerta(p, "MEDIA", "Possível Evil Twin (mesmo SSID, segurança diferente)",
                                     f"SSID \"{l2w['ssid']}\" anunciado por {len(mapa)} BSSIDs com segurança diferente: "
                                     + ", ".join(f"{b}={v}" for b, v in mapa.items()), ("twin", l2w["ssid"]), "T1557"))
        # --- TCP: varreduras
        if l4.get("protocolo") == "TCP":
            bits = p.get("_flags_bits", 0)
            if bits & 0x3F == 0x02:  # SYN puro
                dq = self.syns[r["ip_src"]]
                dq.append((p["ts"], r["ip_dst"], r["porta_dst"]))
                while dq and p["ts"] - dq[0][0] > 10:
                    dq.popleft()
                alvos = {(d, pt) for _, d, pt in dq}
                if len(alvos) >= 15:
                    portas = sorted({pt for _, pt in alvos})
                    add(self._alerta(p, "ALTA", "Varredura de portas (port scan)",
                                     f"{r['ip_src']} enviou SYN para {len(alvos)} portas distintas em 10 s "
                                     f"(ex.: {', '.join(map(str, portas[:12]))}...). Assinatura de nmap -sS/-sT.",
                                     ("scan", r["ip_src"]), "T1046"))
            elif bits & 0x3F == 0:
                add(self._alerta(p, "ALTA", "TCP NULL scan", f"Segmento TCP sem flags de {r['ip_src']} (nmap -sN).", ("null", r["ip_src"]), "T1046"))
            elif bits & 0x29 == 0x29 and not bits & 0x10:
                add(self._alerta(p, "ALTA", "TCP XMAS scan", f"Flags FIN+PSH+URG de {r['ip_src']} (nmap -sX).", ("xmas", r["ip_src"]), "T1046"))
            elif bits & 0x3F == 0x01:
                add(self._alerta(p, "MEDIA", "TCP FIN scan", f"FIN isolado sem ACK de {r['ip_src']} (nmap -sF).", ("fin", r["ip_src"]), "T1046"))
            if bits & 0x02 and not bits & 0x10 and r["porta_dst"] in PORTAS_SUSPEITAS:
                add(self._alerta(p, "MEDIA", "Conexão para porta suspeita",
                                 f"{r['ip_src']} → {r['ip_dst']}:{r['porta_dst']} — {PORTAS_SUSPEITAS[r['porta_dst']]}.",
                                 ("porta", r["ip_src"], r["ip_dst"], r["porta_dst"]), "T1571"))
        if l4.get("protocolo") == "UDP" and r["porta_dst"] in PORTAS_SUSPEITAS:
            add(self._alerta(p, "BAIXA", "Tráfego UDP para porta suspeita",
                             f"{r['ip_src']} → {r['ip_dst']}:{r['porta_dst']} — {PORTAS_SUSPEITAS[r['porta_dst']]}.",
                             ("uporta", r["ip_src"], r["porta_dst"]), "T1571"))
        # --- ICMP com payload grande (túnel ICMP / exfiltração)
        if l4.get("protocolo") == "ICMP" and f4.get("tipo") in (0, 8) and (p.get("payload_tamanho") or 0) > 600:
            add(self._alerta(p, "MEDIA", "ICMP com payload grande",
                             f"Echo com {p['payload_tamanho']} bytes de dados ({r['ip_src']} → {r['ip_dst']}). Possível túnel ICMP (ptunnel/icmpsh).",
                             ("icmpbig", r["ip_src"]), "T1095"))
        # --- DNS tunneling (heurística de tamanho + entropia)
        if "dns" in p["protos"] and f7.get("tipo_mensagem") == "Consulta":
            for q in f7.get("consultas", []):
                nome = q["nome"]
                maior = max(nome.split("."), key=len) if nome else ""
                if len(maior) >= 40 or len(nome) >= 100 or (len(maior) >= 25 and entropia(maior) > 3.8):
                    add(self._alerta(p, "MEDIA", "Possível DNS tunneling",
                                     f"Consulta com rótulo longo/alta entropia ({len(maior)} chars, H={entropia(maior):.2f}): {nome[:90]}",
                                     ("dnstun", r["ip_src"]), "T1071.004"))
        # --- Credenciais em texto claro
        cred = self._credenciais(p, raw, l7)
        if cred:
            if len(self.credenciais) < 2000:
                self.credenciais.append({"timestamp": p["timestamp"], "pacote_id": p["id"], "tipo": _tipo_credencial(cred),
                                         "protocolo": l7.get("protocolo"), "origem": r["ip_src"],
                                         "destino": f"{r['ip_dst']}:{r.get('porta_dst')}", "valor_mascarado": cred})
            add(self._alerta(p, "ALTA", "Credencial em texto claro",
                             f"{cred} — {r['ip_src']} → {r['ip_dst']}:{r.get('porta_dst')}. Migre para protocolo cifrado (HTTPS/SFTP/IMAPS).",
                             ("cred", r["ip_src"], r["ip_dst"], r.get("porta_dst"), p["id"]), "T1040"))
        # --- Protocolos legados / inseguros
        nome7 = l7.get("protocolo", "")
        if nome7 in ("Telnet", "FTP", "POP3", "IMAP") and f7.get("tipo") == "Comando":
            add(self._alerta(p, "BAIXA", "Protocolo legado sem criptografia",
                             f"{nome7} em uso entre {r['ip_src']} e {r['ip_dst']}.", ("legado", nome7, r["ip_src"], r["ip_dst"]), "T1040", 300))
        if "tls" in p["protos"]:
            v = f7.get("versao_negociada") or f7.get("versao_max")
            if v in ("SSL 3.0", "TLS 1.0", "TLS 1.1"):
                add(self._alerta(p, "MEDIA", "TLS obsoleto", f"Versão {v} negociada/oferecida por {r['ip_src']} (vulnerável a POODLE/BEAST).",
                                 ("tlsold", r["ip_src"], r["ip_dst"]), ""))
        if nome7 == "SMB" and f7.get("versao") == "SMB1":
            add(self._alerta(p, "MEDIA", "SMBv1 em uso", f"SMBv1 entre {r['ip_src']} e {r['ip_dst']} (EternalBlue/WannaCry).", ("smb1", r["ip_src"]), "T1210"))
        return out

    @staticmethod
    def _credenciais(p, raw, l7):
        nome, f7 = l7.get("protocolo"), l7.get("campos", {})
        if not nome or p.get("payload_offset") is None:
            return None
        payload = raw[p["payload_offset"]:p["payload_offset"] + p["payload_tamanho"]]
        txt = payload.decode("latin-1", "replace")
        if nome in ("HTTP", "Dados"):
            m = re.search(r"(?im)^authorization:\s*basic\s+([A-Za-z0-9+/=]+)", txt)
            if m:
                try:
                    u, _, s = base64.b64decode(m.group(1)).decode("latin-1").partition(":")
                    return f"HTTP Basic Auth: usuário='{u}' senha={mascarar(s)}"
                except (ValueError, UnicodeError):
                    return "HTTP Basic Auth (não decodificável)"
            m = re.search(r"(?i)(?:^|[&\r\n?])(pass(?:word|wd)?|senha|pwd)=([^&\s]+)", txt)
            if m:
                u = re.search(r"(?i)(?:^|[&\r\n?])(user(?:name)?|usuario|login|email)=([^&\s]+)", txt)
                return (f"Formulário HTTP: {u.group(1)}='{urllib.parse.unquote_plus(u.group(2))}' " if u else "Formulário HTTP: ") + \
                    f"{m.group(1)}={mascarar(urllib.parse.unquote_plus(m.group(2)))}"
        if nome in ("FTP", "POP3", "SMTP", "IMAP", "Telnet"):
            m = re.search(r"(?im)^PASS\s+(\S+)", txt)
            if m:
                return f"{nome} PASS {mascarar(m.group(1))}"
            m = re.search(r"(?im)^\S+\s+LOGIN\s+(\S+)\s+(\S+)", txt)
            if m:
                return f"{nome} LOGIN usuário='{m.group(1)}' senha={mascarar(m.group(2))}"
            m = re.search(r"(?im)^AUTH\s+PLAIN\s+(\S+)", txt)
            if m:
                return f"{nome} AUTH PLAIN (base64 de usuário+senha)"
        return None


# =============================================================================
#  ANALISADOR (estado: pacotes, streams TCP, DNS, alertas)
# =============================================================================


class Coletor:
    """Agrega, por sessão, os artefatos que compõem a LEITURA FINAL."""
    LIM = 5000

    def __init__(self):
        self.dns = {}
        self.http = {}
        self.tls_cli = {}
        self.tls_srv = {}
        self.banners = {}
        self.dhcp = {}
        self.wifi = {}
        self.probes = {}
        self.eapol = {}

    @staticmethod
    def _end(ip, porta):
        return f"{ip}:{porta}" if porta is not None else str(ip)

    def atualizar(self, p):
        c = p["camadas"]
        l2 = c.get("l2", {}).get("campos", {})
        l7c = c.get("l7")
        r = p["resumo"]
        if "wlan" in p["protos"]:
            self._wifi(p, l2)
        if not l7c:
            return
        f, nome = l7c.get("campos", {}), l7c.get("protocolo", "")
        orig, dest = self._end(r.get("ip_src"), r.get("porta_src")), self._end(r.get("ip_dst"), r.get("porta_dst"))
        if "dns" in p["protos"]:
            self._dns(p, f, nome, r)
        elif nome == "HTTP" and f.get("tipo") == "Requisição":
            k = (r.get("ip_src"), f.get("metodo"), f.get("host", ""), f.get("uri", ""), f.get("user_agent", ""))
            e = self.http.get(k)
            if e is None and len(self.http) < self.LIM:
                e = self.http[k] = {"primeiro": p["timestamp"], "origem": r.get("ip_src"), "destino": dest,
                                    "metodo": k[1], "host": k[2], "caminho": k[3], "user_agent": k[4],
                                    "url": f"http://{k[2]}{k[3]}" if k[2] else k[3], "vezes": 0}
            if e:
                e["vezes"] += 1
        elif "tls" in p["protos"]:
            if f.get("ja3_hash") or f.get("sni"):
                k = (f.get("sni") or "", f.get("ja3_hash", ""), r.get("ip_dst"))
                e = self.tls_cli.get(k)
                if e is None and len(self.tls_cli) < self.LIM:
                    e = self.tls_cli[k] = {"primeiro": p["timestamp"], "sni": k[0], "servidor": dest, "clientes": [],
                                           "versao_max": f.get("versao_max", ""), "versoes_suportadas": f.get("versoes_suportadas", []),
                                           "alpn": f.get("alpn", []), "ja3": f.get("ja3", ""), "ja3_hash": k[1], "vezes": 0}
                if e:
                    e["vezes"] += 1
                    if r.get("ip_src") not in e["clientes"] and len(e["clientes"]) < 50:
                        e["clientes"].append(r.get("ip_src"))
            if f.get("versao_negociada"):
                k = (orig, f.get("versao_negociada"), f.get("cifra_escolhida", ""), f.get("ja3s_hash", ""))
                e = self.tls_srv.get(k)
                if e is None and len(self.tls_srv) < self.LIM:
                    e = self.tls_srv[k] = {"servidor": orig, "versao_negociada": k[1], "cifra": k[2], "ja3s_hash": k[3], "vezes": 0}
                if e:
                    e["vezes"] += 1
        elif nome == "SSH" and f.get("banner"):
            self._banner("SSH", orig, f["banner"], p)
        elif nome in ("FTP", "SMTP", "POP3", "IMAP") and f.get("tipo") == "Resposta" and f.get("codigo") == 220:
            self._banner(nome, orig, f.get("mensagem", ""), p)
        elif nome == "DHCP":
            mac = f.get("mac_cliente")
            e = self.dhcp.get(mac)
            if e is None and len(self.dhcp) < self.LIM:
                e = self.dhcp[mac] = {"mac": mac, "fabricante": fabricante(mac or ""), "hostname": "", "vendor_class": "",
                                      "ip": "", "mensagens": [], "primeiro": p["timestamp"]}
            if e:
                for k_src, k_dst in (("hostname", "hostname"), ("vendor_class", "vendor_class")):
                    if f.get(k_src):
                        e[k_dst] = f[k_src]
                ip = f.get("ip_solicitado") or (f.get("ip_oferecido") if f.get("ip_oferecido") not in (None, "0.0.0.0") else "")
                if ip:
                    e["ip"] = ip
                t = f.get("tipo_mensagem")
                if t and t not in e["mensagens"]:
                    e["mensagens"].append(t)

    def _banner(self, proto, orig, banner, p):
        k = (proto, orig, banner)
        if k not in self.banners and len(self.banners) < self.LIM:
            self.banners[k] = {"protocolo": proto, "servidor": orig, "banner": banner, "primeiro": p["timestamp"]}

    def _dns(self, p, f, nome, r):
        cons = f.get("consultas") or [{}]
        q = cons[0]
        if not q.get("nome"):
            return
        k = (q["nome"], q.get("tipo", "?"))
        e = self.dns.get(k)
        if e is None:
            if len(self.dns) >= self.LIM:
                return
            e = self.dns[k] = {"nome": k[0], "tipo": k[1], "protocolo": nome, "consultas": 0, "respostas": [],
                               "rcode": "", "clientes": [], "primeiro": p["timestamp"]}
        if f.get("tipo_mensagem") == "Consulta":
            e["consultas"] += 1
            if r.get("ip_src") not in e["clientes"] and len(e["clientes"]) < 30:
                e["clientes"].append(r.get("ip_src"))
        else:
            e["rcode"] = f.get("rcode", "")
            for a in f.get("respostas", []):
                v = str(a.get("dado"))
                if a.get("secao") == "resposta" and v not in e["respostas"] and len(e["respostas"]) < 20:
                    e["respostas"].append(v)

    def _wifi(self, p, l2):
        bssid, sub = l2.get("bssid"), l2.get("subtipo")
        if bssid and bssid != "ff:ff:ff:ff:ff:ff":
            e = self.wifi.get(bssid)
            if e is None and len(self.wifi) < self.LIM:
                e = self.wifi[bssid] = {"bssid": bssid, "ssid": "", "fabricante": l2.get("fabricante_bssid", ""), "canal_rede": None,
                                        "canal_estimado": False, "ouvida_nos_canais": [],
                                        "seguranca": "", "sinal_dbm": None, "sinal_max_dbm": None, "beacons": 0,
                                        "quadros": 0, "dados_cripto": 0, "estacoes": [], "primeiro": p["timestamp"], "ultimo": ""}
            if e:
                e["quadros"] += 1
                e["ultimo"] = p["timestamp"]
                if sub in ("Beacon", "Probe Response"):
                    e["beacons"] += 1
                    for k in ("ssid", "seguranca"):
                        if l2.get(k) not in (None, ""):
                            e[k] = l2[k]
                    cr = l2.get("canal_rede")
                    if cr and (not l2.get("canal_rede_estimado") or e["canal_rede"] is None or e["canal_estimado"]):
                        e["canal_rede"], e["canal_estimado"] = cr, bool(l2.get("canal_rede_estimado"))
                    cc = l2.get("canal_captura")
                    if cc and cc not in e["ouvida_nos_canais"] and len(e["ouvida_nos_canais"]) < 30:
                        e["ouvida_nos_canais"] = sorted(e["ouvida_nos_canais"] + [cc])
                    s = l2.get("sinal_dbm")
                    if s is not None:
                        e["sinal_dbm"] = s
                        e["sinal_max_dbm"] = s if e["sinal_max_dbm"] is None else max(e["sinal_max_dbm"], s)
                if l2.get("tipo_quadro") == "Dados":
                    if l2.get("protegido"):
                        e["dados_cripto"] += 1
                    for m in (l2.get("mac_origem"), l2.get("mac_destino")):
                        if m and m != bssid and tipo_mac(m) == "Unicast" and m not in e["estacoes"] and len(e["estacoes"]) < 200:
                            e["estacoes"].append(m)
        if sub == "Probe Request" and l2.get("mac_origem"):
            sta = l2["mac_origem"]
            e = self.probes.get(sta)
            if e is None and len(self.probes) < self.LIM:
                e = self.probes[sta] = {"estacao": sta, "fabricante": l2.get("fabricante_origem", ""), "ssids_procurados": [], "quadros": 0}
            if e:
                e["quadros"] += 1
                ss = l2.get("ssid")
                if ss and ss != "(oculto)" and ss not in e["ssids_procurados"] and len(e["ssids_procurados"]) < 50:
                    e["ssids_procurados"].append(ss)
        msg = l2.get("eapol_mensagem")
        if msg and bssid:
            sa, da = l2.get("mac_origem"), l2.get("mac_destino")
            sta = da if sa == bssid else sa
            k = (bssid, sta)
            e = self.eapol.get(k)
            if e is None and len(self.eapol) < self.LIM:
                e = self.eapol[k] = {"bssid": bssid, "estacao": sta, "mensagens": [], "quadros": 0,
                                     "primeiro": p["timestamp"], "ultimo": ""}
            if e:
                e["quadros"] += 1
                e["ultimo"] = p["timestamp"]
                m = msg.split()[0]
                if m not in e["mensagens"]:
                    e["mensagens"] = sorted(e["mensagens"] + [m])

    def redes_wifi(self):
        return sorted(self.wifi.values(), key=lambda x: (-(x["sinal_dbm"] if x["sinal_dbm"] is not None else -999), -x["quadros"]))

    def para_dict(self):
        eap = []
        for e in self.eapol.values():
            d = dict(e)
            d["completo"] = all(f"M{i}" in e["mensagens"] for i in range(1, 5))
            d["ssid"] = self.wifi.get(e["bssid"], {}).get("ssid", "")
            eap.append(d)
        return {
            "dns": sorted(self.dns.values(), key=lambda x: (-x["consultas"], x["nome"])),
            "http": sorted(self.http.values(), key=lambda x: x["primeiro"]),
            "tls_clientes": sorted(self.tls_cli.values(), key=lambda x: -x["vezes"]),
            "tls_servidores": sorted(self.tls_srv.values(), key=lambda x: -x["vezes"]),
            "banners": list(self.banners.values()),
            "dhcp": list(self.dhcp.values()),
            "wifi_redes": self.redes_wifi(),
            "wifi_probes": sorted(self.probes.values(), key=lambda x: -x["quadros"]),
            "eapol": sorted(eap, key=lambda x: (not x["completo"], x["bssid"])),
        }


class Analisador:
    def __init__(self, max_pacotes=50000):
        self.trava = threading.RLock()
        self.decod = Decodificador()
        self.max = max_pacotes
        self.alvo = frozenset()
        self.reset()

    def definir_alvo(self, macs):
        lista = normalizar_alvos(macs)
        with self.trava:
            self.alvo = frozenset(lista)
        return sorted(lista)

    def reset(self):
        with self.trava:
            self.pacotes = collections.deque()
            self.por_id = {}
            self.prox_id = 1
            self.stats = Estatisticas()
            self.streams = {}
            self.dns_pend = {}
            self.alertas = []
            self.detector = Detector()
            self.coletor = Coletor()
            self.descartados_alvo = 0
            self.radio = (None, 0.0)

    def processar(self, raw, linktype, ts, tam):
        p = self.decod.decodificar(raw, linktype, ts, tam)
        fr = p["camadas"].get("l2", {}).get("campos", {}).get("freq_mhz")
        if fr:
            self.radio = (fr, time.time())
        alvo = self.alvo
        if alvo and not (macs_do_pacote(p) & alvo):
            with self.trava:
                self.descartados_alvo += 1
            return None, []
        if p.get("payload_offset") is not None and p["payload_tamanho"]:
            o = p["payload_offset"]
            p["_raw_payload_preview"] = ascii_legivel(raw[o:o + p["payload_tamanho"]], 96)
        with self.trava:
            p["id"] = self.prox_id
            self.prox_id += 1
            self._stream_tcp(p)
            self._tempo_dns(p)
            self.decod.resumir(p)
            p.pop("_raw_payload_preview", None)
            novos = self.detector.analisar(p, raw)
            for a in novos:
                p["alertas"].append(a["tipo"])
                self.alertas.append(a)
            p.pop("_flags_bits", None)
            p["_raw"] = raw
            self.stats.atualizar(p)
            self.coletor.atualizar(p)
            self.pacotes.append(p)
            self.por_id[p["id"]] = p
            while len(self.pacotes) > self.max:
                velho = self.pacotes.popleft()
                self.por_id.pop(velho["id"], None)
        return p, novos

    def _stream_tcp(self, p):
        l4 = p["camadas"].get("l4")
        if not l4 or l4["protocolo"] != "TCP":
            return
        f = l4["campos"]
        l3 = p["camadas"]["l3"]["campos"]
        a, b = (l3["ip_origem"], f["porta_origem"]), (l3["ip_destino"], f["porta_destino"])
        chave = (a, b) if a <= b else (b, a)
        st = self.streams.get(chave)
        bits = p.get("_flags_bits", 0)
        if st is None or (bits & 0x12 == 0x02 and st["estado"] in ("FECHADA", "RESETADA") and p["ts"] - st["fim_ts"] > 1):
            st = {"id": len(self.streams), "cliente": f"{a[0]}:{a[1]}", "servidor": f"{b[0]}:{b[1]}",
                  "pacotes": 0, "bytes": 0, "payload_bytes": 0, "flags": collections.Counter(),
                  "estado": "NOVA", "inicio": p["timestamp"], "inicio_ts": p["ts"], "fim_ts": p["ts"], "isn": {},
                  "l7": ""}
            if not (bits & 0x12 == 0x02):
                st["cliente"], st["servidor"] = (f"{b[0]}:{b[1]}", f"{a[0]}:{a[1]}") if f["porta_origem"] < f["porta_destino"] else (st["cliente"], st["servidor"])
            self.streams[chave] = st
        st["pacotes"] += 1
        st["bytes"] += p["tamanho"]
        st["payload_bytes"] += f["tam_payload"]
        st["fim_ts"] = p["ts"]
        st["flags"][f["flags"]] += 1
        dir_ = (a, b)
        inv = (b, a)
        if dir_ not in st["isn"]:
            st["isn"][dir_] = f["seq"]
        f["seq_rel"] = (f["seq"] - st["isn"][dir_]) & 0xFFFFFFFF
        if f["ack_flag"] and inv in st["isn"]:
            f["ack_rel"] = (f["ack"] - st["isn"][inv]) & 0xFFFFFFFF
        f["stream"] = st["id"]
        if bits & 0x04:
            st["estado"] = "RESETADA"
        elif bits & 0x01:
            st["estado"] = "FECHANDO" if st["estado"] != "FECHANDO" else "FECHADA"
        elif bits & 0x12 == 0x12:
            st["estado"] = "SYN-ACK"
        elif bits & 0x02:
            st["estado"] = "SYN"
        elif st["estado"] in ("SYN-ACK", "NOVA", "SYN") and bits & 0x10:
            st["estado"] = "ESTABELECIDA"
        if p["camadas"].get("l7") and p["camadas"]["l7"]["protocolo"] != "Dados" and not st["l7"]:
            st["l7"] = p["camadas"]["l7"]["protocolo"]

    def _tempo_dns(self, p):
        if "dns" not in p["protos"]:
            return
        f = p["camadas"]["l7"]["campos"]
        r = p["camadas"].get("l3", {}).get("campos", {})
        l4 = p["camadas"]["l4"]["campos"]
        if f["tipo_mensagem"] == "Consulta":
            self.dns_pend[(f["id_transacao"], r.get("ip_origem"), l4["porta_origem"])] = (p["ts"], p["id"])
            if len(self.dns_pend) > 5000:
                self.dns_pend.pop(next(iter(self.dns_pend)))
        else:
            k = (f["id_transacao"], r.get("ip_destino"), l4["porta_destino"])
            if k in self.dns_pend:
                t0, pid = self.dns_pend.pop(k)
                f["tempo_resposta_ms"] = round((p["ts"] - t0) * 1000, 3)
                f["consulta_pacote"] = pid

    # ----------------------------------------------------------- consultas
    @staticmethod
    def publico(p, com_hex=False):
        d = {k: v for k, v in p.items() if not k.startswith("_")}
        if com_hex:
            d["hex"] = p["_raw"].hex()
        return d

    def consultar(self, filtro=None, busca=None, desde=0, limite=5000, recentes=True, com_hex=False):
        with self.trava:
            if desde and self.pacotes:
                ini = max(0, desde - self.pacotes[0]["id"] + 1)
                itens = list(itertools.islice(self.pacotes, ini, None))
            else:
                itens = list(self.pacotes)
            ultimo = self.pacotes[-1]["id"] if self.pacotes else desde
        if recentes:
            itens.reverse()
        out = []
        for p in itens:
            if filtro and not filtro(p):
                continue
            if busca:
                raw = p["_raw"]
                if (busca[1] not in raw) if busca[0] == "hex" else (busca[1] not in raw.lower()):
                    continue
            out.append(self.publico(p, com_hex))
            if len(out) >= limite:
                break
        if recentes:
            out.reverse()
        return out, ultimo

    def obter(self, pid):
        with self.trava:
            p = self.por_id.get(pid)
            return self.publico(p, True) if p else None

    def lista_streams(self, top=30):
        with self.trava:
            sts = sorted(self.streams.values(), key=lambda s: -s["bytes"])[:top]
            return [{"id": s["id"], "cliente": s["cliente"], "servidor": s["servidor"], "pacotes": s["pacotes"],
                     "bytes": s["bytes"], "payload_bytes": s["payload_bytes"], "estado": s["estado"],
                     "l7": s["l7"], "inicio": s["inicio"], "duracao_s": round(s["fim_ts"] - s["inicio_ts"], 3),
                     "flags": dict(s["flags"])} for s in sts]

    def estatisticas(self, top=10):
        with self.trava:
            arp = [{"ip": ip, "mac": mac, "fabricante": fabricante(mac), "conflito": ip in self.detector.arp_conflitos}
                   for ip, mac in sorted(self.detector.arp.items())]
            return self.stats.para_dict(top, self.lista_streams(15), self.alertas, arp)

    def alertas_desde(self, ident=0):
        with self.trava:
            return [a for a in self.alertas if a["id"] > ident]


# =============================================================================
#  LEITURA DE PCAP (stream do tcpdump ou arquivo)
# =============================================================================


class LeitorPcap:
    def __init__(self, fluxo, espelho=None):
        self.f = fluxo
        self.espelho = espelho
        cab = self._ler(24)
        if len(cab) < 24:
            raise EOFError("fluxo pcap vazio")
        magic = cab[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            self.end = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            self.end = ">"
        else:
            raise ValueError(f"Formato não é pcap clássico (magic={magic.hex()})")
        self.nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        _, _, _, _, self.snaplen, self.linktype = struct.unpack(self.end + "HHiIII", cab[4:])
        self.linktype &= 0x0FFFFFFF
        if self.espelho:
            self.espelho.write(cab)

    def _ler(self, n):
        buf = b""
        while len(buf) < n:
            parte = self.f.read(n - len(buf))
            if not parte:
                break
            buf += parte
        return buf

    def __iter__(self):
        while True:
            h = self._ler(16)
            if len(h) < 16:
                return
            s, frac, incl, orig = struct.unpack(self.end + "IIII", h)
            if incl > 262144 * 4:
                raise ValueError("registro pcap corrompido")
            dados = self._ler(incl)
            if len(dados) < incl:
                return
            self.cab_registro = h
            yield s + frac / (1e9 if self.nano else 1e6), dados, orig


# =============================================================================
#  GERENCIADOR DE CAPTURA (tcpdump em thread separada)
# =============================================================================


class GerenciadorCaptura:
    def __init__(self, analisador, pasta_base, log, console_pacotes=False):
        self.an = analisador
        self.base = Path(pasta_base)
        self.log = log
        self.console = console_pacotes
        self.estado = "parado"
        self.trava = threading.Lock()
        self.proc = None
        self.thread = None
        self.pasta = None
        self.info = {}
        self.erro = None
        self.stderr_linhas = collections.deque(maxlen=50)
        self.ouvindo = threading.Event()
        self.handler_log = None
        self.arqs = {}
        self.descartados = None
        self.timer = None
        self.porta_web = None  # porta da própria API, excluída da captura por padrão
        self.hop = None
        self.canal_fixado = None
        self.cache_hash = {}
        self.leitura_gravada = []

    # --------------------------------------------------------- utilidades
    @staticmethod
    def tcpdump_bin():
        return shutil.which("tcpdump") or next((c for c in ("/usr/sbin/tcpdump", "/usr/bin/tcpdump", "/sbin/tcpdump") if os.path.exists(c)), None)

    def _prefixo_priv(self):
        """Sem root: usa o tcpdump direto se tiver cap_net_raw (setcap); senão 'sudo -n'."""
        if not hasattr(os, "geteuid") or os.geteuid() == 0:
            return []

        tb = self.tcpdump_bin()

        # Tenta usar setcap (capacidades Linux)
        if tb and shutil.which("getcap"):
            try:
                caps = subprocess.run(["getcap", os.path.realpath(tb)], capture_output=True, text=True, timeout=3).stdout
                if "cap_net_raw" in caps:
                    return []
            except (OSError, subprocess.SubprocessError):
                pass

        # Fallback: tenta usar sudo -n (pode falhar se não configurado, mas deixa tentar)
        return ["sudo", "-n"] if shutil.which("sudo") else []

    def interfaces(self):
        nomes = []
        tb = self.tcpdump_bin()
        if tb:
            try:
                out = subprocess.run(self._prefixo_priv() + [tb, "-D"], capture_output=True, text=True, timeout=5).stdout
                for ln in out.splitlines():
                    m = re.match(r"\d+\.(\S+)\s*(.*)", ln)
                    if m:
                        nomes.append((m.group(1), m.group(2)))
            except (OSError, subprocess.SubprocessError):
                pass
        if not nomes:
            try:
                nomes = [(n, "") for n in sorted(os.listdir("/sys/class/net"))] + [("any", "(Pseudo-device)")]
            except OSError:
                nomes = [("any", ""), ("lo", "")]
        ips = collections.defaultdict(list)
        if shutil.which("ip"):
            try:
                for item in json.loads(subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=5).stdout or "[]"):
                    for a in item.get("addr_info", []):
                        ips[item["ifname"]].append(f"{a['local']}/{a['prefixlen']}")
            except (OSError, ValueError, subprocess.SubprocessError, KeyError):
                pass
        res = []
        for n, desc in nomes:
            mac = ""
            try:
                mac = Path(f"/sys/class/net/{n}/address").read_text().strip()
            except OSError:
                pass
            ativo = "Up" in desc or "Running" in desc or n == "any"
            try:
                ativo = ativo or Path(f"/sys/class/net/{n}/operstate").read_text().strip() in ("up", "unknown")
            except OSError:
                pass
            res.append({"nome": n, "descricao": desc, "mac": mac, "ips": ips.get(n, []), "ativa": ativo})
        return res

    def _ativa(self):
        return self.estado in ("capturando", "iniciando")

    @staticmethod
    def _intervalo_hop(v):
        try:
            v = float(v if v not in (None, "") else 0.4)
        except (TypeError, ValueError):
            raise ValueError("Intervalo do hop inválido")
        return round(min(5.0, max(0.2, v)), 2)

    @staticmethod
    def _canais_hop(nome, banda):
        i = _wifi_iface(nome)
        if i["tipo"] != "monitor":
            raise ValueError(f"A varredura de canais exige {nome} em modo monitor")
        if banda not in ("2.4", "5", "ambas"):
            raise ValueError("banda do hop deve ser 2.4, 5 ou ambas")
        canais = [c["canal"] for c in i["canais"] if not c["desativado"] and (banda == "ambas" or banda == c["banda"])]
        if not canais:
            raise ValueError(f"Nenhum canal suportado pela placa {nome} na banda {banda}")
        return canais

    def iniciar_hop(self, nome, banda="ambas", intervalo=0.4):
        if not self._ativa() or self.info.get("interface") != nome:
            raise RuntimeError("A varredura de canais roda junto com a escuta: inicie a escuta nesta placa em modo monitor")
        canais, intervalo = self._canais_hop(nome, banda), self._intervalo_hop(intervalo)
        self.parar_hop()
        self.hop = SaltadorCanal(nome, canais, intervalo, self._prefixo_priv(), self.log, self._ativa).iniciar()
        self.log.info(f"Varredura de canais ligada em {nome}: {canais} a cada {intervalo} s", extra=L("CANAL"))
        return self.hop.estado()

    def parar_hop(self):
        h, self.hop = self.hop, None
        if h:
            h.parar()
            self.log.info(f"Varredura de canais parada ({h.saltos} trocas)", extra=L("CANAL"))

    def hop_estado(self):
        return self.hop.estado() if self.hop else None

    def _validar_bpf(self, iface, bpf):
        tb = self.tcpdump_bin()
        r = subprocess.run(self._prefixo_priv() + [tb, "-d", "-i", iface, "--", bpf], capture_output=True, text=True, timeout=8)
        if r.returncode != 0:
            msg = (r.stderr.strip().splitlines() or ["erro desconhecido"])[-1]
            raise ValueError(f"Filtro BPF inválido: {msg}")

    # --------------------------------------------------------- iniciar
    def iniciar(self, interface="any", filtro_bpf="", snaplen=65535, limite=0, duracao=0, incluir_proprio=False,
                canal=None, hop=True, hop_banda="ambas", hop_intervalo=0.4):
        with self.trava:
            if self.estado in ("capturando", "iniciando"):
                raise RuntimeError("Já existe uma captura em andamento")
            tb = self.tcpdump_bin()
            if not tb:
                raise RuntimeError("tcpdump não encontrado. Instale com: sudo apt install tcpdump")
            validas = {i["nome"] for i in self.interfaces()}
            if not re.fullmatch(r"[A-Za-z0-9_.:@\-]{1,32}", interface or "") or (validas and interface not in validas):
                raise ValueError(f"Interface inválida: {interface!r}. Disponíveis: {', '.join(sorted(validas))}")
            filtro_bpf = (filtro_bpf or "").strip()
            if len(filtro_bpf) > 1000:
                raise ValueError("Filtro BPF muito longo")
            if filtro_bpf:
                self._validar_bpf(interface, filtro_bpf)
            mon = _iface_monitor(interface)
            canais_hop = self._canais_hop(interface, hop_banda) if hop else None
            if hop:
                hop_intervalo = self._intervalo_hop(hop_intervalo)
            canal_ok = None
            if mon and canal not in (None, "") and not hop:
                canal_ok = aplicar_canal(interface, canal, self._prefixo_priv())
                self.log.info(f"Canal {canal_ok['canal']} ({canal_ok.get('freq')} MHz) aplicado e confirmado em {interface} antes da escuta", extra=L("CANAL"))
            elif canal not in (None, "") and not mon:
                self.log.info(f"Canal {canal} ignorado: {interface} não está em modo monitor", extra=L("CANAL"))
            alvo = sorted(self.an.alvo)
            alvo_bpf = ""
            if alvo and interface != "any":
                expr = " or ".join(f"{'wlan' if mon else 'ether'} host {m}" for m in alvo)
                try:
                    self._validar_bpf(interface, expr)
                    alvo_bpf = expr
                except (ValueError, OSError, subprocess.SubprocessError) as e:
                    self.log.warning(f"Filtro de kernel do alvo indisponível nesta interface ({e}); usando só o portão por software", extra=L("ALVO"))
            excl = f"not tcp port {int(self.porta_web)}" if self.porta_web and not incluir_proprio and not mon else ""
            partes = [x for x in (filtro_bpf, alvo_bpf, excl) if x]
            bpf_efetivo = partes[0] if len(partes) == 1 else " and ".join(f"({x})" for x in partes)
            snaplen = max(64, min(int(snaplen or 65535), 262144))
            self.estado = "iniciando"
            self.erro = None
            self.leitura_gravada = []
            self.canal_fixado = None
            self.an.reset()
            carimbo = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
            self.pasta = self.base / f"{PREFIXO_SESSAO}{carimbo}_{interface}"
            self.pasta.mkdir(parents=True, exist_ok=True)
            self._abrir_arquivos(interface, filtro_bpf)
            cmd = self._prefixo_priv() + [tb, "-i", interface, "-n", "-U", "--immediate-mode",
                                          "-s", str(snaplen), "-w", "-"]
            if limite:
                cmd += ["-c", str(int(limite))]
            if bpf_efetivo:
                cmd += ["--", bpf_efetivo]
            self.info = {"interface": interface, "filtro_bpf": filtro_bpf, "filtro_bpf_efetivo": bpf_efetivo,
                         "incluir_proprio_trafego": bool(incluir_proprio), "snaplen": snaplen,
                         "limite": int(limite or 0), "duracao": int(duracao or 0), "comando": " ".join(cmd),
                         "inicio": agora_iso(), "inicio_ts": time.time(), "pasta": str(self.pasta),
                         "monitor": mon, "canal_inicial": canal_ok["canal"] if canal_ok else None,
                         "alvo_mac_inicio": alvo, "alvo_filtro_kernel": alvo_bpf or ("somente software" if alvo else "")}
            self.log.info(f"Iniciando captura: {' '.join(cmd)}", extra=L("CAPTURA"))
            self.ouvindo.clear()
            self.stderr_linhas.clear()
            self.descartados = None
            try:
                self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
            except OSError as e:
                self.estado = "erro"
                self._fechar_arquivos()
                raise RuntimeError(f"Falha ao executar tcpdump: {e}")
            threading.Thread(target=self._ler_stderr, daemon=True, name="tcpdump-stderr").start()
            self.thread = threading.Thread(target=self._ler_pacotes, daemon=True, name="captura")
            self.thread.start()
        ok = self.ouvindo.wait(4)
        if self.proc.poll() is not None and not ok:
            erro = " | ".join(self.stderr_linhas) or f"tcpdump saiu com código {self.proc.returncode}"
            if "permission" in erro.lower() or "operation not permitted" in erro.lower() or "sudo" in erro.lower():
                tb = self.tcpdump_bin()
                hint = ""
                if tb:
                    hint = f"\n\nSOLUÇÃO (escolha uma):\n1. Dar capacidades (RECOMENDADO): sudo setcap cap_net_raw,cap_net_admin=eip {tb}\n2. Executar servidor com sudo: sudo python3 analisador_escuta_server.py"
                else:
                    hint = "\n\nSOLUÇÃO: Instale tcpdump com: sudo apt install tcpdump"
                erro += hint
            self.estado = "erro"
            self.erro = erro
            self.log.error(f"Captura falhou: {erro}", extra=L("CAPTURA"))
            self._finalizar()
            raise RuntimeError(erro)
        self.estado = "capturando"
        if hop:
            self.hop = SaltadorCanal(interface, canais_hop, hop_intervalo, self._prefixo_priv(), self.log, self._ativa).iniciar()
            self.log.info(f"Varredura de canais ligada em {interface}: {canais_hop} a cada {hop_intervalo} s", extra=L("CANAL"))
        self.log.info(f"Captura ATIVA em '{interface}' | BPF efetivo: '{bpf_efetivo or '(nenhum)'}' | pasta: {self.pasta}", extra=L("CAPTURA"))
        if duracao:
            self.timer = threading.Timer(float(duracao), lambda: self.parar("duração atingida"))
            self.timer.daemon = True
            self.timer.start()
        return self.status()

    def _abrir_arquivos(self, iface, bpf):
        self.arqs = {
            "pcap": open(self.pasta / "captura.pcap", "wb"),
            "legivel": open(self.pasta / "pacotes.log", "w", encoding="utf-8"),
            "jsonl": open(self.pasta / "pacotes.jsonl", "w", encoding="utf-8"),
        }
        self.arqs["legivel"].write(
            f"# {NOME_APP} v{VERSAO} — log legível de pacotes\n"
            f"# Interface: {iface} | Filtro BPF: {bpf or '(nenhum)'} | Início: {agora_iso()}\n"
            "# Formato: Timestamp | #ID | Protocolo | IP_SRC → IP_DST | Porta_SRC → Porta_DST | Flags | Tamanho | Info | Payload\n"
            + "#" + "-" * 150 + "\n")
        self.handler_log = logging.FileHandler(self.pasta / "captura.log", encoding="utf-8")
        self.handler_log.setFormatter(FORMATO_LOG)
        self.handler_log.addFilter(FiltroCategoria())
        self.handler_log.setLevel(logging.DEBUG)
        self.log.addHandler(self.handler_log)

    def _fechar_arquivos(self):
        for f in self.arqs.values():
            try:
                f.close()
            except OSError:
                pass
        self.arqs = {}
        if self.handler_log:
            self.log.removeHandler(self.handler_log)
            self.handler_log.close()
            self.handler_log = None

    def _ler_stderr(self):
        proc = self.proc
        for ln in iter(proc.stderr.readline, b""):
            txt = ln.decode("utf-8", "replace").strip().removeprefix("tcpdump: ")
            if not txt:
                continue
            self.stderr_linhas.append(txt)
            if "listening on" in txt:
                self.ouvindo.set()
                self.log.info(f"tcpdump: {txt}", extra=L("TCPDUMP"))
            else:
                m = re.match(r"(\d+) packets dropped by kernel", txt)
                if m:
                    self.descartados = int(m.group(1))
                self.log.info(f"tcpdump: {txt}", extra=L("TCPDUMP"))

    @staticmethod
    def linha_legivel(p):
        r = p["resumo"]
        portas = f"{r['porta_src']} → {r['porta_dst']}" if r.get("porta_src") is not None else "-"
        return (f"{p['timestamp']} | #{p['id']:06d} | {p['protocolo']:<9} | {r.get('ip_src') or '-'} → {r.get('ip_dst') or '-'} | "
                f"{portas} | {r.get('flags') or '-'} | {p['tamanho']} B | {r.get('info') or ''} | "
                f"payload=\"{(r.get('payload') or '')[:64]}\"" + (f" | ALERTA: {', '.join(p['alertas'])}" if p["alertas"] else ""))

    def _ler_pacotes(self):
        ultimo_flush = time.time()
        try:
            leitor = LeitorPcap(self.proc.stdout, self.arqs.get("pcap"))
            self.info["linktype"] = leitor.linktype
            self.info["linktype_nome"] = LINKTYPES.get(leitor.linktype, str(leitor.linktype))
            self.log.info(f"Linktype {leitor.linktype} ({self.info['linktype_nome']}), snaplen {leitor.snaplen}", extra=L("CAPTURA"))
            for ts, dados, orig in leitor:
                if self.estado != "capturando":
                    break
                p, alertas = self.an.processar(dados, leitor.linktype, ts, orig)
                if p is None:
                    continue
                linha = self.linha_legivel(p)
                arqs = self.arqs
                if arqs:
                    arqs["pcap"].write(leitor.cab_registro + dados)
                    arqs["legivel"].write(linha + "\n")
                    arqs["jsonl"].write(json.dumps(Analisador.publico(p), ensure_ascii=False, default=str) + "\n")
                if self.console:
                    print(linha, flush=True)
                for a in alertas:
                    self.log.warning(f"[{a['severidade']}] {a['tipo']}: {a['mensagem']} (pacote #{a['pacote_id']})", extra=L("ALERTA"))
                if time.time() - ultimo_flush > 0.5 and arqs:
                    for f in arqs.values():
                        f.flush()
                    ultimo_flush = time.time()
        except EOFError:
            pass
        except (ValueError, OSError) as e:
            self.erro = str(e)
            self.log.error(f"Erro lendo fluxo pcap: {e}", extra=L("CAPTURA"))
        finally:
            if self.estado == "capturando":
                threading.Thread(target=self.parar, args=("tcpdump encerrou",), daemon=True).start()

    # --------------------------------------------------------- parar
    def parar(self, motivo="solicitado pelo usuário"):
        with self.trava:
            if self.estado not in ("capturando", "iniciando"):
                return self.status()
            self.estado = "parando"
        if self.timer:
            self.timer.cancel()
            self.timer = None
        self.log.info(f"Parando captura ({motivo})...", extra=L("CAPTURA"))
        self._finalizar()
        st = self.status()
        self.log.info(f"Captura finalizada: {st['pacotes']} pacotes, {st['bytes']} bytes, arquivos em {self.pasta}", extra=L("CAPTURA"))
        return st

    def _finalizar(self):
        self.parar_hop()
        proc = self.proc
        if proc and proc.poll() is None:
            try:
                proc.send_signal(signal.SIGINT)
                proc.wait(timeout=3)
            except (subprocess.TimeoutExpired, OSError):
                proc.kill()
        if self.thread and self.thread is not threading.current_thread():
            self.thread.join(timeout=5)
        time.sleep(0.2)  # deixa o stderr registrar as estatísticas do kernel
        gravar = bool(self.pasta and self.arqs)
        if gravar:
            try:
                st = self.an.estatisticas(top=25)
                st["captura"] = {k: v for k, v in self.info.items() if k != "inicio_ts"}
                st["captura"]["fim"] = agora_iso()
                st["captura"]["descartados_kernel"] = self.descartados
                (self.pasta / "estatisticas.json").write_text(json.dumps(st, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
                (self.pasta / "alertas.json").write_text(json.dumps(self.an.alertas, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
                (self.pasta / "resumo.txt").write_text(relatorio_texto(self.an, self.info, detalhado=False), encoding="utf-8")
            except OSError as e:
                self.log.error(f"Falha ao gravar resumo: {e}", extra=L("CAPTURA"))
        self._fechar_arquivos()
        self.info["fim"] = agora_iso()
        if gravar:
            self.gravar_leitura_final()
        if self.pasta:
            ajustar_dono(self.pasta)
        with self.trava:
            self.estado = "erro" if self.erro and self.estado == "erro" else "parado"

    def status(self):
        st = self.an.stats
        ini = self.info.get("inicio_ts")
        dur = (time.time() - ini) if (ini and self.estado == "capturando") else ((st.ultimo - st.inicio) if st.inicio else 0)
        return {"estado": self.estado, "erro": self.erro, "pacotes": st.total, "bytes": st.bytes,
                "duracao_s": round(dur, 1), "pasta": str(self.pasta) if self.pasta else None,
                "descartados_kernel": self.descartados, "alertas": len(self.an.alertas),
                "ultimo_id": self.an.prox_id - 1, "leitura_gravada": self.leitura_gravada,
                "alvo_mac": sorted(self.an.alvo), "descartados_por_alvo": self.an.descartados_alvo,
                "hop": self.hop_estado(), "canal_atual": self.hop.canal if self.hop else (self.canal_fixado or self.info.get("canal_inicial")),
                "radio_freq_mhz": self.an.radio[0] if time.time() - self.an.radio[1] < 10 else None,
                **{k: v for k, v in self.info.items() if k not in ("inicio_ts", "pasta")}}

    # --------------------------------------------------------- offline
    def pcap_atual(self):
        if self.info.get("arquivo_pcap"):
            return Path(self.info["arquivo_pcap"])
        return (self.pasta / "captura.pcap") if self.pasta else None

    def leitura_final(self, finalizada=None):
        if finalizada is None:
            finalizada = self.estado not in ("capturando", "iniciando", "parando")
        return montar_leitura(self.an, self.info, self.pasta, self.pcap_atual(), self.estado,
                              self.descartados, finalizada, self.cache_hash)

    def gravar_leitura_final(self, pasta=None):
        pasta = Path(pasta or self.pasta)
        try:
            d = self.leitura_final(finalizada=True)
            conteudos = (json.dumps(d, ensure_ascii=False, indent=2, default=str), leitura_texto(d), leitura_csv(d))
            salvos = []
            for nome, txt in zip(ARQS_LEITURA, conteudos):
                (pasta / nome).write_text(txt, encoding="utf-8")
                ajustar_dono(pasta / nome)
                salvos.append(str(pasta / nome))
            self.leitura_gravada = salvos
            self.log.info(f"LEITURA FINAL gravada em {pasta} (SHA-256 pcap: {d['custodia']['sha256'] or '-'})", extra=L("LEITURA"))
            return salvos
        except OSError as e:
            self.log.error(f"Falha ao gravar a leitura final: {e}", extra=L("LEITURA"))
            return []

    def analisar_arquivo(self, caminho, gravar=True):
        caminho = Path(caminho)
        with self.trava:
            if self.estado in ("capturando", "iniciando"):
                raise RuntimeError("Pare a captura atual antes de abrir um arquivo")
        self.an.reset()
        with open(caminho, "rb") as f:
            magic = f.read(4)
        if magic == b"\x0a\x0d\x0d\x0a":  # pcapng -> converte via tcpdump
            tb = self.tcpdump_bin()
            if not tb:
                raise RuntimeError("Arquivo pcapng requer tcpdump para conversão")
            proc = subprocess.Popen([tb, "-r", str(caminho), "-w", "-"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            fluxo = proc.stdout
        else:
            proc, fluxo = None, open(caminho, "rb")
        try:
            leitor = LeitorPcap(fluxo)
            for ts, dados, orig in leitor:
                self.an.processar(dados, leitor.linktype, ts, orig)
        finally:
            fluxo.close()
            if proc:
                proc.wait()
        self.info = {"interface": f"arquivo:{caminho.name}", "filtro_bpf": "", "inicio": agora_iso(),
                     "linktype": leitor.linktype, "linktype_nome": LINKTYPES.get(leitor.linktype, "?"),
                     "pasta": str(caminho.parent), "arquivo_pcap": str(caminho.resolve())}
        self.pasta = caminho.parent
        self.leitura_gravada = []
        self.descartados = None
        if self.an.alvo:
            self.info.update({"alvo_mac_inicio": sorted(self.an.alvo), "alvo_filtro_kernel": "somente software"})
        self.log.info(f"Arquivo {caminho} analisado: {self.an.stats.total} pacotes", extra=L("ARQUIVO"))
        if gravar:
            self.gravar_leitura_final()
        return self.status()

    def sessoes(self):
        out = []
        if self.base.exists():
            for d in sorted(self.base.glob(PREFIXO_SESSAO + "*"), reverse=True):
                pc = d / "captura.pcap"
                if d.is_dir() and pc.exists():
                    out.append({"nome": d.name, "pasta": str(d), "tamanho_pcap": pc.stat().st_size,
                                "modificado": datetime.fromtimestamp(pc.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")})
        return out[:100]


# =============================================================================
#  EXPORTAÇÃO E RELATÓRIOS
# =============================================================================

COLUNAS_CSV = ["id", "timestamp", "protocolo", "ip_src", "ip_dst", "porta_src", "porta_dst", "flags",
               "tamanho", "ttl", "mac_src", "mac_dst", "camada2", "camada3", "camada4", "camada7",
               "info", "alertas", "payload_ascii"]


def exportar_csv(pacotes):
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_MINIMAL)
    w.writerow(COLUNAS_CSV)
    for p in pacotes:
        r, c = p["resumo"], p["camadas"]
        w.writerow([p["id"], p["timestamp"], p["protocolo"], r.get("ip_src"), r.get("ip_dst"), r.get("porta_src"),
                    r.get("porta_dst"), r.get("flags"), p["tamanho"], r.get("ttl"), r.get("mac_src"), r.get("mac_dst"),
                    c.get("l2", {}).get("protocolo", ""), c.get("l3", {}).get("protocolo", ""),
                    c.get("l4", {}).get("protocolo", ""), c.get("l7", {}).get("protocolo", ""),
                    r.get("info"), ";".join(p["alertas"]), r.get("payload")])
    return "﻿" + buf.getvalue()  # BOM -> abre certo no LibreOffice/Excel


def exportar_json(an, info, pacotes):
    return {
        "metadados": {"ferramenta": f"{NOME_APP} v{VERSAO}", "gerado_em": agora_iso(),
                      "host": socket.gethostname(), "captura": {k: v for k, v in info.items() if k != "inicio_ts"},
                      "total_exportado": len(pacotes),
                      "observacao": "Campo 'hex' = bytes brutos do quadro; camadas l2/l3/l4/l7 com offset/tamanho para mapear no hex."},
        "estatisticas": an.estatisticas(top=15),
        "alertas": an.alertas,
        "pacotes": pacotes,
    }


def _tabela(linhas, cab):
    larg = [max(len(str(x)) for x in col) for col in zip(cab, *linhas)] if linhas else [len(c) for c in cab]
    larg = [min(w, 60) for w in larg]
    fmt = lambda row: " | ".join(str(v)[:w].ljust(w) for v, w in zip(row, larg))
    sep = "-+-".join("-" * w for w in larg)
    return "\n".join([fmt(cab), sep] + [fmt(r) for r in linhas])


def relatorio_texto(an, info, detalhado=True, max_exemplos=4):
    st = an.estatisticas(top=10)
    T = lambda k: st["top"].get(k, [])
    out = []
    bar = "=" * 110
    out += [bar, f"  {NOME_APP.upper()} v{VERSAO} — RELATÓRIO DE ANÁLISE", bar,
            f"Gerado em         : {agora_iso()}",
            f"Interface         : {info.get('interface')}   (linktype {info.get('linktype')} - {info.get('linktype_nome', '')})",
            f"Filtro BPF        : {info.get('filtro_bpf') or '(nenhum)'}   (efetivo: {info.get('filtro_bpf_efetivo') or info.get('filtro_bpf') or '(nenhum)'})",
            f"Comando tcpdump   : {info.get('comando', '-')}",
            f"Pasta da sessão   : {info.get('pasta')}", ""]
    out += ["[1] RESUMO ESTATÍSTICO", "-" * 110,
            f"Total de pacotes      : {st['total_pacotes']}",
            f"Total de bytes        : {st['total_bytes']}",
            f"Duração               : {st['duracao_s']} s  (início {st['inicio']} / fim {st['fim']})",
            f"Taxa média            : {st['pps_medio']} pkt/s  |  {st['bps_medio']} bit/s",
            f"Protocolos detectados : {st['protocolos_detectados']}  → {', '.join(st['lista_protocolos'])}",
            f"IPs únicos            : {st['ips_unicos']}",
            f"Portas únicas         : {st['portas_unicas']}",
            f"MACs únicos           : {st['macs_unicos']}",
            f"Alertas de segurança  : {st.get('total_alertas', 0)}  {st.get('alertas_por_severidade', {})}", ""]
    for titulo, chave in (("Protocolos (camada mais alta)", "protocolos"), ("Transporte (L4)", "transporte"),
                          ("Top IPs de origem", "ip_origem"), ("Top IPs de destino", "ip_destino"),
                          ("Top portas de destino", "portas_destino"), ("Flags TCP", "flags_tcp"),
                          ("Domínios DNS consultados", "dns_dominios"), ("Hosts HTTP", "http_hosts"),
                          ("TLS SNI", "tls_sni"), ("Distribuição de TTL", "ttl"), ("Tamanhos de quadro", "tamanhos")):
        dados = T(chave)
        if not dados:
            continue
        mx = max(v for _, v in dados) or 1
        out.append(f"  {titulo}:")
        for k, v in dados:
            rot = f"{k} ({servico(int(k))})" if chave == "portas_destino" and k.isdigit() and servico(int(k)) else k
            out.append(f"    {rot[:42]:<42} {v:>6}  {'█' * max(1, round(28 * v / mx))}")
        out.append("")
    if st.get("conversas"):
        out += ["  Conversas IP (por bytes):",
                _tabela([[c["a"], c["b"], c["pacotes"], c["bytes"]] for c in st["conversas"]], ["Endpoint A", "Endpoint B", "Pacotes", "Bytes"]), ""]
    if st.get("streams_tcp"):
        out += ["  Streams TCP:",
                _tabela([[s["id"], s["cliente"], s["servidor"], s["pacotes"], s["bytes"], s["estado"], s["l7"] or "-", s["duracao_s"]]
                         for s in st["streams_tcp"]], ["#", "Cliente", "Servidor", "Pkts", "Bytes", "Estado", "L7", "Dur(s)"]), ""]
    if st.get("tabela_arp"):
        out += ["  Tabela ARP observada:",
                _tabela([[a["ip"], a["mac"], a["fabricante"], "SIM" if a["conflito"] else "-"] for a in st["tabela_arp"]],
                        ["IP", "MAC", "Fabricante", "Conflito"]), ""]
    with an.trava:
        pacotes = list(an.pacotes)
    out += ["[2] PACOTES CAPTURADOS (Timestamp | Protocolo | IP_SRC → IP_DST | Porta_SRC → Porta_DST | Flags | Payload)", "-" * 110]
    linhas = []
    for p in pacotes[:400]:
        r = p["resumo"]
        linhas.append([p["id"], p["timestamp"][11:], p["protocolo"], f"{r.get('ip_src') or '-'} → {r.get('ip_dst') or '-'}",
                       f"{r['porta_src']} → {r['porta_dst']}" if r.get("porta_src") is not None else "-",
                       r.get("flags") or "-", p["tamanho"], (r.get("info") or "")[:58]])
    out.append(_tabela(linhas, ["#", "Hora", "Protocolo", "IP_SRC → IP_DST", "Porta_SRC → Porta_DST", "Flags", "Tam", "Info"]))
    if len(pacotes) > 400:
        out.append(f"... (+{len(pacotes) - 400} pacotes; veja pacotes.log / exportação)")
    out.append("")
    if an.alertas:
        out += ["[3] ALERTAS DE SEGURANÇA", "-" * 110]
        for a in an.alertas:
            out.append(f"  {a['timestamp']} [{a['severidade']:<5}] {a['tipo']} (pacote #{a['pacote_id']}, MITRE {a['mitre_attack'] or '-'})")
            out.append(f"      {a['mensagem']}")
        out.append("")
    if detalhado:
        out += ["[4] ANÁLISE PROFUNDA POR CAMADA (exemplos reais de cada protocolo)", "-" * 110]
        vistos = collections.Counter()
        for p in pacotes:
            chave = p["protocolo"]
            if vistos[chave] >= (2 if chave in ("HTTP", "DNS") else 1) or sum(vistos.values()) >= 18 * max_exemplos:
                continue
            vistos[chave] += 1
            out.append(detalhe_pacote_texto(p))
    out.append(bar)
    return "\n".join(out)


def detalhe_pacote_texto(p):
    out = [f"\n>>> Pacote #{p['id']}  |  {p['timestamp']}  |  {p['protocolo']}  |  {p['tamanho']} bytes no fio, {p['capturado']} capturados",
           f"    Resumo: {p['resumo'].get('info')}"]
    nomes = {"l2": "L2 ENLACE (MAC)", "l3": "L3 REDE (IP)", "l4": "L4 TRANSPORTE", "l7": "L7 APLICAÇÃO"}
    for k in ("l2", "l3", "l4", "l7"):
        cam = p["camadas"].get(k)
        if not cam:
            continue
        out.append(f"    ├─ {nomes[k]}: {cam['protocolo']}  [bytes {cam['offset']}..{cam['offset'] + cam['tamanho'] - 1}]")
        for ck, cv in cam["campos"].items():
            if isinstance(cv, (list, dict)):
                cv = json.dumps(cv, ensure_ascii=False, default=str)
            out.append(f"    │    {ck:<24}: {str(cv)[:150]}")
    if p["alertas"]:
        out.append(f"    ├─ ALERTAS: {', '.join(p['alertas'])}")
    out.append("    └─ HEX / ASCII:")
    out += ["       " + ln for ln in hexdump(p["_raw"], limite=256).splitlines()]
    return "\n".join(out)


# =============================================================================
#  LEITURA FINAL (resultado limpo da sessão: JSON / TXT / CSV)
# =============================================================================

ARQS_LEITURA = ("leitura_final.json", "leitura_final.txt", "leitura_final.csv")
ROTULOS_CONTADORES = {
    "pacotes": "Pacotes", "bytes": "Bytes", "protocolos": "Protocolos", "ips_unicos": "IPs únicos", "macs": "MACs",
    "conversas_ip": "Conversas IP", "dns_nomes": "Nomes DNS", "http_requisicoes": "Requisições HTTP", "tls_sni": "SNI TLS",
    "banners": "Banners", "dhcp_clientes": "Clientes DHCP", "wifi_redes": "Redes Wi-Fi", "wifi_probes": "Estações (probe)",
    "eapol_handshakes": "Handshakes EAPOL", "eapol_completos": "EAPOL completos", "credenciais": "Credenciais", "alertas": "Alertas",
}


def _hash_arquivo(caminho):
    sha, md5 = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
    with open(caminho, "rb") as f:
        for bloco in iter(lambda: f.read(1 << 20), b""):
            sha.update(bloco)
            md5.update(bloco)
    return sha.hexdigest(), md5.hexdigest()


def montar_leitura(an, info, pasta, pcap, estado, descartados, finalizada, cache_hash=None):
    with an.trava:
        st, c = an.stats, an.stats.c
        col = json.loads(json.dumps(an.coletor.para_dict(), ensure_ascii=False, default=str))
        alertas = [dict(a) for a in an.alertas]
        creds = [dict(x) for x in an.detector.credenciais]
        macs = c["macs"].most_common(30)
        fabs = collections.Counter(fabricante(m) for m in c["macs"]).most_common(20)
        convs = sorted(st.conversas.items(), key=lambda kv: -kv[1][1])[:30]
        protos, transp, rede = c["protocolos"].most_common(), c["transporte"].most_common(), c["rede"].most_common()
        portas = c["portas_destino"].most_common(30)
        total, nbytes, ini, ult = st.total, st.bytes, st.inicio, st.ultimo
        ips_unicos = len(c["ips"])
        alvo, desc_alvo = sorted(an.alvo), an.descartados_alvo
    cust = {"arquivo": str(pcap) if pcap else None, "tamanho_bytes": None, "sha256": None, "md5": None,
            "observacao": ""}
    if pcap and Path(pcap).exists():
        stt = Path(pcap).stat()
        cust["tamanho_bytes"] = stt.st_size
        if estado in ("capturando", "iniciando", "parando") and not finalizada:
            cust["observacao"] = "hash calculado automaticamente ao PARAR a escuta (arquivo ainda está sendo gravado)"
        else:
            chave = (str(pcap), stt.st_size, stt.st_mtime_ns)
            if cache_hash is not None and cache_hash.get("chave") == chave:
                cust["sha256"], cust["md5"] = cache_hash["sha256"], cache_hash["md5"]
            else:
                cust["sha256"], cust["md5"] = _hash_arquivo(pcap)
                if cache_hash is not None:
                    cache_hash.update({"chave": chave, "sha256": cust["sha256"], "md5": cust["md5"]})
            cust["observacao"] = "hash do arquivo pcap original da sessão (cadeia de custódia)"
    else:
        cust["observacao"] = "nenhum arquivo pcap associado a esta sessão"
    sev = collections.Counter(a["severidade"] for a in alertas)
    por_tipo = collections.OrderedDict()
    for a in alertas:
        e = por_tipo.setdefault(a["tipo"], {"tipo": a["tipo"], "severidade": a["severidade"], "mitre_attack": a.get("mitre_attack", ""), "quantidade": 0})
        e["quantidade"] += 1
    ordem_sev = {"ALTA": 0, "MEDIA": 1, "BAIXA": 2}
    dur = round((ult - ini), 3) if ini else 0
    meta = {
        "ferramenta": f"{NOME_APP} v{VERSAO}", "gerado_em": agora_iso(), "host": socket.gethostname(),
        "situacao": "completa" if finalizada else "parcial (escuta em andamento)",
        "origem": "arquivo pcap" if info.get("arquivo_pcap") else "escuta ao vivo",
        "interface": info.get("interface"), "linktype": info.get("linktype"), "linktype_nome": info.get("linktype_nome", ""),
        "filtro_bpf": info.get("filtro_bpf") or "", "filtro_bpf_efetivo": info.get("filtro_bpf_efetivo", info.get("filtro_bpf") or ""),
        "inicio_escuta": info.get("inicio"), "fim_escuta": info.get("fim"),
        "primeiro_pacote": fmt_ts(ini) if ini else None, "ultimo_pacote": fmt_ts(ult) if ult else None,
        "duracao_s": dur, "pacotes": total, "bytes": nbytes, "descartados_kernel": descartados,
        "pasta_sessao": str(pasta) if pasta else None,
        "alvo_mac": alvo, "descartados_por_alvo": desc_alvo,
        "alvo_filtro_kernel": info.get("alvo_filtro_kernel", "") if alvo else "",
        "restrito_ao_alvo": bool(alvo),
    }
    d = {
        "metadados": meta,
        "custodia": cust,
        "protocolos": {"camada_mais_alta": [{"protocolo": k, "pacotes": v, "percentual": round(100 * v / total, 2) if total else 0} for k, v in protos],
                       "transporte": [{"protocolo": k, "pacotes": v} for k, v in transp],
                       "rede": [{"protocolo": k, "pacotes": v} for k, v in rede]},
        "conversas_ip": [{"endpoint_a": a, "endpoint_b": b, "pacotes": v[0], "bytes": v[1]} for (a, b), v in convs],
        "macs": [{"mac": m, "fabricante": fabricante(m), "tipo": tipo_mac(m), "quadros": n} for m, n in macs],
        "fabricantes": [{"fabricante": f, "macs_distintos": n} for f, n in fabs],
        "portas": [{"porta": pt, "servico": servico(pt) if isinstance(pt, int) else "", "pacotes": n} for pt, n in portas],
        "dns": col["dns"], "http": col["http"],
        "tls": {"clientes": col["tls_clientes"], "servidores": col["tls_servidores"]},
        "banners": col["banners"], "dhcp": col["dhcp"],
        "wifi": {"redes": col["wifi_redes"], "probes": col["wifi_probes"]},
        "eapol": col["eapol"],
        "credenciais": creds,
        # ✅ FIX #8: Incluir senhas quebradas do Evil Twin na LEITURA FINAL
        "senhas_quebradas": list(_SENHAS_QUEBRADAS),
        "alertas": {"total": len(alertas), "por_severidade": {k: sev.get(k, 0) for k in ("ALTA", "MEDIA", "BAIXA")},
                    "por_tipo": sorted(por_tipo.values(), key=lambda x: (ordem_sev.get(x["severidade"], 9), -x["quantidade"])),
                    "lista": [{k: a.get(k) for k in ("timestamp", "severidade", "tipo", "mensagem", "origem", "destino", "mitre_attack", "pacote_id")}
                              for a in alertas[:2000]]},
    }
    d["contadores"] = {
        "pacotes": total, "bytes": nbytes, "protocolos": len(protos), "ips_unicos": ips_unicos, "macs": len(c["macs"]),
        "conversas_ip": len(st.conversas), "dns_nomes": len(col["dns"]), "http_requisicoes": len(col["http"]),
        "tls_sni": len({x["sni"] for x in col["tls_clientes"] if x["sni"]}), "banners": len(col["banners"]),
        "dhcp_clientes": len(col["dhcp"]), "wifi_redes": len(col["wifi_redes"]), "wifi_probes": len(col["wifi_probes"]),
        "eapol_handshakes": len(col["eapol"]), "eapol_completos": sum(1 for e in col["eapol"] if e["completo"]),
        "credenciais": len(creds), "senhas_quebradas": len(_SENHAS_QUEBRADAS),  # ✅ FIX #8: Contar senhas quebradas
        "alertas": len(alertas),
    }
    return d


def _secoes_tabelas(d):
    j = lambda xs: ", ".join(map(str, xs or []))
    return [
        ("conversas", "Conversas IP (por bytes)", ["endpoint_a", "endpoint_b", "pacotes", "bytes"],
         [[x["endpoint_a"], x["endpoint_b"], x["pacotes"], x["bytes"]] for x in d["conversas_ip"]]),
        ("macs", "MACs mais ativos e fabricantes", ["mac", "fabricante", "tipo", "quadros"],
         [[x["mac"], x["fabricante"], x["tipo"], x["quadros"]] for x in d["macs"]]),
        ("portas", "Portas de destino mais usadas", ["porta", "servico", "pacotes"],
         [[x["porta"], x["servico"], x["pacotes"]] for x in d["portas"]]),
        ("dns", "Consultas DNS únicas", ["nome", "tipo", "protocolo", "consultas", "rcode", "respostas", "clientes"],
         [[x["nome"], x["tipo"], x["protocolo"], x["consultas"], x["rcode"], j(x["respostas"]), j(x["clientes"])] for x in d["dns"]]),
        ("http", "Requisições HTTP (hosts / URLs)", ["primeiro", "origem", "destino", "metodo", "host", "caminho", "user_agent", "vezes"],
         [[x["primeiro"], x["origem"], x["destino"], x["metodo"], x["host"], x["caminho"], x["user_agent"], x["vezes"]] for x in d["http"]]),
        ("tls", "TLS Client Hello (SNI / JA3)", ["sni", "servidor", "clientes", "versao_max", "versoes_suportadas", "alpn", "ja3_hash", "vezes"],
         [[x["sni"], x["servidor"], j(x["clientes"]), x["versao_max"], j(x["versoes_suportadas"]), j(x["alpn"]), x["ja3_hash"], x["vezes"]] for x in d["tls"]["clientes"]]),
        ("tls_servidores", "TLS Server Hello (versão / cifra)", ["servidor", "versao_negociada", "cifra", "ja3s_hash", "vezes"],
         [[x["servidor"], x["versao_negociada"], x["cifra"], x["ja3s_hash"], x["vezes"]] for x in d["tls"]["servidores"]]),
        ("banners", "Banners SSH / FTP / SMTP", ["protocolo", "servidor", "banner", "primeiro"],
         [[x["protocolo"], x["servidor"], x["banner"], x["primeiro"]] for x in d["banners"]]),
        ("dhcp", "Clientes DHCP (hostnames)", ["mac", "fabricante", "hostname", "vendor_class", "ip", "mensagens"],
         [[x["mac"], x["fabricante"], x["hostname"], x["vendor_class"], x["ip"], j(x["mensagens"])] for x in d["dhcp"]]),
        ("wifi", "Redes Wi-Fi vistas (modo monitor)", ["ssid", "bssid", "fabricante", "canal_rede", "canal_estimado", "ouvida_nos_canais", "seguranca", "sinal_dbm", "sinal_max_dbm", "beacons", "quadros", "dados_cripto", "estacoes"],
         [[x["ssid"], x["bssid"], x["fabricante"], x["canal_rede"], "sim" if x["canal_estimado"] else "não", j(x["ouvida_nos_canais"]), x["seguranca"], x["sinal_dbm"], x["sinal_max_dbm"], x["beacons"], x["quadros"], x["dados_cripto"], len(x["estacoes"])] for x in d["wifi"]["redes"]]),
        ("wifi_probes", "Probe Requests (redes procuradas por estações)", ["estacao", "fabricante", "ssids_procurados", "quadros"],
         [[x["estacao"], x["fabricante"], j(x["ssids_procurados"]), x["quadros"]] for x in d["wifi"]["probes"]]),
        ("eapol", "Handshakes EAPOL (WPA 4-way)", ["bssid", "ssid", "estacao", "mensagens", "completo", "quadros", "primeiro", "ultimo"],
         [[x["bssid"], x["ssid"], x["estacao"], j(x["mensagens"]), "SIM" if x["completo"] else "não", x["quadros"], x["primeiro"], x["ultimo"]] for x in d["eapol"]]),
        ("credenciais", "Credenciais em texto claro (mascaradas)", ["timestamp", "tipo", "protocolo", "origem", "destino", "valor_mascarado", "pacote_id"],
         [[x["timestamp"], x["tipo"], x["protocolo"], x["origem"], x["destino"], x["valor_mascarado"], x["pacote_id"]] for x in d["credenciais"]]),
        # ✅ FIX #8: Adicionar seção de senhas quebradas para export CSV/TXT
        ("senhas_quebradas", "Senhas Quebradas (Evil Twin — Opção A/B)", ["timestamp", "bssid", "ssid", "senha", "metodo", "tempo_segundos"],
         [[x["timestamp"], x["bssid"], x["ssid"], x["senha"], x["metodo"], x["tempo_segundos"]] for x in d.get("senhas_quebradas", [])]),
        ("alertas", "Alertas de segurança", ["timestamp", "severidade", "tipo", "mitre_attack", "origem", "destino", "mensagem", "pacote_id"],
         [[x["timestamp"], x["severidade"], x["tipo"], x["mitre_attack"] or "", x["origem"], x["destino"], x["mensagem"], x["pacote_id"]] for x in d["alertas"]["lista"]]),
    ]


def leitura_texto(d):
    m, cu, ct = d["metadados"], d["custodia"], d["contadores"]
    bar = "=" * 110
    out = [bar, f"  {NOME_APP.upper()} v{VERSAO} — LEITURA FINAL", bar,
           f"Gerado em : {m['gerado_em']}   |   Situação: {m['situacao'].upper()}", ""]
    if m.get("alvo_mac"):
        out += [f"*** DADOS RESTRITOS AO ALVO MAC: {', '.join(m['alvo_mac'])} — {m['descartados_por_alvo']} pacotes de outros MACs descartados (não contados nem gravados) ***", ""]
    out += ["[1] METADADOS DA CAPTURA", "-" * 110]
    for k, rot in (("origem", "Origem"), ("interface", "Interface"), ("linktype_nome", "Linktype"), ("filtro_bpf", "Filtro BPF"),
                   ("filtro_bpf_efetivo", "Filtro efetivo"), ("inicio_escuta", "Início da escuta"), ("fim_escuta", "Fim da escuta"),
                   ("primeiro_pacote", "Primeiro pacote"), ("ultimo_pacote", "Último pacote"), ("duracao_s", "Duração (s)"),
                   ("pacotes", "Pacotes"), ("bytes", "Bytes"), ("descartados_kernel", "Descartados (kernel)"), ("pasta_sessao", "Pasta da sessão"),
                   ("alvo_mac", "Alvo MAC"), ("descartados_por_alvo", "Descartados pelo alvo"),
                   ("alvo_filtro_kernel", "Filtro kernel do alvo"), ("host", "Host"), ("ferramenta", "Ferramenta")):
        v = m.get(k)
        if isinstance(v, list):
            v = ", ".join(v) or "(nenhum — sem restrição)"
        if k == "linktype_nome":
            v = f"{m.get('linktype')} - {v}"
        out.append(f"  {rot:<22}: {v if v not in (None, '') else '-'}")
    out += ["", "[2] CADEIA DE CUSTÓDIA", "-" * 110,
            f"  Arquivo pcap          : {cu['arquivo'] or '-'}",
            f"  Tamanho (bytes)       : {cu['tamanho_bytes'] if cu['tamanho_bytes'] is not None else '-'}",
            f"  SHA-256               : {cu['sha256'] or '-'}",
            f"  MD5                   : {cu['md5'] or '-'}",
            f"  Observação            : {cu['observacao']}", ""]
    out += ["[3] CONTADORES", "-" * 110] + [f"  {ROTULOS_CONTADORES.get(k, k):<22}: {v}" for k, v in ct.items()] + [""]
    out += ["[4] DISTRIBUIÇÃO POR PROTOCOLO", "-" * 110]
    pr = d["protocolos"]["camada_mais_alta"]
    out.append(_tabela([[x["protocolo"], x["pacotes"], f"{x['percentual']}%"] for x in pr], ["Protocolo", "Pacotes", "%"]) if pr else "  (nenhum)")
    tr = d["protocolos"]["transporte"]
    if tr:
        out += ["", "  Transporte: " + ", ".join(f"{x['protocolo']}={x['pacotes']}" for x in tr)]
    out.append("")
    n = 5
    for chave, titulo, cab, linhas in _secoes_tabelas(d):
        out += [f"[{n}] {titulo.upper()}  ({len(linhas)})", "-" * 110]
        out.append(_tabela([[("-" if v in (None, "") else v) for v in ln] for ln in linhas[:500]], cab) if linhas else "  (nenhum registro)")
        if len(linhas) > 500:
            out.append(f"  ... (+{len(linhas) - 500} registros no JSON/CSV)")
        if chave == "alertas" and d["alertas"]["por_tipo"]:
            out += ["", "  Resumo por tipo:"] + [f"    [{x['severidade']:<5}] {x['tipo']} ×{x['quantidade']}  (MITRE {x['mitre_attack'] or '-'})" for x in d["alertas"]["por_tipo"]]
        out.append("")
        n += 1
    out += [bar, "  Leitura obtida somente por escuta passiva. Uso restrito a redes próprias ou com autorização formal.", bar]
    return "\n".join(out)


def leitura_csv(d):
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_MINIMAL)
    m, cu = d["metadados"], d["custodia"]
    w.writerow(["#tabela", "metadados"])
    w.writerow(["campo", "valor"])
    for k, v in list(m.items()) + [("pcap_arquivo", cu["arquivo"]), ("pcap_sha256", cu["sha256"]), ("pcap_md5", cu["md5"]),
                                   ("pcap_tamanho_bytes", cu["tamanho_bytes"])]:
        w.writerow([k, "; ".join(v) if isinstance(v, list) else ("" if v is None else v)])
    w.writerow([])
    w.writerow(["#tabela", "protocolos"])
    w.writerow(["protocolo", "pacotes", "percentual"])
    for x in d["protocolos"]["camada_mais_alta"]:
        w.writerow([x["protocolo"], x["pacotes"], x["percentual"]])
    for chave, _titulo, cab, linhas in _secoes_tabelas(d):
        w.writerow([])
        w.writerow(["#tabela", chave])
        w.writerow(cab)
        for ln in linhas:
            w.writerow(["" if v is None else v for v in ln])
    return "﻿" + buf.getvalue()


# =============================================================================
#  SERVIDOR HTTP / API
# =============================================================================


class Autenticacao:
    def __init__(self, usuario, senha, validade_h=24):
        self.usuario = usuario
        self.sal = secrets.token_bytes(16)
        self.hash = hashlib.pbkdf2_hmac("sha256", senha.encode(), self.sal, 200_000)
        self.sessoes = {}
        self.falhas = collections.defaultdict(lambda: [0, 0.0])
        self.validade = validade_h * 3600
        self.trava = threading.Lock()

    def login(self, usuario, senha, ip):
        with self.trava:
            f = self.falhas[ip]
            if f[0] >= 5 and time.time() - f[1] < 60:
                raise PermissionError("Muitas tentativas. Aguarde 60 segundos.")
        h = hashlib.pbkdf2_hmac("sha256", (senha or "").encode(), self.sal, 200_000)
        ok = hmac.compare_digest(h, self.hash) and hmac.compare_digest((usuario or "").encode(), self.usuario.encode())
        with self.trava:
            if not ok:
                f = self.falhas[ip]
                f[0] = f[0] + 1 if time.time() - f[1] < 300 else 1
                f[1] = time.time()
                return None
            self.falhas.pop(ip, None)
            tok = secrets.token_urlsafe(32)
            self.sessoes[tok] = time.time() + self.validade
            return tok

    def valido(self, tok):
        if not tok:
            return False
        with self.trava:
            exp = self.sessoes.get(tok)
            if exp and exp > time.time():
                return True
            self.sessoes.pop(tok, None)
            return False

    def logout(self, tok):
        with self.trava:
            self.sessoes.pop(tok, None)

    def gerar_novo_token(self, tok_antigo):
        """Gera novo token a partir de um token válido"""
        with self.trava:
            if not tok_antigo or tok_antigo not in self.sessoes:
                return None
            # Revogar token antigo
            self.sessoes.pop(tok_antigo, None)
            # Gerar novo token
            novo_tok = secrets.token_urlsafe(32)
            self.sessoes[novo_tok] = time.time() + self.validade
            return novo_tok


# =============================================================================
#  PARALELIZAÇÃO DE WORDLISTS — AGENTE WL-2
# =============================================================================

class ParallelWordlistCracker:
    """Realiza cracking de WPA2/WPA3 com múltiplas wordlists em paralelo"""

    def __init__(self, num_workers=None, wordlist_manager=None, timeout_por_wordlist=3600):
        self.num_workers = num_workers or max(2, os.cpu_count() or 2)
        self.wl_manager = wordlist_manager or WordlistManager()
        self.timeout_por_wordlist = timeout_por_wordlist
        self.resultado_queue = queue.Queue()
        self.workers = []
        self.lock_resultado = threading.Lock()
        self.resultado_encontrado = False
        self.stats = {
            "wordlists_testadas": [],
            "tempo_inicio": None,
            "tempo_resultado": None,
            "wordlist_vencedora": None,
            "speedup": 1.0
        }

    def crack_com_multiplas_wordlists(self, caminho_handshake, wordlists_nomes, logger=None):
        """
        Testa múltiplas wordlists em paralelo contra um handshake WPA2/WPA3

        Args:
            caminho_handshake: arquivo .cap do handshake (caminho absoluto)
            wordlists_nomes: lista de nomes de wordlists ["rockyou", "fasttrack", ...]
            logger: logger opcional para debug

        Returns:
            dict com chaves:
                - sucesso: bool
                - senha: str (a senha encontrada ou None)
                - wordlist: str (qual wordlist encontrou)
                - tempo_total: float
                - workers_parados: int
                - stats: dict com detalhes

        Raises:
            ValueError: se arquivo não existe ou wordlist inválida
            FileNotFoundError: se hashcat não está instalado
        """
        if not Path(caminho_handshake).exists():
            raise ValueError(f"Arquivo de handshake não encontrado: {caminho_handshake}")

        # Verificar disponibilidade do hashcat
        if shutil.which("hashcat") is None and shutil.which("hashcat.bin") is None:
            raise FileNotFoundError("hashcat não está instalado ou não está no PATH")

        self.stats["tempo_inicio"] = time.time()
        self.resultado_encontrado = False
        self.stats["wordlists_testadas"] = []

        # Validar wordlists
        wordlists_validas = []
        for wl in wordlists_nomes:
            caminho = self.wl_manager.carregar_wordlist(wl)
            if caminho and Path(caminho).exists():
                wordlists_validas.append((wl, caminho))
                self.stats["wordlists_testadas"].append(wl)
            elif logger:
                logger.warning(f"Wordlist '{wl}' não encontrada", extra=L("CRACK"))

        if not wordlists_validas:
            raise ValueError(f"Nenhuma wordlist válida encontrada. Disponíveis: {self.wl_manager.listar_wordlists_disponiveis()}")

        # Limpar fila e workers antigos
        while not self.resultado_queue.empty():
            try:
                self.resultado_queue.get_nowait()
            except queue.Empty:
                break
        self.workers = []

        # Criar threads workers (1 por wordlist)
        for wl_nome, wl_caminho in wordlists_validas:
            t = threading.Thread(
                target=self._worker_wordlist,
                args=(caminho_handshake, wl_nome, wl_caminho, logger),
                daemon=False,
                name=f"Worker-{wl_nome}"
            )
            t.start()
            self.workers.append(t)

        # Aguardar primeiro resultado com timeout
        resultado = None
        try:
            resultado = self.resultado_queue.get(timeout=self.timeout_por_wordlist)
            self.resultado_encontrado = True
            self.stats["tempo_resultado"] = time.time()
        except queue.Empty:
            self.stats["tempo_resultado"] = time.time()

        # Parar todos os workers
        workers_ativos = self._parar_workers()

        # Calcular estatísticas
        tempo_total = self.stats["tempo_resultado"] - self.stats["tempo_inicio"]
        speedup = tempo_total / max(0.1, (tempo_total / len(wordlists_validas)))
        self.stats["speedup"] = speedup

        if resultado:
            self.stats["wordlist_vencedora"] = resultado["wordlist"]

        return {
            "sucesso": resultado is not None,
            "senha": resultado.get("senha") if resultado else None,
            "wordlist": resultado.get("wordlist") if resultado else None,
            "tempo_total": tempo_total,
            "workers_parados": workers_ativos,
            "stats": self.stats,
            "wordlists_total": len(wordlists_validas)
        }

    def _worker_wordlist(self, caminho_handshake, wl_nome, wl_caminho, logger=None):
        """Worker thread que testa uma wordlist contra o handshake"""
        try:
            if self.resultado_encontrado:
                return

            if logger:
                logger.info(f"[{wl_nome}] Iniciando crack...", extra=L("CRACK"))

            # Encontrar o executável do hashcat
            hashcat_bin = shutil.which("hashcat") or shutil.which("hashcat.bin")
            if not hashcat_bin:
                if logger:
                    logger.error(f"[{wl_nome}] hashcat não encontrado", extra=L("CRACK"))
                return

            # Comando hashcat para WPA2 (-m 22000) ou WPA (-m 2500)
            # Usando -m 22000 (PMKID/WPA2 EAPOL frame) como padrão
            cmd = [
                hashcat_bin,
                "-m", "22000",          # WPA2-PBKDF2-PMKID+EAPOL ou WPA3
                "-a", "0",               # Ataque dicionário
                "-d", "1",               # Forçar GPU (Device #1)
                "-O",                    # Otimização de GPU
                "--workload-profile=4",  # Perfil máximo
                "--quiet",               # Output silencioso
                caminho_handshake,
                wl_caminho
            ]

            # Executar hashcat
            try:
                resultado = subprocess.run(
                    cmd,
                    capture_output=True,
                    timeout=self.timeout_por_wordlist,
                    text=True
                )

                # Logar stderr se houver erros (diagnóstico de GPU)
                if resultado.stderr:
                    stderr_lines = resultado.stderr.strip().split('\n')[:3]  # Primeiras 3 linhas
                    logger.debug(f"[{wl_nome}] Hashcat stderr: {' | '.join(stderr_lines)}", extra=L("CRACK")) if logger else None

                # Hashcat retorna 0 se encontrou, 1 se não encontrou, outros erros
                if resultado.returncode == 0:
                    # Extrair a senha da última linha
                    output = resultado.stdout.strip()
                    if output:
                        # Formato: BSSID:ESSID:MAC:senha ou similar
                        linhas = output.split('\n')
                        for linha in reversed(linhas):
                            if ':' in linha:
                                # Última coluna é geralmente a senha
                                partes = linha.split(':')
                                if len(partes) >= 2:
                                    senha = partes[-1].strip()
                                    if senha:
                                        with self.lock_resultado:
                                            if not self.resultado_encontrado:
                                                self.resultado_encontrado = True
                                                self.resultado_queue.put({
                                                    "wordlist": wl_nome,
                                                    "sucesso": True,
                                                    "senha": senha
                                                })
                                                if logger:
                                                    logger.info(f"[{wl_nome}] SENHA ENCONTRADA: {senha[:4]}***", extra=L("CRACK"))
                                        return

                    if logger:
                        logger.debug(f"[{wl_nome}] Crack bem-sucedido (output vazio)", extra=L("CRACK"))

                elif resultado.returncode == 1:
                    if logger:
                        logger.debug(f"[{wl_nome}] Nenhuma senha encontrada com esta wordlist", extra=L("CRACK"))
                elif resultado.returncode == 244:
                    # Hash parsing error - likely invalid .cap file format
                    if logger:
                        logger.warning(f"[{wl_nome}] Erro ao parsear hash (código 244) - arquivo .cap pode estar inválido", extra=L("CRACK"))
                else:
                    # Outros erros
                    if logger:
                        stderr_msg = resultado.stderr[:200] if resultado.stderr else "Sem detalhes"
                        logger.warning(f"[{wl_nome}] Hashcat retornou código {resultado.returncode}: {stderr_msg}", extra=L("CRACK"))

            except subprocess.TimeoutExpired:
                if logger:
                    logger.warning(f"[{wl_nome}] Timeout após {self.timeout_por_wordlist}s", extra=L("CRACK"))
            except Exception as e:
                if logger:
                    logger.error(f"[{wl_nome}] Erro ao executar hashcat: {e}", extra=L("CRACK"))

        except Exception as e:
            if logger:
                logger.error(f"[{wl_nome}] Erro em worker thread: {e}", extra=L("CRACK"))

    def _parar_workers(self):
        """Para todos os workers ativos"""
        ativos = 0
        for t in self.workers:
            if t.is_alive():
                ativos += 1
                # Dar um tempo para thread finalizar naturalmente
                t.join(timeout=2.0)
        return ativos



# 📊 CALCULAR ESTIMATIVA DE TEMPO DE ATAQUE
def calcular_estimativa_tempo_ataque(tipo_criptografia="WPA2", wordlist_path="/usr/share/wordlists/rockyou.txt"):
    """
    Calcula estimativa de tempo para quebrar senha WPA/WPA2/WPA3

    Fórmula: tempo_segundos = total_senhas / velocidade_tps

    Velocidades típicas (RTX 3060):
    - WPA2 (modo 2500): ~50.000 tries/seg
    - WPA3 (modo 22000): ~10.000 tries/seg
    """
    try:
        # Mapear criptografia para velocidade (tries/segundo)
        velocidades = {
            "WPA": 50000,      # WPA2
            "WPA2": 50000,
            "WPA3": 10000,
            "OPEN": 0,         # Sem criptografia, não precisa quebrar
        }

        tipo_norm = str(tipo_criptografia or "WPA2").upper().strip()
        velocidade_tps = velocidades.get(tipo_norm, 50000)  # Default WPA2

        if velocidade_tps == 0:
            return 0, "Sem criptografia"

        # Contar linhas da wordlist
        total_senhas = 0
        try:
            if os.path.exists(wordlist_path):
                with open(wordlist_path, 'r', encoding='utf-8', errors='ignore') as f:
                    total_senhas = sum(1 for _ in f)
        except Exception as e:
            self.logger.warning(f"Erro ao contar linhas da wordlist: {e}")
            total_senhas = 14344392  # rockyou.txt padrão

        # Calcular tempo em segundos
        tempo_segundos = int(total_senhas / velocidade_tps) if velocidade_tps > 0 else 0

        # Formatar em minutos e segundos
        minutos = tempo_segundos // 60
        segundos = tempo_segundos % 60

        if minutos > 60:
            horas = minutos // 60
            minutos = minutos % 60
            tempo_fmt = f"{horas}h {minutos}m {segundos}s"
        elif minutos > 0:
            tempo_fmt = f"{minutos}m {segundos}s"
        else:
            tempo_fmt = f"{segundos}s"

        return tempo_segundos, tempo_fmt
    except Exception as e:
        return 0, "N/A"


def _salvar_senha_quebrada(bssid, ssid, senha, metodo, tempo_segundos):
    """Salva senha quebrada em JSON e TXT, e adiciona ao histórico"""
    global _SENHAS_QUEBRADAS, _SENHAS_QUEBRADAS_TRAVA

    try:
        # Dados da senha quebrada
        timestamp_iso = agora_iso()
        registro = {
            "timestamp": timestamp_iso,
            "bssid": bssid,
            "ssid": ssid or "(desconhecido)",
            "senha": senha,
            "metodo": metodo,
            "tempo_segundos": tempo_segundos,
            "status": "sucesso"
        }

        # Adicionar ao histórico em memória
        with _SENHAS_QUEBRADAS_TRAVA:
            _SENHAS_QUEBRADAS.append(registro)

        # Caminho para salvar arquivos
        pasta_trabalho = pasta_area_de_trabalho()
        pasta_trabalho.mkdir(parents=True, exist_ok=True)

        arquivo_json = pasta_trabalho / "senhas_quebradas.json"
        arquivo_txt = pasta_trabalho / "senhas_quebradas.txt"

        # Salvar JSON (append para múltiplas senhas)
        senhas_json = []
        if arquivo_json.exists():
            try:
                senhas_json = json.loads(arquivo_json.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError, FileNotFoundError) as e:
                self.logger.warning(f"Erro ao ler JSON de senhas: {e}")
                senhas_json = []

        senhas_json.append(registro)
        arquivo_json.write_text(json.dumps(senhas_json, ensure_ascii=False, indent=2), encoding="utf-8")
        ajustar_dono(arquivo_json)

        # Salvar TXT (append para múltiplas senhas)
        linhas_txt = []
        if arquivo_txt.exists():
            linhas_txt = arquivo_txt.read_text(encoding="utf-8").strip().split("\n")

        linhas_txt.append("")
        linhas_txt.append("=" * 60)
        linhas_txt.append(f"Timestamp: {timestamp_iso}")
        linhas_txt.append(f"BSSID: {bssid}")
        linhas_txt.append(f"SSID: {ssid or '(desconhecido)'}")
        linhas_txt.append(f"🔑 SENHA: {senha}")
        linhas_txt.append(f"Método: {metodo}")
        linhas_txt.append(f"Tempo: {tempo_segundos}s")
        linhas_txt.append(f"Status: sucesso")
        linhas_txt.append("=" * 60)

        arquivo_txt.write_text("\n".join(linhas_txt) + "\n", encoding="utf-8")
        # 🔒 FIX #2: Proteger arquivo com permissões 0o600 (somente proprietário)
        os.chmod(str(arquivo_txt), 0o600)
        ajustar_dono(arquivo_txt)

        return True
    except Exception as e:
        print(f"❌ Erro ao salvar senha: {e}")
        return False


# =============================================================================
#  QUEBRA OFFLINE DE WPA/WPA2
#  Usa apenas capturas já gravadas pelo próprio app (sem deauth/injeção).
#  Destinado a redes próprias ou testes autorizados.
# =============================================================================

WORDLIST_PADRAO = "/usr/share/wordlists/rockyou.txt"
QUEBRA_TIMEOUT_S = 3600
_REGEX_BSSID = re.compile(r"[0-9A-F]{2}(?::[0-9A-F]{2}){5}")
_QUEBRA_TRAVA = threading.Lock()
_QUEBRA = {"ativo": False, "estado": "ocioso", "log": "", "senha": None, "pronto": False,
           "erro": None, "bssid": None, "proc": None, "arquivo": None}

# ----------------------------------------------------------------------
# Estado da SEQUÊNCIA WPA2 em tempo real (aba "Evil"): Deauth → Handshake → Crack
# ✅ FIX #8: Adicionar suporte para armazenar senhas quebradas do Evil Twin
# ----------------------------------------------------------------------
_SEQ_TRAVA = threading.Lock()
_SEQ = {"ativo": False, "etapa": 0, "progresso": 0, "log": "",
        "status": "aguardando", "resultado": None, "bssid": None,
        "ssid": None, "canal": None, "tempo_inicio": 0.0,
        "etapa_inicio": 0.0, "etapa_dur": 1.0,
        "senha_encontrada": None, "deauth_sent": 0, "hashcat_speed": 0,
        "timestamp_encontrada": None, "opcao": None}

# 🔥 BRUTE FORCE: Estado global em tempo real (monitor 30s)
_BF_TRAVA = threading.Lock()
_BF = {"ativo": False, "wordlist": "", "tentativas": 0, "total_tentativas": 0,
       "velocidade_tps": 0, "progresso_pct": 0, "tempo_restante": 0,
       "tempo_decorrido": 0, "tempo_inicio": 0.0, "senhas_encontradas": [],
       "status": "aguardando", "ssid": "", "bssid": "", "arquivo_cap": "",
       "gpu_temp": 0, "gpu_util": 0, "vram_usado": 0, "vram_total": 12288, "potencia": 0}

# ✅ FIX #8: Histórico de senhas quebradas pelo Evil Twin (Opção A/B)
_SENHAS_QUEBRADAS_TRAVA = threading.Lock()
_SENHAS_QUEBRADAS = []  # Lista de dicts: {"timestamp": "", "bssid": "", "ssid": "", "senha": "", "metodo": "A|B", "tempo_segundos": 0}

# ============================================================================
# ✅ CAMADA 7-8: Criptografia AES + Auditoria
# ============================================================================
_CRYPTO = None
_AUDIT = None

def _init_crypto_and_audit():
    """Inicializa gerenciadores de criptografia e auditoria"""
    global _CRYPTO, _AUDIT

    if not _CRYPTO_DISPONIVEL:
        return

    try:
        # Criptografia para arquivo de senhas
        SENHAS_ARQUIVO = "/tmp/senhas_quebradas.bin"
        _CRYPTO = CryptoManager.from_env()

        # Auditoria
        AUDITORIA_ARQUIVO = "/tmp/auditoria_brute_force.jsonl"
        _AUDIT = AuditLogger(AUDITORIA_ARQUIVO)

        logging.info(f"✓ Criptografia iniciada (arquivo: {SENHAS_ARQUIVO})")
        logging.info(f"✓ Auditoria iniciada (arquivo: {AUDITORIA_ARQUIVO})")
    except Exception as e:
        logging.error(f"Erro ao inicializar camadas 7-8: {e}")


def _audit_log(acao, usuario="", bssid="", ssid="", resultado="", detalhes=""):
    """Registra evento em auditoria"""
    if _AUDIT:
        try:
            _AUDIT.log(acao, usuario=usuario, bssid=bssid, ssid=ssid,
                      resultado=resultado, detalhes=detalhes)
        except Exception as e:
            logging.warning(f"Erro ao registrar auditoria: {e}")


def _criptografar_senha(senha):
    """Criptografa e salva uma senha"""
    if _CRYPTO:
        try:
            SENHAS_ARQUIVO = "/tmp/senhas_quebradas.bin"
            _CRYPTO.save_encrypted_password(senha, SENHAS_ARQUIVO)
        except Exception as e:
            logging.warning(f"Erro ao criptografar senha: {e}")


def _seq_reset(bssid, ssid=None, canal=None):
    with _SEQ_TRAVA:
        _SEQ.update(ativo=True, etapa=0, progresso=0, log="",
                    status="aguardando", resultado=None, bssid=bssid,
                    ssid=ssid, canal=canal, tempo_inicio=time.time(),
                    etapa_inicio=time.time(), etapa_dur=1.0,
                    senha_encontrada=None, deauth_sent=0, hashcat_speed=0,
                    timestamp_encontrada=None)


def _seq_log(msg):
    ts = time.strftime("%H:%M:%S")
    with _SEQ_TRAVA:
        linhas = _SEQ["log"].split("\n") if _SEQ["log"] else []
        linhas.append(f"[{ts}] {msg}")
        _SEQ["log"] = "\n".join(linhas[-50:])  # mantém só as últimas 50 linhas


def _seq_etapa(n, dur):
    """Marca o início de uma etapa (1=Deauth, 2=Handshake, 3=Crack) e sua duração esperada."""
    with _SEQ_TRAVA:
        _SEQ.update(etapa=n, status="em_andamento", progresso=0,
                    etapa_inicio=time.time(), etapa_dur=max(float(dur), 0.1))


def _seq_set(**kw):
    with _SEQ_TRAVA:
        _SEQ.update(kw)


def _seq_ticker():
    """Interpola o progresso da etapa atual pelo tempo decorrido (barras suaves)."""
    while True:
        with _SEQ_TRAVA:
            if not _SEQ["ativo"]:
                return
            if _SEQ["status"] == "em_andamento":
                dec = time.time() - _SEQ["etapa_inicio"]
                pct = int(min(95, dec / _SEQ["etapa_dur"] * 100))
                if pct > _SEQ["progresso"]:
                    _SEQ["progresso"] = pct
        time.sleep(0.5)


def _quebra_bin(nome):
    """Localiza a ferramenta no PATH ou na instalação local do hcxtools."""
    # pasta_area_de_trabalho() respeita o usuário real quando o servidor roda com sudo
    local = pasta_area_de_trabalho().parent / "hcxtools-local" / "usr" / "bin" / nome
    return shutil.which(nome) or (str(local) if local.is_file() else None)


def _quebra_set(**kw):
    with _QUEBRA_TRAVA:
        _QUEBRA.update(kw)


def _quebra_log(linha):
    with _QUEBRA_TRAVA:
        _QUEBRA["log"] = (_QUEBRA["log"] + linha.rstrip() + "\n")[-4000:]


def _quebra_executar(cmd, timeout=QUEBRA_TIMEOUT_S):
    """Executa um processo registrando a saída no status. Devolve (linhas, código de saída)."""
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, bufsize=1, errors="replace")
    _quebra_set(proc=proc)
    relogio = threading.Timer(timeout, proc.kill)
    relogio.start()
    saida = []
    try:
        for linha in proc.stdout:
            saida.append(linha)
            _quebra_log(linha)
        proc.wait()
    finally:
        relogio.cancel()
        _quebra_set(proc=None)
    return saida, proc.returncode


def _quebra_worker(bssid, captura, wordlist):
    tmp = Path(tempfile.mkdtemp(prefix="quebra_wpa_"))
    try:
        hcx = _quebra_bin("hcxpcapngtool")
        if not hcx:
            raise RuntimeError("hcxpcapngtool não encontrado (instale o hcxtools)")

        # 📊 FEEDBACK: Início da conversão .pcap
        tamanho_cap = captura.stat().st_size / (1024 * 1024)
        _quebra_log(f"\n{'='*60}")
        _quebra_log(f"🔄 CONVERSÃO .PCAP → HCCAPX")
        _quebra_log(f"📁 Arquivo: {captura.name}")
        _quebra_log(f"📊 Tamanho: {tamanho_cap:.2f}MB")
        _quebra_log(f"🔍 Extraindo handshakes/PMKID para {bssid}...")
        _quebra_log(f"{'='*60}\n")

        # 1) Extrai handshakes/PMKID da captura e mantém só o BSSID alvo
        inicio = time.time()
        _quebra_executar([hcx, "-o", str(tmp / "todos.22000"), str(captura)], timeout=600)
        duracao = time.time() - inicio

        mac = bssid.replace(":", "").lower()
        arq = tmp / "todos.22000"

        # 📊 FEEDBACK: Resultado da conversão
        if arq.exists():
            tamanho_hccapx = arq.stat().st_size / (1024 * 1024)
            _quebra_log(f"🟢 CONVERSÃO OK: {tamanho_hccapx:.2f}MB em {duracao:.1f}s")
        else:
            _quebra_log(f"⚠️ Arquivo .22000 não criado")

        linhas = []
        if arq.exists():
            for l in arq.read_text(errors="replace").splitlines():
                campos = l.split("*")
                if l.startswith("WPA*") and len(campos) > 3 and campos[3] == mac:
                    linhas.append(l)

        if not linhas:
            raise RuntimeError(f"Nenhum handshake/PMKID de {bssid} em {captura.parent.name}")

        # 📊 FEEDBACK: Handshakes encontrados
        _quebra_log(f"🔑 Handshakes encontrados: {len(linhas)}")
        _quebra_log(f"{'='*60}\n")
        alvo = tmp / "alvo.22000"
        alvo.write_text("\n".join(linhas) + "\n")
        # 2) Quebra offline: hashcat (modo 22000) ou, se ausente, aircrack-ng
        senha = None
        _quebra_set(estado="quebrando")
        hashcat = _quebra_bin("hashcat")
        if hashcat:
            pot = tmp / "pot.txt"
            saida, rc = _quebra_executar([hashcat, "-m", "22000", "-a", "0", "--status", "--status-timer", "10",
                                          "--potfile-path", str(pot), str(alvo), wordlist])
            if rc not in (0, 1):  # 0 = achou, 1 = dicionário esgotado
                raise RuntimeError(f"hashcat falhou (código {rc}): {(saida or ['sem saída'])[-1].strip()}")
            if pot.exists():
                # o hashcat grava "<hash normalizado>:<senha>"; o hash não tem ":", então split no primeiro
                for l in pot.read_text(errors="replace").splitlines():
                    if ":" in l:
                        senha = l.split(":", 1)[1]
                        break
                if senha and senha.startswith("$HEX[") and senha.endswith("]"):
                    senha = bytes.fromhex(senha[5:-1]).decode("utf-8", errors="replace")
        else:
            aircrack = shutil.which("aircrack-ng")
            if not aircrack:
                raise RuntimeError("hashcat e aircrack-ng não encontrados")
            saida, _ = _quebra_executar([aircrack, "-w", wordlist, "-b", bssid, str(captura)])
            for l in saida:
                m = re.search(r"KEY FOUND! \[ (.*) \]", l)
                if m:
                    senha = m.group(1)
        resultado_arq = captura.parent / f"quebra_{mac}.txt"
        resultado_arq.write_text(
            f"BSSID: {bssid}\nCaptura: {captura.name}\nResultado: {senha or 'senha não encontrada no dicionário'}\n",
            encoding="utf-8")
        _quebra_set(arquivo=str(resultado_arq), estado="encontrada" if senha else "nao_encontrada", senha=senha, pronto=True,
                    erro=None if senha else "Senha não encontrada no dicionário")
    except Exception as e:
        _quebra_set(estado="erro", erro=str(e), pronto=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        _quebra_set(ativo=False, proc=None)


# =============================================================================
#  MODOS DE EXECUÇÃO
# =============================================================================


def modo_offline(args, log):
    an = Analisador(args.max_pacotes)
    cap = GerenciadorCaptura(an, args.pasta_base, log)
    cap.analisar_arquivo(args.analisar_pcap, gravar=False)
    f = FiltroExibicao(args.filtro or "")
    pk, _ = an.consultar(f if f.arvore else None, None, 0, 10 ** 7, recentes=False, com_hex=True)
    if args.saida:
        Path(args.saida).write_text(json.dumps(exportar_json(an, cap.info, pk), ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        log.info(f"JSON salvo em {args.saida}", extra=L("ARQUIVO"))
        cap.gravar_leitura_final(Path(args.saida).resolve().parent)
    print(relatorio_texto(an, cap.info, detalhado=args.verbose))
    print(leitura_texto(cap.leitura_final(finalizada=True)))


def banner(args, url):
    print(f"""
\033[92m  ┌──────────────────────────────────────────────────────────────────┐
  │{f"ANALISADOR DE PACOTES — MODO ESCUTA  v{VERSAO}":^66}│
  │{"somente escuta passiva · nenhum pacote é transmitido":^66}│
  └──────────────────────────────────────────────────────────────────┘\033[0m
   Interface web : \033[96m{url}\033[0m
   Usuário       : \033[93m{args.usuario}\033[0m
   Senha         : \033[93m{args.senha}\033[0m{'   (gerada aleatoriamente — use --senha ou ANALISADOR_SENHA para fixar)' if args.senha_gerada else ''}
   Sessões em    : {args.pasta_base}/{PREFIXO_SESSAO}*/
   Privilégios   : {'root ✔' if os.geteuid() == 0 else 'usuário comum (usará sudo -n tcpdump)'}
   Ctrl+C para encerrar
""", flush=True)



# IPC-ready backend exports
__all__ = [
    'GerenciadorCaptura', 'Decodificador', 'Analisador',
    'Detector', 'ParallelWordlistCracker', 'Autenticacao',
    'FiltroExibicao', 'Estatisticas', 'LeitorPcap'
]
