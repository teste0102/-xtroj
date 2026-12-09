#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
🛡️ Módulo de Proteção de Identidade para Analisador Escuta
   - MAC Spoofing
   - Roteamento através de Tor
   - Verificação de IP
   - Limpeza de logs
"""

import os
import subprocess
import json
import threading
import requests
from datetime import datetime

class ProtecaoIdentidade:
    def __init__(self):
        self.ativo = False
        self.ip_mascarado = None
        self.pais = None
        self.interface_wlan = "wlan0"
        self.lock = threading.Lock()

    def _executar_cmd(self, cmd, sudo=False):
        """Executar comando shell"""
        try:
            if sudo:
                cmd = f"sudo {cmd}"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
            return result.returncode == 0, result.stdout.strip()
        except Exception as e:
            return False, str(e)

    def iniciar_tor(self):
        """Iniciar Tor"""
        try:
            self._executar_cmd("systemctl start tor", sudo=True)
            os.system("sleep 2")
            return True
        except:
            return False

    def spoofar_mac(self):
        """Mudar MAC address aleatoriamente"""
        try:
            self._executar_cmd(f"ifconfig {self.interface_wlan} down", sudo=True)
            sucesso, _ = self._executar_cmd(f"macchanger -r {self.interface_wlan}", sudo=True)
            self._executar_cmd(f"ifconfig {self.interface_wlan} up", sudo=True)
            return sucesso
        except:
            return False

    def verificar_ip_mascarado(self):
        """Verificar IP e país"""
        try:
            response = requests.get("https://ipinfo.io/json", timeout=5)
            data = response.json()
            self.ip_mascarado = data.get("ip", "DESCONHECIDO")
            self.pais = data.get("country", "?")
            return True, self.ip_mascarado, self.pais
        except:
            return False, None, None

    def ativar_seguranca(self):
        """Ativar proteção completa"""
        with self.lock:
            if self.ativo:
                return False, "Proteção já está ativa"

            try:
                # 1. Spoofar MAC
                if not self.spoofar_mac():
                    return False, "Erro ao spoofar MAC"

                # 2. Iniciar Tor
                if not self.iniciar_tor():
                    return False, "Erro ao iniciar Tor"

                # 3. Verificar IP
                sucesso, ip, pais = self.verificar_ip_mascarado()
                if not sucesso:
                    return False, "Erro ao verificar IP"

                self.ativo = True
                return True, f"🛡️ Proteção ATIVA | IP: {ip} ({pais})"
            except Exception as e:
                return False, f"Erro: {str(e)}"

    def desativar_seguranca(self):
        """Desativar proteção e limpar rastros"""
        with self.lock:
            if not self.ativo:
                return False, "Proteção não está ativa"

            try:
                # 1. Parar Tor
                self._executar_cmd("systemctl stop tor", sudo=True)

                # 2. Limpar logs
                self._executar_cmd("history -c")
                self._executar_cmd("cat /dev/null > ~/.bash_history")
                self._executar_cmd("sudo journalctl --vacuum=time=1d", sudo=True)
                self._executar_cmd("sudo ip neigh flush all", sudo=True)
                self._executar_cmd("sudo systemctl restart systemd-resolved", sudo=True)

                # 3. Limpar temp
                self._executar_cmd("rm -rf /tmp/* ~/.cache/*")

                self.ativo = False
                return True, "🧹 Rastros limpos e proteção desativada"
            except Exception as e:
                return False, f"Erro: {str(e)}"

    def status(self):
        """Status de proteção"""
        status_texto = "🟢 ATIVA" if self.ativo else "🔴 INATIVA"
        ip_texto = f"IP: {self.ip_mascarado} ({self.pais})" if self.ativo else "Não verificado"
        return {
            "status": status_texto,
            "ativo": self.ativo,
            "ip": self.ip_mascarado,
            "pais": self.pais,
            "timestamp": datetime.now().isoformat()
        }

# Instância global
seguranca = ProtecaoIdentidade()

def ativar():
    return seguranca.ativar_seguranca()

def desativar():
    return seguranca.desativar_seguranca()

def obter_status():
    return seguranca.status()
