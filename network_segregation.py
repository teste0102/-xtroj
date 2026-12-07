#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
  CAMADA 10: Segregação de Rede - Jobs em Subredes Isoladas
==============================================================================

  Arquitetura:
  ├─ Gateway (10.0.0.0/22)
  ├─ VLAN 1: Job A (10.0.1.0/24)
  ├─ VLAN 2: Job B (10.0.2.0/24)
  └─ VLAN 3: Job C (10.0.3.0/24)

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
from typing import List, Dict, Tuple, Optional


class NetworkSegmentation:
    """Configurador de segregação de rede com iptables"""

    def __init__(self, enable_ipv6: bool = False):
        self.enable_ipv6 = enable_ipv6
        self.logger = logging.getLogger(__name__)

        # Validar permissões
        if os.geteuid() != 0:
            self.logger.warning("⚠️ Este script requer privilégios root")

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
            # Verificar se interface física existe
            result = subprocess.run(
                ["ip", "link", "show", physical_interface],
                capture_output=True,
                timeout=5
            )
            if result.returncode != 0:
                self.logger.error(f"Interface física não encontrada: {physical_interface}")
                return False

            # Verificar se VLAN já existe
            result = subprocess.run(
                ["ip", "link", "show", vlan_name],
                capture_output=True,
                timeout=5
            )
            if result.returncode == 0:
                self.logger.info(f"VLAN {vlan_id} já existe: {vlan_name}")
                return True

            # Criar interface VLAN
            subprocess.run([
                "ip", "link", "add",
                "link", physical_interface,
                "name", vlan_name,
                "type", "vlan",
                "id", str(vlan_id)
            ], check=True, capture_output=True, timeout=10)

            # Ativar interface
            subprocess.run(["ip", "link", "set", vlan_name, "up"],
                          check=True, capture_output=True, timeout=10)

            # Atribuir IP
            subprocess.run(["ip", "addr", "add", ip_address,
                           "dev", vlan_name],
                          check=True, capture_output=True, timeout=10)

            self.logger.info(f"✓ VLAN {vlan_id} criada: {vlan_name} = {ip_address}")
            return True

        except subprocess.CalledProcessError as e:
            self.logger.error(f"Erro ao criar VLAN {vlan_id}: {e}")
            return False
        except subprocess.TimeoutExpired:
            self.logger.error(f"Timeout ao criar VLAN {vlan_id}")
            return False
        except Exception as e:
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
            subprocess.run(["iptables", "-F"], capture_output=True, timeout=10)
            subprocess.run(["iptables", "-X"], capture_output=True, timeout=10)

            # Policy padrão: DROP (descartar por padrão)
            subprocess.run(["iptables", "-P", "INPUT", "DROP"],
                          check=True, capture_output=True, timeout=10)
            subprocess.run(["iptables", "-P", "FORWARD", "DROP"],
                          check=True, capture_output=True, timeout=10)
            subprocess.run(["iptables", "-P", "OUTPUT", "ACCEPT"],
                          check=True, capture_output=True, timeout=10)

            # Permitir loopback
            subprocess.run(["iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"],
                          check=True, capture_output=True, timeout=10)
            subprocess.run(["iptables", "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"],
                          check=True, capture_output=True, timeout=10)

            # Permitir estabelecidas
            subprocess.run(["iptables", "-A", "INPUT", "-m", "state",
                           "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
                          check=True, capture_output=True, timeout=10)
            subprocess.run(["iptables", "-A", "FORWARD", "-m", "state",
                           "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
                          check=True, capture_output=True, timeout=10)

            # Regra de entrada para gateway (recebe de todas VLANs)
            gateway_interface = "eth0"
            subprocess.run(["iptables", "-A", "INPUT", "-i", gateway_interface, "-j", "ACCEPT"],
                          check=True, capture_output=True, timeout=10)

            # BLOQUEIAR tráfico entre VLANs (exceto via gateway)
            for i, vlan1 in enumerate(vlans):
                for vlan2 in vlans[i+1:]:
                    # Bloquear vlan1 -> vlan2
                    subprocess.run([
                        "iptables", "-A", "FORWARD",
                        "-i", vlan1['interface'],
                        "-o", vlan2['interface'],
                        "-j", "DROP"
                    ], check=True, capture_output=True, timeout=10)

                    # Bloquear vlan2 -> vlan1
                    subprocess.run([
                        "iptables", "-A", "FORWARD",
                        "-i", vlan2['interface'],
                        "-o", vlan1['interface'],
                        "-j", "DROP"
                    ], check=True, capture_output=True, timeout=10)

                    self.logger.info(f"✓ Bloqueado: {vlan1['interface']} <-> {vlan2['interface']}")

            # Permitir saída para gateway
            for vlan in vlans:
                subprocess.run([
                    "iptables", "-A", "FORWARD",
                    "-i", vlan['interface'],
                    "-o", gateway_interface,
                    "-j", "ACCEPT"
                ], check=True, capture_output=True, timeout=10)

                subprocess.run([
                    "iptables", "-A", "FORWARD",
                    "-i", gateway_interface,
                    "-o", vlan['interface'],
                    "-j", "ACCEPT"
                ], check=True, capture_output=True, timeout=10)

            self.logger.info("✓ Firewall configurado com isolamento entre VLANs")
            return True

        except subprocess.CalledProcessError as e:
            self.logger.error(f"Erro ao configurar firewall: {e}")
            return False
        except subprocess.TimeoutExpired:
            self.logger.error("Timeout ao configurar firewall")
            return False
        except Exception as e:
            self.logger.error(f"Erro ao configurar firewall: {e}")
            return False

    def save_firewall_rules(self, output_file: str = "/etc/iptables/rules.v4") -> bool:
        """Salva regras do firewall persistentemente"""
        try:
            Path(output_file).parent.mkdir(parents=True, exist_ok=True)

            with open(output_file, 'w') as f:
                result = subprocess.run(
                    ["iptables-save"],
                    stdout=f,
                    stderr=subprocess.PIPE,
                    timeout=10
                )

            if result.returncode == 0:
                self.logger.info(f"✓ Regras salvas em {output_file}")
                return True
            else:
                self.logger.error(f"Erro ao salvar regras: {result.stderr}")
                return False

        except Exception as e:
            self.logger.error(f"Erro ao salvar regras: {e}")
            return False

    def show_rules(self) -> None:
        """Exibe regras do firewall"""
        try:
            result = subprocess.run(["iptables", "-L", "-n", "-v"],
                                   capture_output=True, text=True, timeout=10)
            print(result.stdout)
        except Exception as e:
            self.logger.error(f"Erro ao exibir regras: {e}")


# Importar os na primeira linha
import os


def main():
    """Configuração de segregação de rede"""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s'
    )

    if os.geteuid() != 0:
        print("❌ Este script requer privilégios root")
        print("Execute: sudo python3 network_segregation.py")
        sys.exit(1)

    segregation = NetworkSegmentation()

    # Configuração de VLANs
    vlans_config = [
        {'id': 100, 'name': 'vlan.100', 'ip': '10.0.1.254/24'},
        {'id': 101, 'name': 'vlan.101', 'ip': '10.0.2.254/24'},
        {'id': 102, 'name': 'vlan.102', 'ip': '10.0.3.254/24'},
    ]

    # Criar interfaces VLAN
    print("\n[1] Criando VLANs...")
    for vlan in vlans_config:
        if not segregation.create_vlan_interface(
            'eth0',  # Interface física - ajustar conforme necessário
            vlan['id'],
            vlan['name'],
            vlan['ip']
        ):
            print(f"⚠️ Falha ao criar VLAN {vlan['id']}")

    # Configurar firewall
    print("\n[2] Configurando Firewall...")
    vlan_data = [
        {'interface': vlan['name'], 'subnet': f"10.0.{(vlan['id']-100)+1}.0/24"}
        for vlan in vlans_config
    ]

    if segregation.setup_firewall_isolation(vlan_data):
        print("✓ Firewall configurado")
    else:
        print("❌ Erro ao configurar firewall")
        sys.exit(1)

    # Salvar regras
    print("\n[3] Salvando Regras...")
    if segregation.save_firewall_rules():
        print("✓ Regras salvas")
    else:
        print("⚠️ Erro ao salvar regras")

    # Exibir regras
    print("\n[4] Regras Ativas:")
    segregation.show_rules()

    print("\n✓ Configuração concluída!")


if __name__ == "__main__":
    main()
