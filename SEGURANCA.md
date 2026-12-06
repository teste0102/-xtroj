# 🛡️ PROTEÇÃO DE IDENTIDADE - Analisador Escuta

**Uso isolado - sem modificar o código principal**

---

## 🚀 USO RÁPIDO

### Opção 1: Invisibilidade Completa (RECOMENDADO)
```bash
cd ~/Área\ de\ trabalho/projeto_final
chmod +x seguranca_avancada.sh
./seguranca_avancada.sh wlan0

# Depois de pronto:
python3 analisador_escuta_server.py
```

### Opção 2: Apenas Tor (Simples)
```bash
# 1. Iniciar Tor
sudo systemctl start tor

# 2. Rotear qualquer comando
proxychains4 python3 analisador_escuta_server.py
```

### Opção 3: Apenas MAC Spoofing
```bash
sudo macchanger -r wlan0
python3 analisador_escuta_server.py
```

---

## 📊 O QUE CADA SCRIPT FAZ

### `seguranca_avancada.sh` (COMPLETO)
- ✅ MAC Address spoofing aleatório
- ✅ Hostname aleatório  
- ✅ IPv6 desabilitado
- ✅ Tor ativado
- ✅ Firewall DROP policy (bloqueia tudo exceto Tor)
- ✅ mDNS/SMB desabilitado
- ✅ ARP/DNS cache limpo
- ✅ Logs apagados

**Resultado:** Você é 100% invisível para a rede alvo

---

## ⚠️ LIMPEZA APÓS OPERAÇÃO

```bash
# Limpar rastros
./limpar_rastros.sh

# Ou manual:
history -c
cat /dev/null > ~/.bash_history
sudo journalctl --vacuum=time=1d
sudo ip neigh flush all
rm -rf /tmp/*
```

---

## 🔍 VERIFICAR PROTEÇÃO

```bash
# IP mascarado
curl https://ipinfo.io

# Hostname
hostname

# MAC
ip link show wlan0 | grep link/ether

# Tor status
curl -s https://check.torproject.org | grep -i congratulations

# Firewall
sudo iptables -L -n
```

---

## 🎯 CENÁRIOS

### WiFi Pentesting Seguro
```bash
./seguranca_avancada.sh wlan0
# Espiar/fazer bruteforce sem ser visto
python3 analisador_escuta_server.py
./limpar_rastros.sh
```

### Apenas Escuta Passiva
```bash
./seguranca_avancada.sh wlan0
# Capturar pacotes sem identificação
```

---

## ✅ CHECKLIST DE SEGURANÇA

- [ ] MAC alterado
- [ ] Hostname aleatório
- [ ] IPv6 desabilitado
- [ ] Tor rodando
- [ ] IP mascarado
- [ ] Firewall ativo
- [ ] Sem vazamentos DNS
- [ ] Sem histórico bash

---

**Lembre-se:** Use apenas para teste de segurança autorizado! 🔒
