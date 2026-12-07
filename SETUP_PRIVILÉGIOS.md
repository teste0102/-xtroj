# ⚡ Setup de Privilégios para Injeção e Desassoc

## ❌ Problema Identificado

Quando você clica em **"EXECUTAR TUDO"**, a Injeção e Desassoc retornam erro vazio:
```
❌ Injeção falhou: Erro na injeção:
❌ Desassoc falhou: Erro no deauth:
```

**Causa raiz:** `aireplay-ng` precisa de privilégios de rede (root ou capabilities Linux).

---

## ✅ Solução em 2 Passos

### **Passo 1: Configure os privilégios (UMA VEZ)**

Execute NO TERMINAL:
```bash
cd ~/Área\ de\ trabalho/projeto_final
sudo bash CONFIGURAR_PRIVILÉGIOS.sh
```

Vai pedir sua senha. Digite e pressione Enter.

**Esperado:**
```
✅ aireplay-ng configurado com setcap
✅ tcpdump configurado com setcap
✅ CONFIGURAÇÃO COMPLETA!
```

### **Passo 2: Teste se funcionou**

```bash
getcap $(which aireplay-ng)
```

**Esperado:**
```
/usr/sbin/aireplay-ng = cap_net_admin,cap_net_raw+ep
```

Se aparecer a linha acima, está correto! ✅

---

## 🚀 Pronto!

Agora reinicie o servidor Python e teste **"EXECUTAR TUDO"** novamente:

```bash
# Mate o servidor anterior (se estiver rodando)
pkill -f "analisador_escuta_server.py"

# Inicie novamente
python3 analisador_escuta_server.py
```

---

## ❓ O que faz o `CONFIGURAR_PRIVILÉGIOS.sh`?

Dá permissão ao `aireplay-ng` para:
- Enviar pacotes de injeção (fake auth)
- Enviar pacotes de desassociação (deauth)

Sem isso, o Linux bloqueia esses comandos de rede de baixo nível.

**Vantagem:** Mais seguro que `sudo -n` porque não precisa digitar senha toda vez.

---

## 🔒 É seguro?

Sim! O `setcap` é a forma recomendada no Linux para permitir aplicações de rede sem root.

---

## ⚠️ Problemas?

Se ainda tiver erro, veja o log:
```bash
tail -50 ~/Área\ de\ trabalho/ESCUTA_logs_servidor/servidor.log | grep -i erro
```

Ou procure por **"aireplay-ng"** no log para ver o erro exato.
