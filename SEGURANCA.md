# 🔒 Guia de Segurança - GitHub Token

## ⚠️ NUNCA compartilhe seu token!

## 📋 Como guardar o token com segurança

### **Passo 1: Criar arquivo `.env`**

```bash
# Na raiz do projeto, crie um arquivo chamado .env
echo "GITHUB_TOKEN=seu_token_aqui" > .env
```

### **Passo 2: Usar o script de push**

```bash
# Em vez de fazer push manual, use:
./push.sh

# Ou se quiser ver o comando:
source .env && git push "https://teste0102:${GITHUB_TOKEN}@github.com/teste0102/-xtroj.git" main
```

### **Passo 3: Verificar `.gitignore`**

```bash
# Confirme que .env está em .gitignore
cat .gitignore | grep ".env"
```

---

## ✅ Checklist de Segurança

- [ ] `.env` foi criado com seu token
- [ ] `.env` está listado em `.gitignore`
- [ ] Você NUNCA vai fazer commit de `.env`
- [ ] Token não está em nenhum arquivo do programa
- [ ] Script `push.sh` está executável (`chmod +x push.sh`)

---

## 🚀 Como usar

```bash
# Fazer push seguro (usa token do .env)
./push.sh

# Ou manualmente
source .env
git push "https://teste0102:${GITHUB_TOKEN}@github.com/teste0102/-xtroj.git" main
```

---

## 🔄 Fluxo Seguro

```
1. Editar código
2. Git add + commit localmente
3. Executar ./push.sh (usa .env)
4. GitHub recebe o push
5. Ninguém vê o token!
```

---

## ⚠️ Se o Token vazar

1. **Revogue IMEDIATAMENTE** em: https://github.com/settings/tokens
2. **Crie um novo token**
3. **Atualize .env com o novo token**
4. **NÃO faça commit de .env!**

---

## 📌 Resumo

| Item | Status |
|------|--------|
| Token guardado em `.env` | ✅ Seguro |
| `.env` em `.gitignore` | ✅ Protegido |
| Arquivo nunca vai para Git | ✅ Garantido |
| Script de push seguro | ✅ Pronto |

