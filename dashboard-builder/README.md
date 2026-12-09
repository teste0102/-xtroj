# 🎯 Dashboard Builder - MVP

**Sistema de Drag/Drop para Reorganizar Interface**

---

## 📁 Estrutura

```
dashboard-builder/
├─ drag-manager.js           ← Gerenciar arrasto de elementos
├─ window-system.js          ← Criar janelas flutuantes
├─ layout-manager.js         ← Salvar/carregar layouts
├─ styles-windows.css        ← Estilos das janelas
└─ README.md                 ← Este arquivo
```

---

## 🚀 Como Usar

### 1. Importar no HTML

```html
<!-- No arquivo analisador_escuta_interface.html, adicione: -->

<!-- Dashboard Builder Scripts -->
<script src="dashboard-builder/drag-manager.js"></script>
<script src="dashboard-builder/window-system.js"></script>
<script src="dashboard-builder/layout-manager.js"></script>

<!-- Dashboard Builder Styles -->
<link rel="stylesheet" href="dashboard-builder/styles-windows.css">
```

### 2. Marcar elementos como arrastáveis

```html
<!-- Elemento com drag simples -->
<button data-draggable="true" id="btnIniciar">
  ▶ INICIAR ESCUTA
</button>

<!-- Elemento que vira janela -->
<div data-window="monitoramento" id="panelMonitor">
  <h2>MONITORAMENTO</h2>
  <div>Conteúdo aqui...</div>
</div>
```

### 3. Inicializar (automático)

Os 3 managers inicializam automaticamente quando a página carrega.

---

## 📋 Funções Disponíveis

### DragManager

```javascript
// Inicializar (automático)
DragManager.init()

// Obter posição de um elemento
DragManager.getPosition(elementId) // {x, y}

// Resetar posições
DragManager.resetAll()
```

### WindowSystem

```javascript
// Inicializar (automático)
WindowSystem.init()

// Criar janela a partir de elemento
WindowSystem.createWindow('panelMonitor')

// Minimize uma janela
WindowSystem.minimize('windowId')

// Maximize uma janela
WindowSystem.maximize('windowId')

// Fechar janela
WindowSystem.close('windowId')
```

### LayoutManager

```javascript
// Inicializar (automático)
LayoutManager.init()

// Salvar layout
LayoutManager.save('meu-layout')

// Carregar layout
LayoutManager.load('meu-layout')

// Listar layouts
LayoutManager.listLayouts() // ['layout1', 'layout2']

// Reset para layout padrão
LayoutManager.reset()

// Deletar layout
LayoutManager.deleteLayout('meu-layout')
```

---

## 🧪 Testes

### Teste 1: Drag Básico
1. Abrir página
2. Clicar e arrastar um botão
3. Soltar em nova posição
4. Recarregar página
5. ✅ Botão deve estar na mesma posição

### Teste 2: Janelas
1. Converter painel em janela (data-window)
2. Testar minimize (oculta conteúdo)
3. Testar maximize (mostra conteúdo)
4. Testar drag da barra de título
5. ✅ Janela deve se mover

### Teste 3: Layouts
1. Reorganizar elementos
2. Clicar "Save Layout"
3. Nomear como "layout1"
4. Reorganizar de novo
5. Clicar "Load Layout" → "layout1"
6. ✅ Deve voltar à configuração 1

---

## ⚠️ Notas Importantes

- **localStorage**: Posições e layouts são salvos no localStorage (máx 5-10 MB)
- **Compatibilidade**: Funciona com code antigo (100% backward compatible)
- **Performance**: Event delegation otimiza para muitos elementos
- **Mobile**: Testes com touch ainda não implementados (Fase 2)

---

## 🔧 Desenvolvimento

### Status Atual
- [x] Estrutura criada
- [ ] Implementação DragManager
- [ ] Implementação WindowSystem
- [ ] Implementação LayoutManager
- [ ] Testes
- [ ] Deploy

### Como Contribuir
1. Editar arquivo .js correspondente
2. Testar com `console.log()` ou DevTools
3. Verificar localStorage com: `localStorage.getItem('layout')`
4. Fazer commit: `git commit -m "feat: dashboard builder [função]"`

---

## 📚 Referências

- Plano original: `../PLANO_DASHBOARD_BUILDER.md`
- Backup: `../backup/INSTRUÇÕES_RESTAURAÇÃO.md`
- Timeline: 2-3 dias

---

**Criado:** 09/12/2026  
**Versão:** 1.0 (MVP)  
**Status:** EM DESENVOLVIMENTO
