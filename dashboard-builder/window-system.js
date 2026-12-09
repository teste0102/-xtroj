/**
 * WINDOW SYSTEM - Sistema de Janelas Flutuantes
 *
 * Responsabilidade: Transformar painéis em janelas minimizáveis/maximizáveis
 * Features:
 *   - Criar barra de título arrastável
 *   - Minimize (esconde conteúdo)
 *   - Maximize (mostra conteúdo)
 *   - Close (fecha janela)
 *   - Z-index dinâmico
 *   - Redimensionamento
 *
 * Uso:
 *   - Marcar elemento com data-window="monitoramento"
 *   - WindowSystem.createWindow(elementId) na inicialização
 *
 * Status: EM DESENVOLVIMENTO (MVP)
 */

class WindowSystem {
  constructor() {
    this.windows = new Map(); // Armazenar janelas criadas
    this.maxZIndex = 100; // Z-index inicial
  }

  // Inicializar sistema de janelas
  static init() {
    const system = new WindowSystem();

    // Encontrar todos os elementos marcados como "window"
    const windowElements = document.querySelectorAll('[data-window]');
    console.log(`📍 Encontradas ${windowElements.length} janelas para converter`);

    windowElements.forEach((el) => {
      const windowName = el.getAttribute('data-window');
      system.createWindow(el.id || windowName, el);
    });

    console.log('✅ WindowSystem inicializado');
    return system;
  }

  createWindow(windowId, sourceElement) {
    if (!sourceElement) return;

    const system = this; // Capturar contexto para closures

    // Obter conteúdo original
    const title = sourceElement.querySelector('h2, h3, h4') || sourceElement;
    const titleText = title.textContent.trim() || windowId;

    // Criar estrutura de janela
    const windowDiv = document.createElement('div');
    windowDiv.id = `window-${windowId}`;
    windowDiv.className = 'dashboard-window';
    windowDiv.style.top = '100px';
    windowDiv.style.left = '100px';

    // Barra de título
    const titleBar = document.createElement('div');
    titleBar.className = 'window-title-bar';
    titleBar.innerHTML = `
      <span class="window-title">${titleText}</span>
      <div class="window-buttons">
        <button class="window-btn" data-action="minimize" type="button">−</button>
        <button class="window-btn" data-action="maximize" type="button">□</button>
        <button class="window-btn" data-action="close" type="button">✕</button>
      </div>
    `;

    // Conteúdo
    const contentDiv = document.createElement('div');
    contentDiv.className = 'window-content';
    contentDiv.appendChild(sourceElement.cloneNode(true));

    windowDiv.appendChild(titleBar);
    windowDiv.appendChild(contentDiv);

    // Adicionar à página
    document.body.appendChild(windowDiv);

    // Registrar janela
    this.windows.set(windowId, {
      element: windowDiv,
      minimized: false,
      zIndex: this.maxZIndex++
    });

    // Event listeners dos botões
    const buttons = titleBar.querySelectorAll('[data-action]');
    buttons.forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.preventDefault();
        e.stopPropagation();
        const action = btn.getAttribute('data-action');
        if (action === 'minimize') system.minimize(windowId);
        else if (action === 'maximize') system.maximize(windowId);
        else if (action === 'close') system.close(windowId);
      });
    });

    // Clique na janela = trazer para frente
    windowDiv.addEventListener('mousedown', () => system.bringToFront(windowId));

    // Marcar barra de título como arrastável
    titleBar.setAttribute('data-draggable', 'true');

    console.log(`🪟 Janela "${windowId}" criada com ${buttons.length} botões`);
  }

  minimize(windowId) {
    const win = this.windows.get(windowId);
    if (!win) return;

    win.minimized = !win.minimized;
    win.element.classList.toggle('window-minimized');
    console.log(`${win.minimized ? '📉' : '📈'} Janela "${windowId}" ${win.minimized ? 'minimizada' : 'maximizada'}`);
  }

  maximize(windowId) {
    this.minimize(windowId); // Toggle minimize
  }

  close(windowId) {
    const win = this.windows.get(windowId);
    if (!win) return;

    win.element.remove();
    this.windows.delete(windowId);
    console.log(`🗑️ Janela "${windowId}" fechada`);
  }

  bringToFront(windowId) {
    const win = this.windows.get(windowId);
    if (!win) return;

    win.zIndex = this.maxZIndex++;
    win.element.style.zIndex = win.zIndex;
  }

  makeResizable(windowId) {
    const win = this.windows.get(windowId);
    if (!win) return;

    const handle = document.createElement('div');
    handle.className = 'window-resize-handle';
    win.element.appendChild(handle);

    let resizing = false;
    let startX, startY, startWidth, startHeight;

    handle.addEventListener('mousedown', (e) => {
      resizing = true;
      startX = e.clientX;
      startY = e.clientY;
      startWidth = win.element.offsetWidth;
      startHeight = win.element.offsetHeight;
    });

    document.addEventListener('mousemove', (e) => {
      if (!resizing) return;
      win.element.style.width = (startWidth + e.clientX - startX) + 'px';
      win.element.style.height = (startHeight + e.clientY - startY) + 'px';
    });

    document.addEventListener('mouseup', () => {
      resizing = false;
    });
  }
}

// Inicializar quando DOM estiver pronto
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => WindowSystem.init());
} else {
  WindowSystem.init();
}
