/**
 * DRAG MANAGER - Sistema de Arrasto para Dashboard Builder
 *
 * Responsabilidade: Gerenciar arrasto de elementos pela tela
 * Features:
 *   - Detectar e acompanhar movimento
 *   - Salvar posição no localStorage
 *   - Restaurar posição ao recarregar
 *
 * Uso:
 *   - Marcar elemento com data-draggable="true"
 *   - DragManager.init() na inicialização
 *
 * Status: EM DESENVOLVIMENTO (MVP)
 */

class DragManager {
  constructor() {
    this.draggingElement = null;
    this.offsetX = 0;
    this.offsetY = 0;
    this.positions = new Map(); // Armazenar posições em memória
    this.loadPositions(); // Carregar do localStorage
  }

  // Inicializar sistema de drag
  static init() {
    const manager = new DragManager();

    // Event listeners para drag
    document.addEventListener('mousedown', (e) => manager.handleMouseDown(e));
    document.addEventListener('mousemove', (e) => manager.handleMouseMove(e));
    document.addEventListener('mouseup', (e) => manager.handleMouseUp(e));

    // Restaurar posições de elementos
    manager.restorePositions();

    console.log('✅ DragManager inicializado');
    return manager;
  }

  handleMouseDown(e) {
    // Verificar estado de travamento global
    const botoesTravados = typeof window.botoesTravados !== 'undefined' ? window.botoesTravados : true;

    // Detectar se é elemento draggable
    let el = e.target;

    // Se desbloqueado, TUDO é arrastável (exceto alguns elementos)
    if (!botoesTravados) {
      // Encontrar elemento arrastável (pode ser qualquer um, exceto script/style/html)
      while (el && el.parentElement && (el.tagName === 'SCRIPT' || el.tagName === 'STYLE' || el.tagName === 'HTML')) {
        el = el.parentElement;
      }
      // Se chegou em algo inválido, tenta pegar o target
      if (!el || el.tagName === 'SCRIPT' || el.tagName === 'STYLE' || el.tagName === 'HTML') {
        el = e.target;
      }
    } else {
      // Se travado, só elementos marcados com data-draggable
      while (el && !el.hasAttribute('data-draggable')) {
        el = el.parentElement;
      }
    }

    if (!el || el === document.body || el === document.documentElement) return; // Não é arrastável

    this.draggingElement = el;
    const rect = el.getBoundingClientRect();

    // Calcular offset entre clique e posição do elemento
    this.offsetX = e.clientX - rect.left;
    this.offsetY = e.clientY - rect.top;

    // Adicionar classe visual
    el.classList.add('dragging');
    el.style.position = 'fixed';

    console.log(`🎯 Começando drag: ${el.id || el.textContent.substring(0, 20)}`);
  }

  handleMouseMove(e) {
    if (!this.draggingElement) return;

    // Calcular nova posição
    const x = e.clientX - this.offsetX;
    const y = e.clientY - this.offsetY;

    // Aplicar posição
    this.draggingElement.style.left = x + 'px';
    this.draggingElement.style.top = y + 'px';
  }

  handleMouseUp(e) {
    if (!this.draggingElement) return;

    // Remover classe visual
    this.draggingElement.classList.remove('dragging');

    // Salvar posição
    const id = this.draggingElement.id || this.draggingElement.textContent.substring(0, 20);
    const x = parseFloat(this.draggingElement.style.left);
    const y = parseFloat(this.draggingElement.style.top);

    this.positions.set(id, { x, y });
    this.savePositions();

    console.log(`💾 Posição salva: ${id} → (${x.toFixed(0)}, ${y.toFixed(0)})`);

    this.draggingElement = null;
  }

  loadPositions() {
    try {
      const saved = localStorage.getItem('dashboard-positions');
      if (saved) {
        const data = JSON.parse(saved);
        this.positions = new Map(Object.entries(data));
        console.log(`📂 Posições carregadas: ${this.positions.size} elementos`);
      }
    } catch (e) {
      console.warn('⚠️ Erro ao carregar posições:', e);
    }
  }

  savePositions() {
    try {
      const data = Object.fromEntries(this.positions);
      localStorage.setItem('dashboard-positions', JSON.stringify(data));
    } catch (e) {
      console.warn('⚠️ Erro ao salvar posições:', e);
    }
  }

  restorePositions() {
    this.positions.forEach((pos, id) => {
      const el = document.getElementById(id);
      if (el) {
        el.style.position = 'fixed';
        el.style.left = pos.x + 'px';
        el.style.top = pos.y + 'px';
        console.log(`✅ Restaurado: ${id}`);
      }
    });
  }
}

// Inicializar quando DOM estiver pronto
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => DragManager.init());
} else {
  DragManager.init();
}
