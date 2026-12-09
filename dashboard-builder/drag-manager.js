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

    // ⬇️ LOG a cada mousedown
    const eh_button = e.target.tagName === 'BUTTON' || e.target.closest('button');
    if (eh_button || !botoesTravados) {
      console.log(`⬇️  [DRAGMANAGER mousedown] travados=${botoesTravados ? '🔒' : '🔓'} | target=${e.target.tagName} ${e.target.id || ''}`);
    }

    let el = e.target;

    // Se desbloqueado, TUDO é arrastável - SEM RESTRIÇÕES
    if (!botoesTravados) {
      // Encontrar o elemento mais apropriado para arrastar
      // Prioridade: button → label → span → div → p → qualquer coisa

      let temp = el;
      let encontrou = false;

      // 1. Procurar por button/label/span (elementos pequenos)
      while (temp && temp !== document.body) {
        if (['BUTTON', 'LABEL', 'SPAN', 'A'].includes(temp.tagName)) {
          el = temp;
          encontrou = true;
          break;
        }
        temp = temp.parentElement;
      }

      // 2. Se não encontrou, procurar por qualquer elemento com conteúdo
      if (!encontrou) {
        temp = el;
        while (temp && temp !== document.body && temp !== document.documentElement) {
          const conteudo = temp.textContent ? temp.textContent.trim() : '';
          if (conteudo.length > 0 && !['SCRIPT', 'STYLE', 'HTML', 'BODY'].includes(temp.tagName)) {
            el = temp;
            break;
          }
          temp = temp.parentElement;
        }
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
    const x = parseFloat(this.draggingElement.style.left || '0') || 0;
    const y = parseFloat(this.draggingElement.style.top || '0') || 0;

    console.log(`🎯 [DRAGMANAGER] Salvando drag: ID="${id}", Posição=(${x.toFixed(0)}, ${y.toFixed(0)})`);

    this.positions.set(id, { x, y });
    this.savePositions();

    console.log(`💾 [DRAGMANAGER] Posição salva no Map e localStorage`);

    this.draggingElement = null;
  }

  loadPositions() {
    try {
      // ✅ Usar mesma chave que HTML: posicoesBotoes
      const saved = localStorage.getItem('posicoesBotoes');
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
      // ✅ Salvar na mesma chave: posicoesBotoes
      const data = Object.fromEntries(this.positions);
      localStorage.setItem('posicoesBotoes', JSON.stringify(data));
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
