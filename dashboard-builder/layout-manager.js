/**
 * LAYOUT MANAGER - Gerenciador de Layouts Salvos
 *
 * Responsabilidade: Salvar, carregar e restaurar configurações de layout
 * Features:
 *   - Salvar layout atual com nome
 *   - Carregar layout salvo
 *   - Reset para layout padrão
 *   - Suportar múltiplos layouts nomeados
 *   - Usar localStorage
 *
 * Uso:
 *   - LayoutManager.save('meu-layout')
 *   - LayoutManager.load('meu-layout')
 *   - LayoutManager.reset()
 *
 * Status: EM DESENVOLVIMENTO (MVP)
 */

class LayoutManager {
  constructor() {
    this.layouts = new Map(); // Armazenar layouts em memória
    this.currentLayout = 'default'; // Layout atual
    this.loadLayouts(); // Carregar do localStorage
  }

  // Inicializar sistema de layouts
  static init() {
    const manager = new LayoutManager();
    console.log('✅ LayoutManager inicializado');
    return manager;
  }

  save(layoutName) {
    const state = this.captureState();
    this.layouts.set(layoutName, state);
    this.saveToStorage();
    console.log(`💾 Layout "${layoutName}" salvo (${Object.keys(state).length} elementos)`);
  }

  load(layoutName) {
    const state = this.layouts.get(layoutName);
    if (!state) {
      console.warn(`⚠️ Layout "${layoutName}" não encontrado`);
      return;
    }
    this.restoreState(state);
    this.currentLayout = layoutName;
    console.log(`📂 Layout "${layoutName}" carregado`);
  }

  reset() {
    // Resetar todas as posições
    document.querySelectorAll('[data-draggable="true"]').forEach((el) => {
      el.style.left = '';
      el.style.top = '';
      el.style.position = '';
    });
    this.currentLayout = 'default';
    console.log('🔄 Layout resetado para padrão');
  }

  captureState() {
    const state = {};

    // Capturar posições dos elementos draggable
    document.querySelectorAll('[data-draggable="true"]').forEach((el) => {
      if (el.id) {
        state[el.id] = {
          left: el.style.left,
          top: el.style.top,
          position: el.style.position
        };
      }
    });

    // Capturar estados das janelas
    document.querySelectorAll('.dashboard-window').forEach((el) => {
      if (el.id) {
        state[el.id] = {
          minimized: el.classList.contains('window-minimized'),
          left: el.style.left,
          top: el.style.top,
          width: el.style.width,
          height: el.style.height,
          zIndex: el.style.zIndex
        };
      }
    });

    return state;
  }

  restoreState(state) {
    Object.entries(state).forEach(([id, props]) => {
      const el = document.getElementById(id);
      if (!el) return;

      // Restaurar posição
      if (props.left) el.style.left = props.left;
      if (props.top) el.style.top = props.top;
      if (props.position) el.style.position = props.position;

      // Restaurar tamanho (janelas)
      if (props.width) el.style.width = props.width;
      if (props.height) el.style.height = props.height;
      if (props.zIndex) el.style.zIndex = props.zIndex;

      // Restaurar estado minimized (janelas)
      if (props.minimized !== undefined) {
        el.classList.toggle('window-minimized', props.minimized);
      }
    });
  }

  loadLayouts() {
    try {
      const saved = localStorage.getItem('dashboard-layouts');
      if (saved) {
        const data = JSON.parse(saved);
        this.layouts = new Map(Object.entries(data));
        console.log(`📂 ${this.layouts.size} layouts carregados do localStorage`);
      }
    } catch (e) {
      console.warn('⚠️ Erro ao carregar layouts:', e);
    }
  }

  saveToStorage() {
    try {
      const data = Object.fromEntries(this.layouts);
      localStorage.setItem('dashboard-layouts', JSON.stringify(data));
    } catch (e) {
      console.warn('⚠️ Erro ao salvar layouts:', e);
    }
  }

  listLayouts() {
    return Array.from(this.layouts.keys());
  }

  deleteLayout(layoutName) {
    if (this.layouts.delete(layoutName)) {
      this.saveToStorage();
      console.log(`🗑️ Layout "${layoutName}" deletado`);
    }
  }
}

// Inicializar quando DOM estiver pronto
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => LayoutManager.init());
} else {
  LayoutManager.init();
}
