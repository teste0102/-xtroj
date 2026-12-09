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

    // TODO: Converter cada um em janela

    console.log('✅ WindowSystem inicializado');
    return system;
  }

  createWindow(elementId) {
    // TODO: Criar estrutura de janela
    // - Adicionar barra de título
    // - Adicionar botões (minimize, maximize, close)
    // - Configurar posição inicial
  }

  minimize(windowId) {
    // TODO: Esconder conteúdo, mostrar só título
  }

  maximize(windowId) {
    // TODO: Mostrar conteúdo completo
  }

  close(windowId) {
    // TODO: Fechar janela
  }

  bringToFront(windowId) {
    // TODO: Aumentar z-index dessa janela
  }

  makeResizable(windowId) {
    // TODO: Permitir redimensionamento pelas bordas
  }
}

// Inicializar quando DOM estiver pronto
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => WindowSystem.init());
} else {
  WindowSystem.init();
}
