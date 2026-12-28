(() => {
  'use strict';
  const names = {config: 'Configuration', overlay: 'Overlay Editor', 'wasm-store': 'WASM Store', 'sdr-ui': 'SDR UI Editor', 'sdr-info': 'SDR Info', 'display-injection': 'Display Injection', 'console': 'Console Logs'};
  const panels = { config: 'config-page', overlay: 'overlay-page', 'wasm-store': 'wasm-store-page', 'sdr-ui': 'sdr-ui-page', 'sdr-info': 'sdr-info-page', 'display-injection': 'display-injection-page', console: 'console-page' };
  let current = null;
  function route() {
    const page = window.location.hash.replace(/^#\/?/, '').toLowerCase();
    return Object.prototype.hasOwnProperty.call(panels, page) ? page : 'config';
  }
  function show(page) {
    if (!Object.prototype.hasOwnProperty.call(panels, page)) page = 'config';
    if (current === page) return;
    for (const [id, elementId] of Object.entries(panels)) {
      document.getElementById(elementId).hidden = id !== page;
      const btn = document.querySelector(`.page-tab[data-page="${id}"]`);
      btn?.classList.toggle('is-active', id === page);
      btn?.setAttribute('aria-pressed', String(id === page));
    }
    document.getElementById('dashboard-section-label').textContent = names[page];
    // Saving a config should never be mistaken for saving the overlay or WASM state.
    for (const btn of document.querySelectorAll('[data-config-action]')) btn.hidden = page !== 'config';
    current = page;
    // Switching the main page starts at its heading, not the previous page scroll.
    window.scrollTo(0, 0);
    document.dispatchEvent(new CustomEvent('dashboard-page', { detail: { page } }));
  }
  // Shortcuts to the sections of the configuration page.
  function setupSectionNav() {
    const nav = document.getElementById('config-section-nav');
    for (const wrapper of document.querySelectorAll('#config-page .config-grid > .config-card-wrapper')) {
      const summary = wrapper.querySelector(':scope > details > summary');
      if (!summary) continue;
      const title = summary.textContent.replace(/\s+/g, ' ').trim();
      const button = document.createElement('button');
      button.type = 'button';
      button.dataset.label = title;
      button.setAttribute('aria-label', title);
      if (wrapper.dataset.advanced === 'true') button.dataset.advanced = 'true';
      button.addEventListener('click', () => {
        wrapper.scrollIntoView({ behavior: 'smooth', block: 'start' });
        summary.focus({ preventScroll: true });
      });
      nav.append(button);
    }
  }
  document.addEventListener('DOMContentLoaded', () => {
    setupSectionNav();
    for (const btn of document.querySelectorAll('.page-tab')) {
      btn.addEventListener('click', () => {
        const page = btn.dataset.page;
        if (route() === page) show(page);
        else window.location.hash = `/${page}`;
      });
    }
    window.addEventListener('hashchange', () => show(route()));
    show(route());
  });
})();
