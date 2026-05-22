'use strict';

(function initSidebar() {
  const sidebar   = document.getElementById('sidebar');
  const overlay   = document.getElementById('sidebar-overlay');
  const toggleBtn = document.getElementById('sidebar-toggle');
  const closeBtn  = document.getElementById('sidebar-close');

  function open() {
    sidebar.classList.add('open');
    overlay.classList.add('visible');
    toggleBtn.setAttribute('aria-expanded', 'true');
    closeBtn.focus();
  }

  function close() {
    sidebar.classList.remove('open');
    overlay.classList.remove('visible');
    toggleBtn.setAttribute('aria-expanded', 'false');
  }

  toggleBtn.addEventListener('click', () =>
    sidebar.classList.contains('open') ? close() : open()
  );
  closeBtn.addEventListener('click', close);
  overlay.addEventListener('click', close);
  document.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });

  /* Tab switching */
  document.querySelectorAll('.sidebar-tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const tab = btn.dataset.tab;
      document.querySelectorAll('.sidebar-tab-btn').forEach(b => {
        b.classList.toggle('active', b === btn);
        b.setAttribute('aria-selected', String(b === btn));
      });
      document.querySelectorAll('.sidebar-panel').forEach(p => {
        p.classList.toggle('hidden', p.id !== `sidebar-${tab}-panel`);
      });
    });
  });

  /* Close on nav click on small screens */
  document.querySelectorAll('.sidebar-nav-item').forEach(a =>
    a.addEventListener('click', () => { if (window.innerWidth < 1024) close(); })
  );
})();
