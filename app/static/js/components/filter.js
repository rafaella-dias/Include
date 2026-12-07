(function () {
  const form = document.getElementById('formBusca');
  const drawer = document.getElementById('filtroDrawer');
  if (!form || !drawer) return;

  const overlay = document.getElementById('filtroOverlay');
  const btnOpen = document.getElementById('btnFiltro');
  const btnClose = document.getElementById('btnFecharFiltro');
  const btnClear = document.getElementById('btnLimparFiltro');
  const checks = () => drawer.querySelectorAll('input[type="checkbox"]');

  let snapshot = '';
  const estado = () => [...checks()].filter(c => c.checked).map(c => c.name + ':' + c.value).sort().join(',');

  function abrir() {
    snapshot = estado();
    drawer.classList.add('is-open');
    drawer.setAttribute('aria-hidden', 'false');
    overlay.hidden = false;
    btnOpen.setAttribute('aria-expanded', 'true');
    document.body.style.overflow = 'hidden';
    btnClose.focus();
  }

  function fechar() {
    if (!drawer.classList.contains('is-open')) return;
    drawer.classList.remove('is-open');
    drawer.setAttribute('aria-hidden', 'true');
    overlay.hidden = true;
    btnOpen.setAttribute('aria-expanded', 'false');
    document.body.style.overflow = '';
    btnOpen.focus();
    if (estado() !== snapshot) form.submit();
  }

  btnOpen.addEventListener('click', abrir);
  btnClose.addEventListener('click', fechar);
  overlay.addEventListener('click', fechar);
  document.addEventListener('keydown', e => { if (e.key === 'Escape') fechar(); });
  btnClear.addEventListener('click', () => checks().forEach(c => c.checked = false));
})();