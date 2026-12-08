function ativarToast(toast) {
  let timer;

  function fechar() {
    clearTimeout(timer);
    toast.classList.add('saindo');
    setTimeout(() => toast.remove(), 200);
  }

  toast.querySelector('.app-toast__close').addEventListener('click', fechar);
  timer = setTimeout(fechar, 4500);
}

function mostrarToast(mensagem, tipo = 'info') {
  const container = document.getElementById('flashToasts');
  if (!container) return;

  const toast = document.createElement('div');
  toast.className = 'app-toast app-toast--' + tipo;
  toast.setAttribute('role', tipo === 'erro' ? 'alert' : 'status');

  const icone = document.createElement('span');
  icone.className = 'app-toast__icon';
  icone.setAttribute('aria-hidden', 'true');

  const texto = document.createElement('span');
  texto.className = 'app-toast__message';
  texto.textContent = mensagem;

  const fechar = document.createElement('button');
  fechar.type = 'button';
  fechar.className = 'app-toast__close';
  fechar.setAttribute('aria-label', 'Fechar aviso');
  fechar.innerHTML = '&times;';

  toast.append(icone, texto, fechar);
  container.appendChild(toast);
  ativarToast(toast);
}

document.querySelectorAll('.app-toast').forEach(ativarToast);