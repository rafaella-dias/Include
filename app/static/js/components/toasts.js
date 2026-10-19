
document.querySelectorAll('.app-toast').forEach(toast => {
    let timer;

    function fecharToast() {
        clearTimeout(timer);
        toast.classList.add('saindo');

        toast.addEventListener('transitionend', () => {
            toast.remove();
        }, { once: true });

        setTimeout(() => toast.remove(), 200);
    }

    toast.querySelector('.app-toast__close')
        .addEventListener('click', fecharToast);

    timer = setTimeout(fecharToast, 3000);
});