(() => {
  'use strict';
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text) n.textContent = text;
    return n;
  }
  fetch('/api/auth/me', { credentials: 'same-origin' })
    .then((r) => { if (r.status === 401) { location.href = '/login'; throw new Error('signed out'); } return r.json(); })
    .then((me) => {
      const bar = el('div'); bar.id = 'nn-bar';
      bar.appendChild(el('span', 'nn-who', me.username));
      if (me.role === 'superadmin') {
        const a = el('a', '', 'Admin'); a.href = '/admin'; bar.appendChild(a);
      }
      const out = el('button', '', 'Log out'); out.type = 'button';
      out.addEventListener('click', async () => {
        out.disabled = true;
        try { await fetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: '{}' }); } catch (e) { /* ignore */ }
        location.href = '/login';
      });
      bar.appendChild(out);
      document.body.appendChild(bar);
    })
    .catch(() => {});
})();
