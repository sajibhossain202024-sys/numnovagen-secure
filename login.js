(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const form = $('login-form'), err = $('err'), btn = $('go'), pw = $('p');

  $('toggle').addEventListener('click', (e) => {
    const show = pw.type === 'password';
    pw.type = show ? 'text' : 'password';
    e.currentTarget.textContent = show ? 'Hide' : 'Show';
    e.currentTarget.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  });

  function fail(message) { err.textContent = message; err.hidden = false; }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    err.hidden = true;
    const username = $('u').value.trim(), password = pw.value;
    if (!username || !password) return fail('Enter your username and password.');
    btn.disabled = true; btn.textContent = 'Signing in...';
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { pw.value = ''; return fail(data.error || 'Sign in failed.'); }
      location.href = data.role === 'superadmin' ? '/admin' : '/app';
    } catch {
      fail('Network error. Please try again.');
    } finally {
      btn.disabled = false; btn.textContent = 'Sign in';
    }
  });
})();
