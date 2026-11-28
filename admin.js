(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const MAX = 10;
  const state = { users: [], stats: null, filter: '', editing: null };

  /* ---------- helpers ---------- */
  async function api(method, url, body) {
    const res = await fetch(url, {
      method, credentials: 'same-origin',
      headers: body ? { 'Content-Type': 'application/json' } : {},
      body: body ? JSON.stringify(body) : undefined
    });
    let data = null;
    try { data = await res.json(); } catch (e) { /* no body */ }
    if (res.status === 401) { location.href = '/login'; throw new Error('Session expired'); }
    if (!res.ok) {
      const err = new Error((data && data.error) || 'Request failed');
      err.status = res.status; err.code = data && data.code;
      throw err;
    }
    return data;
  }
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function toast(message, type) {
    const t = el('div', 'toast ' + (type || 'ok'), message);
    $('toasts').appendChild(t);
    setTimeout(() => t.remove(), 4200);
  }
  const fmt = (iso) => (iso ? new Date(iso).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '-');

  /* ---------- rendering ---------- */
  function renderStats() {
    const s = state.stats; if (!s) return;
    $('s-total').textContent = s.total;
    $('s-active').textContent = s.active;
    $('s-blocked').textContent = s.blocked;
    $('s-remaining').textContent = s.remaining;
    $('s-cap').textContent = `of ${s.max} slots used`;
    $('s-rem-note').textContent = s.remaining > 0 ? 'Available to create' : 'Limit reached';
    const bar = $('s-bar');
    bar.style.width = Math.round((s.total / s.max) * 100) + '%';
    bar.parentElement.classList.toggle('full', s.remaining <= 0);
    const add = $('add');
    add.disabled = s.remaining <= 0;
    add.title = s.remaining <= 0 ? `User limit reached (${MAX}). Delete a user to free a slot.` : '';
  }

  function renderUsers() {
    const rows = $('rows');
    rows.replaceChildren();
    const f = state.filter.trim().toLowerCase();
    const list = state.users.filter((u) => !f || u.username.toLowerCase().includes(f));
    $('empty').hidden = list.length > 0;
    $('empty').textContent = state.users.length ? 'No users match your search.' : 'No users yet. Click "Add user" to create the first one.';
    for (const u of list) {
      const tr = el('tr');
      const cell = (label, child, cls) => {
        const td = el('td', cls || '');
        td.dataset.label = label;
        td.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
        tr.appendChild(td);
      };
      cell('Username', el('span', 'uname', u.username));
      cell('Status', el('span', 'pill ' + u.status, u.status));
      cell('Created', el('span', 'muted', fmt(u.created_at)));
      cell('Last sign-in', el('span', 'muted', fmt(u.last_login_at)));

      const acts = el('div', 'acts');
      const mk = (label, action, cls) => {
        const b = el('button', 'btn sm ' + (cls || 'alt'), label);
        b.type = 'button'; b.dataset.action = action; b.dataset.id = u.id;
        acts.appendChild(b);
      };
      mk('Edit', 'edit');
      mk(u.status === 'active' ? 'Block' : 'Unblock', u.status === 'active' ? 'block' : 'unblock');
      mk('Delete', 'delete', 'danger');
      cell('Actions', acts, 'r');
      rows.appendChild(tr);
    }
  }

  const ACTIONS = {
    'auth.login': 'signed in', 'auth.login_failed': 'failed sign-in for', 'auth.login_blocked': 'blocked user tried to sign in',
    'user.create': 'created user', 'user.block': 'blocked user', 'user.unblock': 'unblocked user',
    'user.delete': 'deleted user', 'user.password_change': 'changed password of', 'user.rename': 'renamed',
    'superadmin.created': 'Super Admin created', 'superadmin.password_reset': 'Super Admin password reset'
  };
  function renderAudit(events) {
    const ul = $('audit');
    ul.replaceChildren();
    if (!events.length) { ul.appendChild(el('li', '', 'No activity yet.')); return; }
    for (const e of events) {
      const li = el('li');
      li.appendChild(el('time', '', fmt(e.at)));
      const t = el('span');
      if (e.actor) { t.appendChild(el('span', 'who', e.actor)); t.appendChild(document.createTextNode(' ')); }
      t.appendChild(document.createTextNode(ACTIONS[e.action] || e.action));
      if (e.target) { t.appendChild(document.createTextNode(' ')); t.appendChild(el('span', 'who', e.target)); }
      li.appendChild(t);
      ul.appendChild(li);
    }
  }

  async function refresh() {
    const [stats, users, audit] = await Promise.all([api('GET', '/api/admin/stats'), api('GET', '/api/admin/users'), api('GET', '/api/admin/audit')]);
    state.stats = stats; state.users = users.users;
    renderStats(); renderUsers(); renderAudit(audit.events);
  }

  /* ---------- dialogs ---------- */
  const dlg = $('dlg-user'), form = $('user-form'), ferr = $('f-err'), pwInput = $('f-password');

  function genPassword() {
    const set = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_';
    for (;;) {
      const b = new Uint32Array(16); crypto.getRandomValues(b);
      const p = Array.from(b, (n) => set[n % set.length]).join('');
      if (/[A-Za-z]/.test(p) && /[0-9]/.test(p)) return p;
    }
  }
  function openUser(user) {
    state.editing = user || null;
    ferr.hidden = true; form.reset();
    pwInput.type = 'password'; $('f-show').textContent = 'Show';
    $('dlg-title').textContent = user ? 'Edit user' : 'Add user';
    $('f-username').value = user ? user.username : '';
    $('f-active').checked = user ? user.status === 'active' : true;
    $('pw-label').textContent = user ? 'New password (optional)' : 'Password';
    $('pw-hint').textContent = user ? 'Leave empty to keep the current password. Changing it signs the user out.' : 'At least 10 characters with a letter and a number.';
    dlg.showModal();
    $('f-username').focus();
  }
  $('add').addEventListener('click', () => openUser(null));
  $('f-cancel').addEventListener('click', () => dlg.close());
  $('f-show').addEventListener('click', (e) => {
    const show = pwInput.type === 'password';
    pwInput.type = show ? 'text' : 'password';
    e.currentTarget.textContent = show ? 'Hide' : 'Show';
  });
  $('f-gen').addEventListener('click', () => { pwInput.value = genPassword(); pwInput.type = 'text'; $('f-show').textContent = 'Hide'; });
  $('f-copy').addEventListener('click', async () => {
    if (!pwInput.value) return;
    try { await navigator.clipboard.writeText(pwInput.value); toast('Password copied'); } catch (e) { pwInput.select(); toast('Press Ctrl+C to copy', 'err'); }
  });

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    ferr.hidden = true;
    const save = $('f-save');
    const body = { username: $('f-username').value.trim(), status: $('f-active').checked ? 'active' : 'blocked' };
    if (pwInput.value) body.password = pwInput.value;
    save.disabled = true;
    try {
      if (state.editing) await api('PATCH', '/api/admin/users/' + state.editing.id, body);
      else await api('POST', '/api/admin/users', body);
      dlg.close();
      toast(state.editing ? 'User updated' : 'User created');
      await refresh();
    } catch (err) {
      ferr.textContent = err.message; ferr.hidden = false;
    } finally { save.disabled = false; }
  });

  function confirmBox({ title, text, yes, danger }) {
    return new Promise((resolve) => {
      const box = $('dlg-confirm'), ok = $('c-yes'), no = $('c-no');
      $('c-title').textContent = title; $('c-text').textContent = text; ok.textContent = yes;
      ok.className = 'btn ' + (danger ? 'danger' : '');
      let result = false;
      const onYes = () => { result = true; box.close(); };
      const onNo = () => box.close();
      const done = () => { ok.removeEventListener('click', onYes); no.removeEventListener('click', onNo); resolve(result); };
      ok.addEventListener('click', onYes); no.addEventListener('click', onNo);
      box.addEventListener('close', done, { once: true });
      box.showModal();
    });
  }

  $('rows').addEventListener('click', async (e) => {
    const b = e.target.closest('button[data-action]');
    if (!b) return;
    const u = state.users.find((x) => String(x.id) === b.dataset.id);
    if (!u) return;
    const action = b.dataset.action;
    try {
      if (action === 'edit') return openUser(u);
      if (action === 'block') {
        if (!(await confirmBox({ title: 'Block ' + u.username + '?', text: 'They will be signed out immediately and cannot sign in until you unblock them.', yes: 'Block', danger: true }))) return;
        await api('PATCH', '/api/admin/users/' + u.id, { status: 'blocked' }); toast('User blocked');
      } else if (action === 'unblock') {
        await api('PATCH', '/api/admin/users/' + u.id, { status: 'active' }); toast('User unblocked');
      } else if (action === 'delete') {
        if (!(await confirmBox({ title: 'Delete ' + u.username + '?', text: 'This permanently removes the account and frees one slot. This cannot be undone.', yes: 'Delete', danger: true }))) return;
        await api('DELETE', '/api/admin/users/' + u.id); toast('User deleted');
      }
      await refresh();
    } catch (err) { toast(err.message, 'err'); }
  });

  $('search').addEventListener('input', (e) => { state.filter = e.target.value; renderUsers(); });
  $('logout').addEventListener('click', async () => {
    try { await api('POST', '/api/auth/logout', {}); } catch (e) { /* ignore */ }
    location.href = '/login';
  });

  api('GET', '/api/auth/me').then((me) => { $('me').textContent = me.username; }).catch(() => {});
  refresh().catch((e) => toast(e.message, 'err'));
})();
