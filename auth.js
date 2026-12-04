/*!
 * SIAP-GR — Autenticação e administração (Supabase Auth)
 * ------------------------------------------------------
 * Login real no servidor, perfis (super-admin / treinador),
 * gestão de utilizadores e estado de sincronização.
 */
(function () {
  'use strict';

  var IDLE_MIN = 30;
  var OFFLINE_DAYS = 7;
  var PROFILE_KEY = 'siapgr_profile_v1';

  var profile = null;
  var started = false;
  var onReadyCb = null;
  var lastTouch = 0;
  var idleTimer = null;
  var adminUsers = [];

  /* ------------------------------ utils ------------------------------ */
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function fmt(iso) {
    if (!iso) return '—';
    try { return new Date(iso).toLocaleString('pt-PT', { dateStyle: 'short', timeStyle: 'short' }); }
    catch (e) { return iso; }
  }
  function roleLabel(r) {
    return r === 'super' ? 'super-admin' : r === 'admin' ? 'treinador' : 'sem acesso';
  }
  function cacheProfile(p) {
    try {
      localStorage.setItem(PROFILE_KEY, JSON.stringify({
        uid: p.id, name: p.name, email: p.email, role: p.role, active: p.active !== false, ts: Date.now()
      }));
    } catch (e) { /* ignorar */ }
  }
  function cachedProfile() {
    try { return JSON.parse(localStorage.getItem(PROFILE_KEY)); } catch (e) { return null; }
  }
  function fresh(ts) {
    return ts && (Date.now() - ts) < OFFLINE_DAYS * 86400000;
  }

  /* -------------------------------- CSS -------------------------------- */
  function injectStyle() {
    if (document.getElementById('siapgr-auth-css')) return;
    var st = document.createElement('style');
    st.id = 'siapgr-auth-css';
    st.textContent = [
      '#siapgr-login{position:fixed;inset:0;z-index:9999;display:flex;align-items:center;justify-content:center;padding:20px;overflow:auto;',
      'background:linear-gradient(rgba(7,18,12,.9),rgba(7,18,12,.95)),url("arena.jpg") center/cover no-repeat}',
      '#siapgr-login .auth-card{width:100%;max-width:410px;background:rgba(20,37,27,.97);border:1px solid #2f5a44;border-radius:18px;',
      'padding:26px;box-shadow:0 18px 60px rgba(0,0,0,.55)}',
      '#siapgr-login .auth-logo{width:84px;height:84px;border-radius:14px;display:block;margin:0 auto 12px}',
      '#siapgr-login h1{margin:0;text-align:center;font-size:27px;letter-spacing:.5px}',
      '#siapgr-login .auth-sub{margin:4px 0 18px;text-align:center;font-size:11px;letter-spacing:1.4px;color:#b4c8ba}',
      '#siapgr-login label{margin:12px 0;font-size:14px;color:#cfe3d6}',
      '#siapgr-login input{width:100%;margin-top:6px;padding:13px}',
      '#siapgr-login .auth-btn{width:100%;margin-top:14px;padding:14px;font-weight:bold;font-size:16px}',
      '#siapgr-login .auth-alt{width:100%;margin-top:8px;padding:11px;background:#24372c;font-size:14px}',
      '#siapgr-login .auth-msg{min-height:20px;margin-top:12px;font-size:14px;color:#ffb3b8;text-align:center}',
      '#siapgr-login .auth-foot{margin-top:16px;font-size:12px;color:#93ab9b;text-align:center;line-height:1.5}',
      '#siapgr-login .auth-link{display:block;width:100%;margin-top:14px;background:none;border:none;color:#8fd0a6;font-size:13px;text-decoration:underline;padding:6px}',
      '#siapgr-bar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:10px 18px;',
      'background:rgba(8,24,16,.85);border-bottom:1px solid #2a4a38;font-size:14px}',
      '#siapgr-bar .who{color:#b4c8ba}#siapgr-bar .who strong{color:#eef8f0}',
      '#siapgr-bar .sync{font-size:12px;color:#9fb8a8}#siapgr-bar .sync.ok{color:#8fe3b0}',
      '#siapgr-bar .sync.wait{color:#e8d18a}#siapgr-bar .sync.warn{color:#ffb3b8}',
      '#siapgr-bar button{padding:8px 14px;font-size:14px;background:#9b393e}',
      '#siapgr-admin .grid input,#siapgr-admin .grid select{width:100%}',
      '#siapgr-admin table td,#siapgr-admin table th{font-size:14px}',
      '#siapgr-admin select{padding:8px}',
      '@media(max-width:520px){#siapgr-login .auth-card{padding:20px}#siapgr-login h1{font-size:23px}}'
    ].join('');
    document.head.appendChild(st);
  }

  /* ------------------------------ ecrãs ------------------------------ */
  function card(inner) {
    var el = document.createElement('div');
    el.id = 'siapgr-login';
    el.innerHTML = '<div class="auth-card">' +
      '<img class="auth-logo" src="icon.png" alt="SCA Futsal">' +
      inner + '</div>';
    document.body.appendChild(el);
    return el;
  }

  function showLogin(msg) {
    var old = document.getElementById('siapgr-login');
    if (old) old.remove();
    var el = card(
      '<h1>SIAP-GR</h1>' +
      '<p class="auth-sub">SPORTING CLUBE DE ARCOZELO · FUTSAL</p>' +
      '<form onsubmit="Auth.submit(event)" autocomplete="on">' +
      '<label>Email ou utilizador<input id="auth-user" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required></label>' +
      '<label>Palavra-passe<input id="auth-pass" name="password" type="password" autocomplete="current-password" required></label>' +
      '<div class="auth-msg" id="auth-msg"></div>' +
      '<button class="auth-btn" id="auth-go" type="submit">Entrar</button>' +
      '</form>' +
      '<button type="button" class="auth-link" onclick="Auth.showSetup()">Primeiro acesso — criar super-admin</button>' +
      '<p class="auth-foot">Área reservada à equipa técnica.<br>A sessão expira após ' + IDLE_MIN + ' minutos de inatividade.</p>'
    );
    if (msg) el.querySelector('#auth-msg').textContent = msg;
    setTimeout(function () {
      var u = el.querySelector('#auth-user');
      if (u) u.focus();
    }, 60);
  }

  function showSetup() {
    var old = document.getElementById('siapgr-login');
    if (old) old.remove();
    card(
      '<h1>Primeiro acesso</h1>' +
      '<p class="auth-sub">CRIAR CONTA DE SUPER-ADMIN</p>' +
      '<form onsubmit="Auth.setup(event)">' +
      '<label>Nome<input id="su-name" value="Super Administrador" required maxlength="60"></label>' +
      '<label>Email<input id="su-email" type="email" autocomplete="email" required placeholder="rualternativa@gmail.com"></label>' +
      '<label>Palavra-passe<input id="su-pass" type="password" autocomplete="new-password" required minlength="8"></label>' +
      '<label>Código de instalação<input id="su-code" required placeholder="SCA-XXXX-XXXX-XXXX" autocapitalize="characters" spellcheck="false"></label>' +
      '<div class="auth-msg" id="auth-msg"></div>' +
      '<button class="auth-btn" id="auth-go" type="submit">Criar super-admin</button>' +
      '<button type="button" class="auth-alt" onclick="Auth.showLogin()">Voltar</button>' +
      '</form>' +
      '<p class="auth-foot">O código de instalação é fornecido com o projeto e só funciona uma vez.</p>'
    );
  }

  function showReset() {
    var old = document.getElementById('siapgr-login');
    if (old) old.remove();
    card(
      '<h1>Nova palavra-passe</h1>' +
      '<p class="auth-sub">RECUPERAÇÃO DE CONTA</p>' +
      '<form onsubmit="Auth.submitReset(event)">' +
      '<label>Nova palavra-passe<input id="rs-pass" type="password" autocomplete="new-password" required minlength="8"></label>' +
      '<label>Repetir palavra-passe<input id="rs-rep" type="password" autocomplete="new-password" required minlength="8"></label>' +
      '<div class="auth-msg" id="auth-msg"></div>' +
      '<button class="auth-btn" id="auth-go" type="submit">Guardar palavra-passe</button>' +
      '</form>'
    );
  }

  function hideLogin() {
    var el = document.getElementById('siapgr-login');
    if (el) el.remove();
  }

  function showBar(p, offline) {
    if (document.getElementById('siapgr-bar')) return;
    var header = document.querySelector('header');
    if (!header) return;
    var bar = document.createElement('div');
    bar.id = 'siapgr-bar';
    bar.innerHTML =
      '<span class="who">Sessão: <strong>' + esc(p.name || p.email || 'utilizador') + '</strong> · ' + roleLabel(p.role) + '</span>' +
      '<span class="sync" id="siapgr-sync">' + (offline ? '● Offline — por sincronizar' : '…') + '</span>' +
      '<button type="button" onclick="Auth.logout()">Terminar sessão</button>';
    header.parentNode.insertBefore(bar, header.nextSibling);
    updateSync(offline ? 'offline' : 'synced');
  }

  function updateSync(state) {
    var el = document.getElementById('siapgr-sync');
    if (!el) return;
    var map = {
      synced: ['ok', '✓ Sincronizado'],
      pending: ['wait', '⏳ A guardar…'],
      offline: ['warn', '● Offline — por sincronizar'],
      error: ['warn', '⚠ Falha ao guardar']
    };
    var m = map[state] || ['', ''];
    el.className = 'sync ' + m[0];
    el.textContent = m[1];
  }

  /* ----------------------------- acções ----------------------------- */
  function setMsg(text) {
    var m = document.getElementById('auth-msg');
    if (m) m.textContent = text;
  }

  async function submit(e) {
    if (e) e.preventDefault();
    var uEl = document.getElementById('auth-user');
    var pEl = document.getElementById('auth-pass');
    var btn = document.getElementById('auth-go');
    var login = (uEl.value || '').trim();
    var pass = pEl.value || '';
    if (!login || !pass) { setMsg('Preencha os dois campos.'); return; }

    btn.disabled = true;
    btn.textContent = 'A entrar…';
    setMsg('');

    try {
      var r = await Cloud.signIn(login, pass);
      if (r.error) {
        btn.disabled = false;
        btn.textContent = 'Entrar';
        pEl.value = '';
        setMsg('Email/utilizador ou palavra-passe incorretos.');
        pEl.focus();
        return;
      }
      var p = await Cloud.profile(r.data.user.id);
      if (!p) {
        await Cloud.signOut();
        throw new Error('A conta não tem perfil associado. Contacte o super-admin.');
      }
      if (p.active === false || p.role === 'pending') {
        await Cloud.signOut();
        throw new Error('Conta sem acesso. Peça ao super-admin para a ativar.');
      }
      Cloud.touch();
      cacheProfile(p);
      hideLogin();
      showBar(p);
      activate(p);
    } catch (err) {
      btn.disabled = false;
      btn.textContent = 'Entrar';
      setMsg(err && err.message ? err.message : 'Não foi possível entrar. Verifique a ligação.');
    }
  }

  async function setup(e) {
    if (e) e.preventDefault();
    var name = (document.getElementById('su-name').value || '').trim();
    var email = (document.getElementById('su-email').value || '').trim();
    var pass = document.getElementById('su-pass').value || '';
    var code = (document.getElementById('su-code').value || '').trim();
    var btn = document.getElementById('auth-go');

    if (!email) { setMsg('Indique o email.'); return; }
    if (pass.length < 8) { setMsg('A palavra-passe deve ter pelo menos 8 caracteres.'); return; }
    if (!code) { setMsg('Indique o código de instalação.'); return; }

    btn.disabled = true;
    btn.textContent = 'A criar…';
    setMsg('');

    try {
      var up = await Cloud.signUp(email, pass, name);
      if (up.error && !/already/i.test(up.error.message)) throw new Error(up.error.message);

      // Se a conta já existia (tentativa anterior), autenticar com a palavra-passe dada.
      var s = await Cloud.signIn(email, pass);
      if (s.error) throw new Error('Já existe uma conta com este email e a palavra-passe não confere.');

      var b = await Cloud.bootstrap(name, code);
      if (b.error) throw new Error(b.error.message);

      var p = await Cloud.profile(s.data.user.id);
      if (!p) throw new Error('Perfil não encontrado.');

      cacheProfile(p);
      hideLogin();
      showBar(p);
      activate(p);
    } catch (err) {
      try { await Cloud.signOut(); } catch (x) { /* ignorar */ }
      btn.disabled = false;
      btn.textContent = 'Criar super-admin';
      setMsg(err && err.message ? err.message : 'Não foi possível criar a conta.');
    }
  }

  async function submitReset(e) {
    if (e) e.preventDefault();
    var pass = document.getElementById('rs-pass').value || '';
    var rep = document.getElementById('rs-rep').value || '';
    var btn = document.getElementById('auth-go');
    if (pass.length < 8) { setMsg('Mínimo de 8 caracteres.'); return; }
    if (pass !== rep) { setMsg('As palavras-passe não coincidem.'); return; }

    btn.disabled = true;
    btn.textContent = 'A guardar…';
    var r = await Cloud.updatePassword(pass);
    if (r.error) {
      btn.disabled = false;
      btn.textContent = 'Guardar palavra-passe';
      setMsg(r.error.message);
      return;
    }
    await Cloud.signOut();
    alert('Palavra-passe alterada. Entre com a nova palavra-passe.');
    location.replace(location.pathname);
  }

  function activate(p) {
    profile = p;
    Cloud.activate(p.id);
    startApp();
  }

  function startApp() {
    if (started) return;
    started = true;
    if (typeof onReadyCb === 'function') onReadyCb();
  }

  async function logout() {
    try { await Cloud.signOut(); } catch (e) { /* ignorar */ }
    Cloud.deactivate();
    try { localStorage.removeItem(PROFILE_KEY); } catch (e) { /* ignorar */ }
    location.reload();
  }

  /* --------------------------- painel admin --------------------------- */
  function adminHTML() {
    if (!profile || profile.role !== 'super') {
      return '<section><h2>Administração</h2><p>Apenas o super-admin pode aceder a esta área.</p></section>';
    }
    setTimeout(loadUsers, 0);
    return '<div id="siapgr-admin">' +
      '<section><h2>Administração</h2>' +
      '<p class="muted">Sessão iniciada como <strong>' + esc(profile.name || profile.email) + '</strong> (super-admin).</p></section>' +

      '<section><h2>Adicionar utilizador</h2>' +
      '<form onsubmit="Auth.addUser(event)"><div class="grid">' +
      '<label>Nome<input id="au-name" required maxlength="60" placeholder="Nome do treinador"></label>' +
      '<label>Email ou utilizador<input id="au-user" required maxlength="60" autocapitalize="none" spellcheck="false" placeholder="nome@email.com"></label>' +
      '<label>Perfil<select id="au-role"><option value="admin">Treinador (acesso à app)</option><option value="super">Super-admin</option></select></label>' +
      '<label>Palavra-passe<input id="au-pass" type="password" required minlength="8" autocomplete="new-password"></label>' +
      '</div><button>Adicionar utilizador</button></form>' +
      '<p class="muted">Sem email, use um utilizador simples (ex.: <em>treinador1</em>). A conta fica com o endereço interno <em>treinador1@siapgr.local</em>.</p></section>' +

      '<section><h2>Utilizadores</h2><div id="admin-users" class="muted">A carregar…</div></section>' +

      '<section><h2>A minha palavra-passe</h2>' +
      '<form onsubmit="Auth.changePass(event)">' +
      '<label>Palavra-passe atual<input id="cp-old" type="password" required autocomplete="current-password"></label>' +
      '<label>Nova palavra-passe<input id="cp-new" type="password" required minlength="8" autocomplete="new-password"></label>' +
      '<label>Repetir nova palavra-passe<input id="cp-rep" type="password" required minlength="8" autocomplete="new-password"></label>' +
      '<button>Alterar palavra-passe</button></form></section>' +
      '</div>';
  }

  async function loadUsers() {
    var el = document.getElementById('admin-users');
    if (!el) return;
    var r = await Cloud.listUsers();
    if (r.error) {
      el.innerHTML = '<p class="muted">Não foi possível carregar: ' + esc(r.error.message) + '</p>';
      return;
    }
    adminUsers = r.data || [];
    el.innerHTML = renderUsers(adminUsers);
  }

  function renderUsers(users) {
    if (!users.length) return '<p class="muted">Sem utilizadores.</p>';
    var rows = users.map(function (u) {
      var isMe = profile && u.id === profile.id;
      var opts = '<option value="admin"' + (u.role === 'admin' ? ' selected' : '') + '>Treinador</option>' +
        '<option value="super"' + (u.role === 'super' ? ' selected' : '') + '>Super-admin</option>' +
        (u.role === 'pending' ? '<option value="pending" selected>Sem acesso</option>' : '');
      return '<tr><td>' + esc(u.name || '—') + '</td>' +
        '<td>' + esc(u.email || '—') + '</td>' +
        '<td><select onchange="Auth.setRole(\'' + u.id + '\',this.value)">' + opts + '</select></td>' +
        '<td>' + (u.active === false ? 'Desativado' : 'Ativo') + '</td>' +
        '<td>' + fmt(u.last_seen) + '</td>' +
        '<td><button type="button" onclick="Auth.resetPass(\'' + u.id + '\')">Repor</button> ' +
        (isMe ? '<span class="muted">sessão atual</span>' :
          '<button type="button" class="' + (u.active === false ? '' : 'bad') + '" onclick="Auth.toggleActive(\'' + u.id + '\',' + (u.active === false) + ')">' +
          (u.active === false ? 'Ativar' : 'Desativar') + '</button>') +
        '</td></tr>';
    }).join('');

    return '<div class="scroll"><table><thead><tr><th>Nome</th><th>Email</th><th>Perfil</th><th>Estado</th><th>Último acesso</th><th>Ações</th></tr></thead>' +
      '<tbody>' + rows + '</tbody></table></div>' +
      '<p class="muted">Para eliminar definitivamente uma conta, use o painel do Supabase → Authentication → Users.</p>';
  }

  async function addUser(e) {
    if (e) e.preventDefault();
    var name = (document.getElementById('au-name').value || '').trim();
    var login = (document.getElementById('au-user').value || '').trim();
    var role = document.getElementById('au-role').value === 'super' ? 'super' : 'admin';
    var pass = document.getElementById('au-pass').value || '';
    if (!login) { alert('Indique o email ou utilizador.'); return; }
    if (pass.length < 8) { alert('A palavra-passe deve ter pelo menos 8 caracteres.'); return; }

    var up = await Cloud.signUp(login, pass, name || login);
    if (up.error) { alert('Não foi possível criar: ' + up.error.message); return; }
    var id = up.data && up.data.user ? up.data.user.id : null;
    if (!id) { alert('Conta criada, mas sem identificador. Recarregue e verifique.'); return; }

    var r = await Cloud.setUser(id, role, name || login, true);
    if (r.error) { alert('Conta criada, mas sem perfil: ' + r.error.message); return; }

    alert('Utilizador criado: ' + login);
    loadUsers();
  }

  async function setRole(id, role) {
    var r = await Cloud.setUser(id, role, null, null);
    if (r.error) { alert(r.error.message); }
    loadUsers();
  }

  async function toggleActive(id, active) {
    var u = adminUsers.filter(function (x) { return x.id === id; })[0];
    var role = u ? u.role : 'admin';
    var r = await Cloud.setUser(id, role, null, active);
    if (r.error) { alert(r.error.message); }
    loadUsers();
  }

  async function resetPass(id) {
    var u = adminUsers.filter(function (x) { return x.id === id; })[0];
    if (!u) return;
    var email = u.email || '';
    if (!email || /@siapgr\.local$/i.test(email)) {
      alert('Esta conta não tem email real, por isso não é possível enviar um link de recuperação.\n\n' +
        'Alternativas:\n• O utilizador entra e altera a palavra-passe.\n' +
        '• Crie uma nova conta e desative esta.');
      return;
    }
    if (!confirm('Enviar email de recuperação para ' + email + '?')) return;
    var r = await Cloud.resetEmail(email);
    if (r.error) alert('Não foi possível enviar: ' + r.error.message);
    else alert('Email de recuperação enviado para ' + email + '.');
  }

  async function changePass(e) {
    if (e) e.preventDefault();
    var oldP = document.getElementById('cp-old').value || '';
    var newP = document.getElementById('cp-new').value || '';
    var repP = document.getElementById('cp-rep').value || '';
    if (newP.length < 8) { alert('A nova palavra-passe deve ter pelo menos 8 caracteres.'); return; }
    if (newP !== repP) { alert('As palavras-passe novas não coincidem.'); return; }

    var email = await Cloud.currentEmail();
    if (!email) { alert('Sessão inválida. Entre novamente.'); return; }

    var s = await Cloud.signIn(email, oldP);
    if (s.error) { alert('Palavra-passe atual incorreta.'); return; }

    var r = await Cloud.updatePassword(newP);
    if (r.error) { alert('Não foi possível alterar: ' + r.error.message); return; }
    alert('Palavra-passe alterada com sucesso.');
  }

  /* ----------------------------- arranque ----------------------------- */
  async function boot() {
    injectStyle();
    Cloud.onStatus(updateSync);

    if (Cloud.recovery) { showReset(); return; }

    var sess = await Cloud.getSession();
    if (sess) {
      Cloud.setToken(sess);
      try {
        var p = await Cloud.profile(sess.user.id);
        if (p && p.active !== false && p.role !== 'pending') {
          cacheProfile(p);
          Cloud.touch();
          showBar(p);
          activate(p);
          return;
        }
        await Cloud.signOut();
        showLogin('Conta sem acesso. Contacte o super-admin.');
        return;
      } catch (e) {
        var c = cachedProfile();
        if (c && c.uid === sess.user.id && fresh(c.ts) && c.active !== false && c.role !== 'pending') {
          showBar(c, true);
          activate(c);
          return;
        }
        showLogin('Sem ligação à internet. Inicie sessão quando estiver online.');
        return;
      }
    }

    var cached = cachedProfile();
    if (navigator.onLine === false && cached && fresh(cached.ts) && cached.active !== false && cached.role !== 'pending') {
      showBar(cached, true);
      activate(cached);
      return;
    }

    showLogin();
  }

  function start(cb) {
    onReadyCb = cb;
    boot();

    idleTimer = setInterval(function () {
      if (!profile) return;
      if (Date.now() - lastTouch > IDLE_MIN * 60000) {
        logout();
      }
    }, 30000);
    ['pointerdown', 'keydown', 'touchstart'].forEach(function (ev) {
      document.addEventListener(ev, function () { lastTouch = Date.now(); }, { passive: true });
    });
    lastTouch = Date.now();
  }

  window.Auth = {
    start: start,
    submit: submit,
    setup: setup,
    submitReset: submitReset,
    showSetup: showSetup,
    showLogin: showLogin,
    logout: logout,
    addUser: addUser,
    setRole: setRole,
    toggleActive: toggleActive,
    resetPass: resetPass,
    changePass: changePass,
    adminHTML: adminHTML,
    isSuper: function () { return !!profile && profile.role === 'super'; },
    user: function () { return profile ? { name: profile.name, email: profile.email, role: profile.role } : null; }
  };
})();
