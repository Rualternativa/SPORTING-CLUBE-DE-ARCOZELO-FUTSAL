/*!
 * SIAP-GR — Autenticação local (super-admin / utilizadores / sessão)
 * ------------------------------------------------------------------
 * Nota de segurança: sendo uma aplicação estática, esta barreira corre
 * no browser. Protege contra acesso casual e uso indevido do tablet,
 * mas não substitui autenticação no servidor. As palavras-passe nunca
 * são guardadas em texto simples: PBKDF2-HMAC-SHA256, 100 000 iterações,
 * salt aleatório por utilizador.
 */
(function () {
  'use strict';

  var AUTH_KEY = 'siapgr_auth_v1';
  var LOG_KEY = 'siapgr_auth_log_v1';
  var SESSION_KEY = 'siapgr_session_v1';
  var ITER = 100000;
  var IDLE_MIN = 30;
  var MAX_FAILS = 5;
  var LOCK_MS = 60000;

  /* ---------------------- SHA-256 / HMAC / PBKDF2 ---------------------- */
  var K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);
  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

  function sha256(data) {
    var len = data.length, bitLen = len * 8;
    var padded = new Uint8Array(((len + 9 + 63) >> 6) << 6);
    padded.set(data);
    padded[len] = 0x80;
    var dv = new DataView(padded.buffer);
    dv.setUint32(padded.length - 8, Math.floor(bitLen / 4294967296));
    dv.setUint32(padded.length - 4, bitLen >>> 0);
    var H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    var w = new Uint32Array(64);
    for (var off = 0; off < padded.length; off += 64) {
      for (var i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
      for (var j = 16; j < 64; j++) {
        var s0 = rotr(w[j - 15], 7) ^ rotr(w[j - 15], 18) ^ (w[j - 15] >>> 3);
        var s1 = rotr(w[j - 2], 17) ^ rotr(w[j - 2], 19) ^ (w[j - 2] >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (var k = 0; k < 64; k++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + K[k] + w[k]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    var out = new Uint8Array(32), odv = new DataView(out.buffer);
    for (var n = 0; n < 8; n++) odv.setUint32(n * 4, H[n]);
    return out;
  }

  function hmac(key, msg) {
    if (key.length > 64) key = sha256(key);
    var k = new Uint8Array(64); k.set(key);
    var ip = new Uint8Array(64 + msg.length);
    for (var i = 0; i < 64; i++) ip[i] = k[i] ^ 0x36;
    ip.set(msg, 64);
    var ih = sha256(ip);
    var op = new Uint8Array(96);
    for (var j = 0; j < 64; j++) op[j] = k[j] ^ 0x5c;
    op.set(ih, 64);
    return sha256(op);
  }

  function pbkdf2js(pass, salt, iter) {
    var passB = new TextEncoder().encode(pass), hLen = 32;
    var s = new Uint8Array(salt.length + 4);
    s.set(salt);
    new DataView(s.buffer).setUint32(salt.length, 1, false);
    var u = hmac(passB, s), t = u.slice();
    for (var i = 1; i < iter; i++) {
      u = hmac(passB, u);
      for (var j = 0; j < hLen; j++) t[j] ^= u[j];
    }
    return t;
  }

  function pbkdf2(pass, salt, iter) {
    if (window.crypto && window.crypto.subtle && window.isSecureContext) {
      return crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits'])
        .then(function (key) {
          return crypto.subtle.deriveBits({ name: 'PBKDF2', salt: salt, iterations: iter, hash: 'SHA-256' }, key, 256);
        })
        .then(function (bits) { return new Uint8Array(bits); })
        .catch(function () { return pbkdf2js(pass, salt, iter); });
    }
    return new Promise(function (resolve) { resolve(pbkdf2js(pass, salt, iter)); });
  }

  /* ------------------------------ helpers ------------------------------ */
  function b64(buf) {
    var a = new Uint8Array(buf), s = '';
    for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
    return btoa(s);
  }
  function unb64(s) {
    var bin = atob(s), a = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
    return a;
  }
  function rnd(n) {
    var a = new Uint8Array(n);
    if (window.crypto && crypto.getRandomValues) crypto.getRandomValues(a);
    else for (var i = 0; i < n; i++) a[i] = Math.floor(Math.random() * 256);
    return a;
  }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function eq(a, b) {
    if (a.length !== b.length) return false;
    var d = 0;
    for (var i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }
  function now() { return Date.now(); }
  function fmt(iso) {
    if (!iso) return '—';
    try { return new Date(iso).toLocaleString('pt-PT', { dateStyle: 'short', timeStyle: 'short' }); }
    catch (e) { return iso; }
  }

  /* --------------------------- armazenamento --------------------------- */
  var SEED = [{
    id: 'u-super',
    name: 'Super Administrador',
    user: 'superadmin',
    role: 'super',
    salt: 'VMxcwLNYzYuCkbIIr+23CQ==',
    hash: 'oc0aUN6NttO+oILZ2Lj4I0294daOvHXSyxDllWHZ3Hw=',
    iter: ITER
  }];

  function readStore() {
    try { return JSON.parse(localStorage.getItem(AUTH_KEY)); } catch (e) { return null; }
  }
  function writeStore(s) {
    try { localStorage.setItem(AUTH_KEY, JSON.stringify(s)); return true; }
    catch (e) { return false; }
  }
  function ensure() {
    var s = readStore();
    if (!s || !Array.isArray(s.users) || !s.users.length) {
      s = {
        v: 1,
        users: SEED.map(function (u) {
          return { id: u.id, name: u.name, user: u.user, role: u.role, salt: u.salt, hash: u.hash, iter: u.iter, created: new Date().toISOString(), last: null };
        })
      };
      writeStore(s);
    }
    return s;
  }
  function findUser(s, username) {
    var u = String(username || '').trim().toLowerCase();
    for (var i = 0; i < s.users.length; i++) if (s.users[i].user.toLowerCase() === u) return s.users[i];
    return null;
  }
  function log(user, ok) {
    try {
      var l = JSON.parse(localStorage.getItem(LOG_KEY)) || [];
      l.unshift({ t: new Date().toISOString(), u: user, ok: !!ok });
      localStorage.setItem(LOG_KEY, JSON.stringify(l.slice(0, 40)));
    } catch (e) { /* sem registo */ }
  }
  function fails() {
    try { return JSON.parse(localStorage.getItem('siapgr_auth_fail')) || {}; } catch (e) { return {}; }
  }
  function setFails(o) {
    try { localStorage.setItem('siapgr_auth_fail', JSON.stringify(o)); } catch (e) { /* ignorar */ }
  }

  /* ------------------------------- sessão ------------------------------ */
  var session = null, ready = false, onReadyCb = null, lastTouch = 0;

  function loadSession() {
    try {
      var s = JSON.parse(sessionStorage.getItem(SESSION_KEY));
      if (!s || !s.uid || !s.exp || s.exp < now()) return null;
      return s;
    } catch (e) { return null; }
  }
  function saveSession() {
    try {
      if (session) sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
      else sessionStorage.removeItem(SESSION_KEY);
    } catch (e) { /* ignorar */ }
  }
  function currentUser() {
    if (!session) return null;
    var s = ensure();
    for (var i = 0; i < s.users.length; i++) if (s.users[i].id === session.uid) return s.users[i];
    return null;
  }

  function touch() {
    if (!session) return;
    var t = now();
    if (t - lastTouch < 30000) return;
    lastTouch = t;
    session.exp = t + IDLE_MIN * 60000;
    saveSession();
  }

  function checkIdle() {
    if (session && session.exp < now()) {
      session = null;
      saveSession();
      location.reload();
    }
  }

  /* -------------------------------- UI -------------------------------- */
  function injectStyle() {
    if (document.getElementById('siapgr-auth-css')) return;
    var st = document.createElement('style');
    st.id = 'siapgr-auth-css';
    st.textContent = [
      '#siapgr-login{position:fixed;inset:0;z-index:9999;display:flex;align-items:center;justify-content:center;padding:20px;overflow:auto;',
      'background:linear-gradient(rgba(7,18,12,.9),rgba(7,18,12,.95)),url("arena.jpg") center/cover no-repeat}',
      '#siapgr-login .auth-card{width:100%;max-width:400px;background:rgba(20,37,27,.97);border:1px solid #2f5a44;border-radius:18px;',
      'padding:26px;box-shadow:0 18px 60px rgba(0,0,0,.55)}',
      '#siapgr-login .auth-logo{width:84px;height:84px;border-radius:14px;display:block;margin:0 auto 12px}',
      '#siapgr-login h1{margin:0;text-align:center;font-size:27px;letter-spacing:.5px}',
      '#siapgr-login .auth-sub{margin:4px 0 18px;text-align:center;font-size:11px;letter-spacing:1.4px;color:#b4c8ba}',
      '#siapgr-login label{margin:12px 0;font-size:14px;color:#cfe3d6}',
      '#siapgr-login input{width:100%;margin-top:6px;padding:13px}',
      '#siapgr-login .auth-btn{width:100%;margin-top:14px;padding:14px;font-weight:bold;font-size:16px}',
      '#siapgr-login .auth-msg{min-height:20px;margin-top:12px;font-size:14px;color:#ffb3b8;text-align:center}',
      '#siapgr-login .auth-msg.ok{color:#8fe3b0}',
      '#siapgr-login .auth-foot{margin-top:16px;font-size:12px;color:#93ab9b;text-align:center;line-height:1.5}',
      '#siapgr-login .auth-hint{margin-top:10px;font-size:12px;color:#93ab9b;text-align:center}',
      '#siapgr-bar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:10px 18px;',
      'background:rgba(8,24,16,.85);border-bottom:1px solid #2a4a38;font-size:14px}',
      '#siapgr-bar .who{color:#b4c8ba}#siapgr-bar .who strong{color:#eef8f0}',
      '#siapgr-bar button{padding:8px 14px;font-size:14px;background:#9b393e}',
      '#siapgr-admin .grid input,#siapgr-admin .grid select{width:100%}',
      '#siapgr-admin table td,#siapgr-admin table th{font-size:14px}',
      '@media(max-width:520px){#siapgr-login .auth-card{padding:20px}#siapgr-login h1{font-size:23px}}'
    ].join('');
    document.head.appendChild(st);
  }

  function showLogin(msg) {
    var old = document.getElementById('siapgr-login');
    if (old) old.remove();
    var el = document.createElement('div');
    el.id = 'siapgr-login';
    el.innerHTML =
      '<form class="auth-card" onsubmit="Auth.submit(event)" autocomplete="on">' +
      '<img class="auth-logo" src="icon.png" alt="SCA Futsal">' +
      '<h1>SIAP-GR</h1>' +
      '<p class="auth-sub">SPORTING CLUBE DE ARCOZELO · FUTSAL</p>' +
      '<label>Utilizador<input id="auth-user" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required></label>' +
      '<label>Palavra-passe<input id="auth-pass" name="password" type="password" autocomplete="current-password" required></label>' +
      '<div class="auth-msg" id="auth-msg"></div>' +
      '<button class="auth-btn" id="auth-go" type="submit">Entrar</button>' +
      '<p class="auth-foot">Área reservada à equipa técnica.<br>A sessão expira após ' + IDLE_MIN + ' minutos de inatividade.</p>' +
      '</form>';
    document.body.appendChild(el);
    if (msg) {
      var m = el.querySelector('#auth-msg');
      m.textContent = msg;
    }
    setTimeout(function () {
      var u = el.querySelector('#auth-user');
      if (u) u.focus();
    }, 60);
  }

  function hideLogin() {
    var el = document.getElementById('siapgr-login');
    if (el) el.remove();
  }

  function showBar(user) {
    if (document.getElementById('siapgr-bar')) return;
    var header = document.querySelector('header');
    if (!header) return;
    var bar = document.createElement('div');
    bar.id = 'siapgr-bar';
    bar.innerHTML = '<span class="who">Sessão: <strong>' + esc(user.name) + '</strong> · ' +
      (user.role === 'super' ? 'super-admin' : 'treinador') + '</span>' +
      '<button type="button" onclick="Auth.logout()">Terminar sessão</button>';
    header.parentNode.insertBefore(bar, header.nextSibling);
  }

  /* ------------------------------ acções ------------------------------ */
  function lockLeft(username) {
    var f = fails()[username.toLowerCase()];
    if (!f || !f.until) return 0;
    return Math.max(0, f.until - now());
  }

  function submit(e) {
    if (e) e.preventDefault();
    var uEl = document.getElementById('auth-user');
    var pEl = document.getElementById('auth-pass');
    var msg = document.getElementById('auth-msg');
    var btn = document.getElementById('auth-go');
    var username = (uEl.value || '').trim();
    var pass = pEl.value || '';
    if (!username || !pass) { msg.textContent = 'Preencha o utilizador e a palavra-passe.'; return; }

    var left = lockLeft(username);
    if (left > 0) {
      msg.textContent = 'Demasiadas tentativas. Tente novamente em ' + Math.ceil(left / 1000) + ' s.';
      return;
    }

    btn.disabled = true;
    btn.textContent = 'A verificar…';
    msg.textContent = '';

    var s = ensure();
    var user = findUser(s, username);

    // Executa sempre o hashing para não revelar se o utilizador existe.
    var salt = user ? unb64(user.salt) : unb64(SEED[0].salt);
    var iter = user ? (user.iter || ITER) : ITER;
    var target = user ? unb64(user.hash) : unb64(SEED[0].hash);

    pbkdf2(pass, salt, iter).then(function (got) {
      var ok = !!user && eq(got, target);
      var f = fails();
      var key = username.toLowerCase();
      if (ok) {
        delete f[key];
        setFails(f);
        session = { uid: user.id, exp: now() + IDLE_MIN * 60000 };
        lastTouch = now();
        saveSession();
        user.last = new Date().toISOString();
        writeStore(s);
        log(username, true);
        hideLogin();
        showBar(user);
        startApp();
      } else {
        var rec = f[key] || { n: 0, until: 0 };
        rec.n = (rec.n || 0) + 1;
        if (rec.n >= MAX_FAILS) { rec.until = now() + LOCK_MS; rec.n = 0; }
        f[key] = rec;
        setFails(f);
        log(username, false);
        btn.disabled = false;
        btn.textContent = 'Entrar';
        pEl.value = '';
        if (rec.until > now()) {
          msg.textContent = 'Demasiadas tentativas. Bloqueado durante 60 s.';
        } else {
          msg.textContent = 'Utilizador ou palavra-passe incorretos.';
        }
        pEl.focus();
      }
    }).catch(function () {
      btn.disabled = false;
      btn.textContent = 'Entrar';
      msg.textContent = 'Não foi possível validar. Recarregue a página.';
    });
  }

  function startApp() {
    if (ready) return;
    ready = true;
    if (typeof onReadyCb === 'function') onReadyCb();
  }

  function logout() {
    session = null;
    saveSession();
    location.reload();
  }

  /* --------------------------- painel admin --------------------------- */
  function adminHTML() {
    var user = currentUser();
    if (!user || user.role !== 'super') {
      return '<section><h2>Administração</h2><p>Apenas o super-admin pode aceder a esta área.</p></section>';
    }
    var s = ensure();
    var logs = [];
    try { logs = JSON.parse(localStorage.getItem(LOG_KEY)) || []; } catch (e) { logs = []; }

    var rows = s.users.map(function (u) {
      return '<tr><td>' + esc(u.name) + '</td><td>' + esc(u.user) + '</td><td>' +
        (u.role === 'super' ? 'super-admin' : 'treinador') + '</td><td>' + fmt(u.last) + '</td><td>' +
        '<button type="button" onclick="Auth.resetPass(\'' + u.id + '\')">Repor palavra-passe</button> ' +
        (u.id === user.id ? '<span class="muted">sessão atual</span>' :
          '<button type="button" class="bad" onclick="Auth.delUser(\'' + u.id + '\')">Eliminar</button>') +
        '</td></tr>';
    }).join('');

    var logRows = logs.slice(0, 25).map(function (l) {
      return '<tr><td>' + fmt(l.t) + '</td><td>' + esc(l.u) + '</td><td>' + (l.ok ? 'Sucesso' : 'Falhou') + '</td></tr>';
    }).join('') || '<tr><td colspan="3" class="muted">Sem registos.</td></tr>';

    return '<div id="siapgr-admin">' +
      '<section><h2>Administração</h2>' +
      '<p class="muted">Sessão iniciada como <strong>' + esc(user.name) + '</strong> (super-admin). ' +
      'A gestão de utilizadores é guardada neste dispositivo.</p></section>' +

      '<section><h2>Adicionar utilizador</h2>' +
      '<form onsubmit="Auth.addUser(event)"><div class="grid">' +
      '<label>Nome<input id="au-name" required maxlength="60" placeholder="Nome do treinador"></label>' +
      '<label>Utilizador<input id="au-user" required maxlength="20" pattern="[A-Za-z0-9._\\-]{3,20}" autocapitalize="none" spellcheck="false" placeholder="ex.: treinador1"></label>' +
      '<label>Perfil<select id="au-role"><option value="admin">Treinador (acesso à app)</option><option value="super">Super-admin</option></select></label>' +
      '<label>Palavra-passe<input id="au-pass" type="password" required minlength="8" autocomplete="new-password"></label>' +
      '</div><button>Adicionar utilizador</button></form></section>' +

      '<section><h2>Utilizadores</h2><div class="scroll"><table>' +
      '<thead><tr><th>Nome</th><th>Utilizador</th><th>Perfil</th><th>Último acesso</th><th>Ações</th></tr></thead>' +
      '<tbody>' + rows + '</tbody></table></div></section>' +

      '<section><h2>A minha palavra-passe</h2>' +
      '<form onsubmit="Auth.changePass(event)">' +
      '<label>Palavra-passe atual<input id="cp-old" type="password" required autocomplete="current-password"></label>' +
      '<label>Nova palavra-passe<input id="cp-new" type="password" required minlength="8" autocomplete="new-password"></label>' +
      '<label>Repetir nova palavra-passe<input id="cp-rep" type="password" required minlength="8" autocomplete="new-password"></label>' +
      '<button>Alterar palavra-passe</button></form></section>' +

      '<section><h2>Registo de acessos</h2><div class="scroll"><table>' +
      '<thead><tr><th>Data</th><th>Utilizador</th><th>Resultado</th></tr></thead>' +
      '<tbody>' + logRows + '</tbody></table></div>' +
      '<p class="muted">Últimos 25 acessos neste dispositivo.</p></section>' +
      '</div>';
  }

  function refreshAdmin() {
    if (typeof go === 'function') go('Admin');
    else if (typeof render === 'function') render();
  }

  function addUser(e) {
    if (e) e.preventDefault();
    var name = (document.getElementById('au-name').value || '').trim();
    var username = (document.getElementById('au-user').value || '').trim();
    var role = document.getElementById('au-role').value === 'super' ? 'super' : 'admin';
    var pass = document.getElementById('au-pass').value || '';
    if (!/^[A-Za-z0-9._-]{3,20}$/.test(username)) { alert('Utilizador inválido: 3 a 20 caracteres (letras, números, . _ -).'); return; }
    if (pass.length < 8) { alert('A palavra-passe deve ter pelo menos 8 caracteres.'); return; }
    var s = ensure();
    if (findUser(s, username)) { alert('Já existe um utilizador com esse nome.'); return; }
    var salt = rnd(16);
    pbkdf2(pass, salt, ITER).then(function (hash) {
      s.users.push({
        id: 'u-' + now().toString(36) + Math.random().toString(36).slice(2, 6),
        name: name || username,
        user: username,
        role: role,
        salt: b64(salt),
        hash: b64(hash),
        iter: ITER,
        created: new Date().toISOString(),
        last: null
      });
      if (!writeStore(s)) { alert('Não foi possível guardar (armazenamento cheio ou bloqueado).'); return; }
      alert('Utilizador "' + username + '" criado.');
      refreshAdmin();
    });
  }

  function delUser(id) {
    var s = ensure();
    var me = currentUser();
    if (me && me.id === id) { alert('Não pode eliminar a sua própria conta.'); return; }
    var target = null;
    for (var i = 0; i < s.users.length; i++) if (s.users[i].id === id) target = s.users[i];
    if (!target) return;
    if (target.role === 'super' && s.users.filter(function (u) { return u.role === 'super'; }).length <= 1) {
      alert('Tem de existir pelo menos um super-admin.'); return;
    }
    if (!confirm('Eliminar o utilizador "' + target.user + '"?')) return;
    s.users = s.users.filter(function (u) { return u.id !== id; });
    writeStore(s);
    refreshAdmin();
  }

  function resetPass(id) {
    var s = ensure();
    var target = null;
    for (var i = 0; i < s.users.length; i++) if (s.users[i].id === id) target = s.users[i];
    if (!target) return;
    var pass = prompt('Nova palavra-passe para "' + target.user + '" (mínimo 8 caracteres):');
    if (pass === null) return;
    if (pass.length < 8) { alert('Demasiado curta (mínimo 8 caracteres).'); return; }
    var salt = rnd(16);
    pbkdf2(pass, salt, ITER).then(function (hash) {
      target.salt = b64(salt);
      target.hash = b64(hash);
      target.iter = ITER;
      writeStore(s);
      alert('Palavra-passe reposta.');
      refreshAdmin();
    });
  }

  function changePass(e) {
    if (e) e.preventDefault();
    var me = currentUser();
    if (!me) { alert('Sessão inválida.'); return; }
    var oldP = document.getElementById('cp-old').value || '';
    var newP = document.getElementById('cp-new').value || '';
    var repP = document.getElementById('cp-rep').value || '';
    if (newP.length < 8) { alert('A nova palavra-passe deve ter pelo menos 8 caracteres.'); return; }
    if (newP !== repP) { alert('As palavras-passe novas não coincidem.'); return; }
    pbkdf2(oldP, unb64(me.salt), me.iter || ITER).then(function (got) {
      if (!eq(got, unb64(me.hash))) { alert('Palavra-passe atual incorreta.'); return; }
      var salt = rnd(16);
      return pbkdf2(newP, salt, ITER).then(function (hash) {
        me.salt = b64(salt);
        me.hash = b64(hash);
        me.iter = ITER;
        var s = ensure();
        for (var i = 0; i < s.users.length; i++) if (s.users[i].id === me.id) s.users[i] = me;
        writeStore(s);
        alert('Palavra-passe alterada com sucesso.');
        refreshAdmin();
      });
    });
  }

  /* ------------------------------- arranque ---------------------------- */
  function start(cb) {
    onReadyCb = cb;
    injectStyle();
    var s = ensure();
    var sess = loadSession();
    var user = null;
    if (sess) {
      for (var i = 0; i < s.users.length; i++) if (s.users[i].id === sess.uid) user = s.users[i];
    }
    if (sess && user) {
      session = sess;
      lastTouch = now();
      showBar(user);
      startApp();
    } else {
      session = null;
      saveSession();
      showLogin(sess ? 'Sessão expirada. Inicie sessão novamente.' : '');
    }
    setInterval(checkIdle, 30000);
    ['pointerdown', 'keydown', 'touchstart', 'visibilitychange'].forEach(function (ev) {
      document.addEventListener(ev, touch, { passive: true });
    });
  }

  window.Auth = {
    start: start,
    submit: submit,
    logout: logout,
    addUser: addUser,
    delUser: delUser,
    resetPass: resetPass,
    changePass: changePass,
    adminHTML: adminHTML,
    isSuper: function () { var u = currentUser(); return !!u && u.role === 'super'; },
    user: function () { var u = currentUser(); return u ? { name: u.name, user: u.user, role: u.role } : null; }
  };
})();
