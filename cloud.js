/*!
 * SIAP-GR — camada de nuvem (Supabase)
 * ------------------------------------------------------------
 * Autenticação real, leitura/escrita do estado do clube e
 * sincronização em tempo real entre dispositivos.
 * A chave usada é a "publishable/anon": pública por desenho.
 * A segurança é garantida pelas políticas RLS na base de dados.
 */
(function () {
  'use strict';

  var URL = 'https://fhoaxjxsxmedwcrukilb.supabase.co';
  var KEY = 'sb_publishable_hN_R4wQ6z_qGZ5QgO_7Lkw_YLGU7zr8';
  var RECOVERY = /type=recovery/.test(window.location.hash || '');

  var client = window.supabase.createClient(URL, KEY, {
    auth: {
      persistSession: true,
      autoRefreshToken: true,
      detectSessionInUrl: true,
      storageKey: 'siapgr-auth'
    }
  });

  var uid = null;
  var rev = 0;
  var ready = false;
  var dirty = false;
  var lastData = null;
  var timer = null;
  var inflight = false;
  var again = false;
  var onStatus = null;
  var onData = null;
  var pendingRemote = null;

  function setStatus(s) { if (onStatus) onStatus(s); }

  function normalizeEmail(v) {
    var s = String(v == null ? '' : v).trim();
    if (!s) return '';
    if (s.indexOf('@') < 0) s += '@siapgr.local';
    return s.toLowerCase();
  }

  function setToken(session) {
    if (!session || !session.access_token) return;
    try { client.realtime.setAuth(session.access_token); } catch (e) { /* versão antiga */ }
  }

  /* ------------------------------ auth ------------------------------ */
  async function getSession() {
    try {
      var r = await client.auth.getSession();
      return r && r.data ? r.data.session : null;
    } catch (e) { return null; }
  }

  async function signIn(login, password) {
    var r = await client.auth.signInWithPassword({ email: normalizeEmail(login), password: password });
    if (!r.error && r.data && r.data.session) setToken(r.data.session);
    return r;
  }

  async function signUp(login, password, name) {
    // Cliente isolado: não interfere com a sessão do super-admin.
    var tmp = window.supabase.createClient(URL, KEY, {
      auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false, storageKey: 'siapgr-tmp-' + Date.now() }
    });
    var r = await tmp.auth.signUp({
      email: normalizeEmail(login),
      password: password,
      options: { data: { name: name } }
    });
    try { await tmp.auth.signOut(); } catch (e) { /* ignorar */ }
    return r;
  }

  async function signOut() {
    try { await client.auth.signOut(); } catch (e) { /* ignorar */ }
    uid = null;
    ready = false;
    dirty = false;
  }

  async function profile(id) {
    var r = await client.from('profiles').select('*').eq('id', id).maybeSingle();
    if (r.error) throw r.error;
    return r.data;
  }

  async function listUsers() {
    return client.from('profiles').select('*').order('created_at', { ascending: true });
  }

  async function setUser(id, role, name, active) {
    return client.rpc('admin_set_user', {
      p_id: id,
      p_role: role,
      p_name: name == null ? null : name,
      p_active: active == null ? null : active
    });
  }

  async function bootstrap(name, code) {
    return client.rpc('bootstrap_super', { p_name: name, p_code: code });
  }

  async function touch() {
    try { await client.rpc('touch_me'); } catch (e) { /* ignorar */ }
  }

  async function updatePassword(pass) {
    return client.auth.updateUser({ password: pass });
  }

  async function resetEmail(email) {
    return client.auth.resetPasswordForEmail(email, {
      redirectTo: window.location.origin + window.location.pathname
    });
  }

  async function currentEmail() {
    try {
      var r = await client.auth.getUser();
      return r && r.data && r.data.user ? r.data.user.email : null;
    } catch (e) { return null; }
  }

  /* --------------------------- estado --------------------------- */
  async function pull() {
    var r = await client.from('club_state').select('data,rev').eq('id', 'default').maybeSingle();
    if (r.error) throw r.error;
    if (!r.data) return null;
    rev = Number(r.data.rev) || 0;
    var d = r.data.data;
    if (!d || !Object.keys(d).length) return null;
    return d;
  }

  function push(data) {
    if (!ready || !data) return;
    lastData = data;
    dirty = true;
    setStatus('pending');
    clearTimeout(timer);
    timer = setTimeout(function () { flush(); }, 600);
  }

  async function flush() {
    if (!ready || !lastData) return;
    if (inflight) { again = true; return; }
    inflight = true;
    try {
      var r = await client.from('club_state')
        .update({ data: lastData })
        .eq('id', 'default')
        .eq('rev', rev)
        .select('rev');

      if (r.error) throw r.error;

      if (r.data && r.data.length) {
        rev = Number(r.data[0].rev) || rev;
      } else {
        // Outro dispositivo gravou entretanto: reler e reenviar.
        var cur = await client.from('club_state').select('rev').eq('id', 'default').maybeSingle();
        if (cur.error) throw cur.error;
        if (cur.data) rev = Number(cur.data.rev) || 0;
        var r2 = await client.from('club_state')
          .update({ data: lastData })
          .eq('id', 'default')
          .eq('rev', rev)
          .select('rev');
        if (r2.error) throw r2.error;
        if (r2.data && r2.data.length) rev = Number(r2.data[0].rev) || rev;
      }

      dirty = false;
      setStatus('synced');
    } catch (e) {
      setStatus(navigator.onLine === false ? 'offline' : 'error');
    } finally {
      inflight = false;
      if (again) { again = false; flush(); }
    }
  }

  function applyRemote(d) {
    if (!d) return;
    var a = document.activeElement;
    if (a && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) {
      pendingRemote = d;
      return;
    }
    if (onData) onData(d);
  }

  function subscribe(handler) {
    onData = handler;

    document.addEventListener('focusout', function () {
      if (pendingRemote) {
        var d = pendingRemote;
        pendingRemote = null;
        setTimeout(function () { if (onData) onData(d); }, 250);
      }
    });

    try {
      client.channel('club-state')
        .on('postgres_changes',
          { event: 'UPDATE', schema: 'public', table: 'club_state', filter: 'id=eq.default' },
          function (p) {
            if (!p || !p.new) return;
            var nr = Number(p.new.rev) || 0;
            if (nr <= rev) return;
            rev = nr;
            applyRemote(p.new.data);
          })
        .subscribe(function (state) {
          if (state === 'SUBSCRIBED') setStatus(dirty ? 'pending' : 'synced');
        });
    } catch (e) { /* sem realtime */ }

    window.addEventListener('online', function () {
      if (ready && dirty) flush();
    });
    setInterval(function () {
      if (ready && dirty) flush();
    }, 30000);
  }

  window.Cloud = {
    client: client,
    recovery: RECOVERY,
    normalizeEmail: normalizeEmail,
    getSession: getSession,
    setToken: setToken,
    signIn: signIn,
    signUp: signUp,
    signOut: signOut,
    profile: profile,
    listUsers: listUsers,
    setUser: setUser,
    bootstrap: bootstrap,
    touch: touch,
    updatePassword: updatePassword,
    resetEmail: resetEmail,
    currentEmail: currentEmail,
    pull: pull,
    push: push,
    subscribe: subscribe,
    activate: function (id) { uid = id; ready = true; },
    deactivate: function () { uid = null; ready = false; },
    onStatus: function (fn) { onStatus = fn; },
    isDirty: function () { return dirty; }
  };
})();
