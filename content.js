// Content script: tombol autofill, deteksi login untuk ditawarkan simpan.
// Aturan keamanan:
//  - Tidak pernah mengisi otomatis tanpa klik pengguna (event.isTrusted).
//  - Origin ditentukan oleh background dari sender, bukan dari halaman.
//  - UI berada di closed shadow DOM sehingga skrip halaman tidak bisa membaca/mengubahnya.
(() => {
  if (window.top !== window) return;

  const send = (m) => chrome.runtime.sendMessage(m).catch(() => null);

  const host = document.createElement('div');
  host.style.cssText = 'all:initial;position:fixed;z-index:2147483647;top:0;left:0;';
  const root = host.attachShadow({ mode: 'closed' });
  root.innerHTML = `<style>
    *{box-sizing:border-box;font:13px system-ui,sans-serif}
    .key{position:fixed;width:24px;height:24px;border:0;border-radius:6px;background:#3b82f6;color:#fff;
      cursor:pointer;display:none;align-items:center;justify-content:center;font-size:14px;padding:0}
    .menu{position:fixed;min-width:220px;max-width:320px;background:#1c1f26;color:#e8eaf0;border:1px solid #333a47;
      border-radius:8px;box-shadow:0 8px 24px #0008;display:none;overflow:hidden}
    .menu button{display:block;width:100%;text-align:left;padding:8px 12px;background:none;border:0;color:inherit;cursor:pointer}
    .menu button:hover{background:#2a2f3a}
    .menu small{display:block;color:#8b93a5}
    .menu p{margin:0;padding:10px 12px;color:#8b93a5}
    .bar{position:fixed;right:16px;top:16px;width:300px;background:#1c1f26;color:#e8eaf0;border:1px solid #333a47;
      border-radius:10px;box-shadow:0 8px 24px #0008;padding:14px;display:none}
    .bar b{display:block;margin-bottom:4px}.bar span{color:#8b93a5;word-break:break-all}
    .row{display:flex;gap:8px;margin-top:12px}
    .row button{flex:1;padding:7px;border-radius:6px;border:1px solid #333a47;background:#2a2f3a;color:inherit;cursor:pointer}
    .row button.pri{background:#3b82f6;border-color:#3b82f6;color:#fff}
  </style>
  <button class="key" title="Passync">🔑</button><div class="menu"></div><div class="bar"></div>`;
  const keyBtn = root.querySelector('.key');
  const menu = root.querySelector('.menu');
  const bar = root.querySelector('.bar');

  const mount = () => {
    if (!host.isConnected) document.documentElement.appendChild(host);
  };

  // ---------- Util DOM ----------
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
  };
  const allPw = () => [...document.querySelectorAll('input[type=password]')].filter(visible);

  function findUser(pw) {
    const scope = pw.form || document;
    const inputs = [...scope.querySelectorAll('input')];
    for (let i = inputs.indexOf(pw) - 1; i >= 0; i--) {
      const t = (inputs[i].type || 'text').toLowerCase();
      if (['text', 'email', 'tel'].includes(t) && visible(inputs[i])) return inputs[i];
    }
    return null;
  }

  function pwFor(input) {
    if (input.type === 'password') return input;
    const scope = input.form || document;
    const pws = [...scope.querySelectorAll('input[type=password]')].filter(visible);
    return pws.find((p) => input.compareDocumentPosition(p) & Node.DOCUMENT_POSITION_FOLLOWING) || null;
  }

  function setValue(el, value) {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }

  function fill(username, password, pw) {
    pw = pw || allPw()[0];
    if (!pw) return false;
    const u = findUser(pw);
    if (u && username) setValue(u, username);
    setValue(pw, password);
    return true;
  }

  // ---------- Tombol & menu autofill ----------
  let target = null; // password field yang sedang dituju

  function place() {
    if (!target) return;
    const r = (document.activeElement && document.activeElement.getBoundingClientRect) ? document.activeElement.getBoundingClientRect() : target.getBoundingClientRect();
    keyBtn.style.display = 'flex';
    keyBtn.style.top = r.top + (r.height - 24) / 2 + 'px';
    keyBtn.style.left = Math.max(0, r.right - 30) + 'px';
    menu.style.top = r.bottom + 4 + 'px';
    menu.style.left = Math.max(0, r.right - 220) + 'px';
  }

  function hideAll() {
    target = null;
    keyBtn.style.display = 'none';
    menu.style.display = 'none';
  }

  document.addEventListener('focusin', (e) => {
    const el = e.target;
    if (!(el instanceof HTMLInputElement)) return;
    if (!['text', 'email', 'tel', 'password'].includes(el.type)) return;
    const pw = pwFor(el);
    if (!pw) return;
    mount();
    target = pw;
    place();
  });

  document.addEventListener('focusout', () => {
    setTimeout(() => {
      if (menu.style.display !== 'block') hideAll();
    }, 150);
  });

  document.addEventListener('mousedown', (e) => {
    if (e.composedPath()[0] !== host && menu.style.display === 'block') hideAll();
  });

  addEventListener('scroll', place, true);
  addEventListener('resize', place);

  keyBtn.addEventListener('mousedown', (e) => e.preventDefault()); // jangan hilangkan fokus input
  keyBtn.addEventListener('click', async (e) => {
    if (!e.isTrusted) return;
    menu.replaceChildren();
    const res = await send({ type: 'candidates' });
    const note = (t) => {
      const p = document.createElement('p');
      p.textContent = t;
      menu.append(p);
    };
    if (!res || res.error) note('Tidak dapat terhubung ke Passync.');
    else if (res.insecure) note('Situs ini tidak memakai HTTPS.');
    else if (res.locked) note('Vault terkunci. Buka ikon Passync di toolbar.');
    else if (!res.items.length) note('Tidak ada password tersimpan untuk situs ini.');
    else {
      for (const it of res.items) {
        const b = document.createElement('button');
        b.textContent = it.name;
        const s = document.createElement('small');
        s.textContent = it.username || '(tanpa username)';
        b.append(s);
        b.addEventListener('click', async (ev) => {
          if (!ev.isTrusted) return;
          const sec = await send({ type: 'getSecret', id: it.id });
          if (sec && sec.password) fill(sec.username, sec.password, target);
          hideAll();
        });
        menu.append(b);
      }
    }
    menu.style.display = 'block';
    place();
  });

  // Isi dari popup (pengguna klik "Isi" di popup).
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id) return;
    if (msg && msg.type === 'fill') sendResponse({ ok: fill(msg.username, msg.password) });
  });

  // ---------- Tawarkan simpan ----------
  function showOffer(res) {
    if (!res || !['new', 'update'].includes(res.status)) return;
    mount();
    bar.replaceChildren();
    const title = document.createElement('b');
    title.textContent = res.status === 'update' ? 'Perbarui password?' : 'Simpan password?';
    const who = document.createElement('span');
    who.textContent = `${res.username || '(tanpa username)'} di ${location.hostname}`;
    const row = document.createElement('div');
    row.className = 'row';
    const no = document.createElement('button');
    no.textContent = 'Nanti';
    const yes = document.createElement('button');
    yes.className = 'pri';
    yes.textContent = res.status === 'update' ? 'Perbarui' : 'Simpan';
    row.append(no, yes);
    bar.append(title, who, row);
    bar.style.display = 'block';
    no.addEventListener('click', (e) => {
      if (!e.isTrusted) return;
      bar.style.display = 'none';
      send({ type: 'clearPending' });
    });
    yes.addEventListener('click', async (e) => {
      if (!e.isTrusted) return;
      await send({ type: 'save' });
      bar.style.display = 'none';
    });
  }

  let lastCapture = 0;
  function capture() {
    const pw = allPw().find((p) => p.value);
    if (!pw || Date.now() - lastCapture < 2000) return;
    lastCapture = Date.now();
    const u = findUser(pw);
    send({ type: 'offerSave', username: u ? u.value.trim() : '', password: pw.value }).then(showOffer);
  }

  document.addEventListener('submit', (e) => e.isTrusted && capture(), true);
  document.addEventListener(
    'click',
    (e) => {
      if (e.isTrusted && e.target.closest && e.target.closest('button:not([type=button]),input[type=submit]')) capture();
    },
    true
  );
  document.addEventListener(
    'keydown',
    (e) => {
      if (e.isTrusted && e.key === 'Enter' && e.target.type === 'password') capture();
    },
    true
  );

  // Halaman setelah login (navigasi penuh): tampilkan tawaran yang tertunda.
  send({ type: 'pending' }).then(showOffer);
})();
