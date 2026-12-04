import * as vault from './vault.js';

const $ = (s) => document.querySelector(s);
const h = (tag, props = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e[k] = v;
  }
  e.append(...kids);
  return e;
};

const MIN_MASTER = 12;
const isTabMode = location.hash === '#settings';

let entries = [];
let tabInfo = null; // { id, origin }
let editing = null; // entri yang sedang diubah (null = baru)

// ---------- Util ----------
function show(id) {
  document.querySelectorAll('.view').forEach((v) => (v.hidden = v.id !== id));
}

let toastTimer;
function toast(msg) {
  const t = $('#toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), 1800);
}

function randomInt(max) {
  const lim = Math.floor(0x100000000 / max) * max; // rejection sampling, tanpa modulo bias
  const a = new Uint32Array(1);
  do crypto.getRandomValues(a);
  while (a[0] >= lim);
  return a[0] % max;
}

function generatePassword(len = 20) {
  const sets = ['abcdefghijkmnopqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789', '!@#$%^&*-_=+?'];
  const all = sets.join('');
  for (;;) {
    let p = '';
    for (let i = 0; i < len; i++) p += all[randomInt(all.length)];
    if (sets.every((s) => [...p].some((c) => s.includes(c)))) return p;
  }
}

function strength(pw) {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 32;
  return pool ? pw.length * Math.log2(pool) : 0;
}

async function copy(text, label) {
  await navigator.clipboard.writeText(text);
  toast(label + ' disalin');
}

// Jalankan aksi vault; jika vault terkunci, kembali ke layar buka kunci.
async function guard(fn) {
  try {
    return await fn();
  } catch (e) {
    if (e.message === 'locked') {
      show('unlock');
      $('#unlock-pw').focus();
    } else {
      toast(e.message);
    }
  }
}

// ---------- Init ----------
async function init() {
  if (isTabMode) document.body.classList.add('tab');
  try {
    const [t] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (t && t.url && !t.url.startsWith('chrome')) tabInfo = { id: t.id, origin: new URL(t.url).origin };
  } catch {}

  if (!(await vault.exists())) return show('setup');
  if (!(await vault.isUnlocked())) {
    show('unlock');
    return $('#unlock-pw').focus();
  }
  await guard(openStart);
}

async function openStart() {
  entries = await vault.load();
  if (isTabMode) return openSettings();
  show('main');
  renderList();
  $('#search').focus();
}

// ---------- Setup ----------
$('#setup-pw').addEventListener('input', (e) => {
  const bits = strength(e.target.value);
  const m = $('#setup-meter');
  m.style.width = Math.min(100, (bits / 80) * 100) + '%';
  m.style.background = bits < 50 ? '#ef4444' : bits < 70 ? '#f59e0b' : '#22c55e';
});

$('#setup-btn').addEventListener('click', async () => {
  const p1 = $('#setup-pw').value;
  const p2 = $('#setup-pw2').value;
  const err = $('#setup-err');
  if (p1.length < MIN_MASTER) return (err.textContent = `Minimal ${MIN_MASTER} karakter.`);
  if (p1 !== p2) return (err.textContent = 'Password tidak sama.');
  err.textContent = 'Memproses…';
  await vault.create(p1);
  $('#setup-pw').value = $('#setup-pw2').value = '';
  err.textContent = '';
  await guard(openStart);
});

// ---------- Unlock ----------
async function doUnlock() {
  const err = $('#unlock-err');
  err.textContent = 'Memeriksa…';
  try {
    await vault.unlock($('#unlock-pw').value);
    $('#unlock-pw').value = '';
    err.textContent = '';
    await guard(openStart);
  } catch (e) {
    err.textContent = e.message;
  }
}
$('#unlock-btn').addEventListener('click', doUnlock);
$('#unlock-pw').addEventListener('keydown', (e) => e.key === 'Enter' && doUnlock());

// ---------- Daftar ----------
$('#search').addEventListener('input', renderList);
$('#lock').addEventListener('click', async () => {
  await vault.lock();
  entries = [];
  show('unlock');
  $('#unlock-pw').focus();
});
$('#add').addEventListener('click', () => openEdit(null));
$('#open-settings').addEventListener('click', () => chrome.tabs.create({ url: chrome.runtime.getURL('popup.html#settings') }));

function renderList() {
  const q = $('#search').value.trim().toLowerCase();
  const list = $('#list');
  list.replaceChildren();
  const isMatch = (e) => !!tabInfo && e.url === tabInfo.origin;
  const items = entries
    .filter((e) => !q || [e.name, e.username, e.url].some((s) => s.toLowerCase().includes(q)))
    .sort((a, b) => isMatch(b) - isMatch(a) || a.name.localeCompare(b.name));
  if (!items.length) {
    list.append(h('p', { class: 'empty' }, entries.length ? 'Tidak ada hasil.' : 'Belum ada password. Tekan ＋ untuk menambah.'));
    return;
  }
  for (const e of items) list.append(card(e, isMatch(e)));
}

function card(e, match) {
  const acts = h('div', { class: 'acts' });
  if (match && vault.isSecureOrigin(e.url)) {
    acts.append(
      h('button', {
        class: 'pri',
        textContent: 'Isi',
        onclick: async () => {
          try {
            const r = await chrome.tabs.sendMessage(tabInfo.id, { type: 'fill', username: e.username, password: e.password });
            if (r && r.ok) window.close();
            else toast('Kolom password tidak ditemukan');
          } catch {
            toast('Muat ulang halaman lalu coba lagi');
          }
        },
      })
    );
  }
  acts.append(
    h('button', { textContent: 'User', onclick: () => copy(e.username, 'Username') }),
    h('button', { textContent: 'Pass', onclick: () => copy(e.password, 'Password') }),
    h('button', { textContent: 'Ubah', onclick: () => openEdit(e) })
  );
  return h(
    'div',
    { class: 'card' + (match ? ' match' : '') },
    h('div', { class: 'top' }, h('span', { class: 'name', textContent: e.name }), h('span', { class: 'muted', textContent: new URL(e.url).host })),
    h('div', { class: 'user', textContent: e.username || '(tanpa username)' }),
    acts
  );
}

// ---------- Edit ----------
function openEdit(e) {
  editing = e;
  $('#edit-title').textContent = e ? 'Ubah entri' : 'Entri baru';
  $('#f-name').value = e ? e.name : '';
  $('#f-url').value = e ? e.url : tabInfo && vault.isSecureOrigin(tabInfo.origin) ? tabInfo.origin : '';
  $('#f-user').value = e ? e.username : '';
  $('#f-pass').value = e ? e.password : '';
  $('#f-pass').type = 'password';
  $('#f-notes').value = e ? e.notes : '';
  $('#f-del').hidden = !e;
  $('#edit-err').textContent = '';
  show('edit');
  $('#f-name').focus();
}

$('#f-show').addEventListener('click', () => {
  const p = $('#f-pass');
  p.type = p.type === 'password' ? 'text' : 'password';
});
$('#f-gen').addEventListener('click', () => {
  $('#f-pass').value = generatePassword();
  $('#f-pass').type = 'text';
});
$('#f-cancel').addEventListener('click', () => (isTabMode ? openSettings() : (show('main'), renderList())));

$('#f-save').addEventListener('click', () =>
  guard(async () => {
    const err = $('#edit-err');
    let url;
    try {
      url = vault.normalizeOrigin($('#f-url').value);
    } catch {
      return (err.textContent = 'Alamat situs tidak valid.');
    }
    const password = $('#f-pass').value;
    if (!password) return (err.textContent = 'Password wajib diisi.');
    const data = {
      name: $('#f-name').value.trim() || new URL(url).hostname,
      url,
      username: $('#f-user').value.trim(),
      password,
      notes: $('#f-notes').value,
      updated: Date.now(),
    };
    entries = await vault.load();
    if (editing) Object.assign(entries.find((x) => x.id === editing.id), data);
    else entries.push({ id: crypto.randomUUID(), ...data });
    await vault.save(entries);
    show('main');
    renderList();
  })
);

$('#f-del').addEventListener('click', () =>
  guard(async () => {
    if (!confirm('Hapus entri ini?')) return;
    entries = (await vault.load()).filter((x) => x.id !== editing.id);
    await vault.save(entries);
    show('main');
    renderList();
  })
);

// ---------- Pengaturan (tab penuh, agar dialog file tidak menutup popup) ----------
async function openSettings() {
  $('#s-autolock').value = String((await vault.getSettings()).autoLockMin);
  $('#settings-err').textContent = '';
  show('settings');
}

$('#s-autolock').addEventListener('change', async (e) => {
  await vault.setSettings({ autoLockMin: Number(e.target.value) });
  toast('Tersimpan');
});

$('#s-change').addEventListener('click', async () => {
  const err = $('#settings-err');
  const n = $('#s-new').value;
  if (n.length < MIN_MASTER) return (err.textContent = `Password baru minimal ${MIN_MASTER} karakter.`);
  err.textContent = 'Memproses…';
  try {
    await vault.changeMaster($('#s-old').value, n);
    $('#s-old').value = $('#s-new').value = '';
    err.textContent = '';
    toast('Master password diganti');
  } catch (e) {
    err.textContent = e.message;
  }
});

$('#s-export').addEventListener('click', () =>
  guard(async () => {
    const blob = new Blob([await vault.exportBackup()], { type: 'application/json' });
    const a = h('a', { href: URL.createObjectURL(blob), download: `passync-backup-${new Date().toISOString().slice(0, 10)}.json` });
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  })
);

$('#s-import').addEventListener('click', async () => {
  const err = $('#settings-err');
  const file = $('#s-file').files[0];
  if (!file) return (err.textContent = 'Pilih file backup dulu.');
  if (!confirm('Vault saat ini akan ditimpa. Lanjutkan?')) return;
  err.textContent = 'Memproses…';
  try {
    await vault.importBackup(await file.text(), $('#s-imp-pw').value);
    $('#s-imp-pw').value = '';
    $('#s-file').value = '';
    err.textContent = '';
    toast('Backup dipulihkan');
  } catch (e) {
    err.textContent = e.message;
  }
});

$('#s-wipe').addEventListener('click', async () => {
  if (!confirm('Hapus SEMUA password secara permanen? Tindakan ini tidak bisa dibatalkan.')) return;
  await vault.wipe();
  entries = [];
  show('setup');
});

init();
