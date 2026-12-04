// Lapisan kripto + penyimpanan vault. Dipakai oleh popup dan service worker.
//
// Desain:
//  - Master password -> PBKDF2-SHA256 (600k iterasi, salt acak 16 byte) -> kunci AES-256-GCM.
//  - Seluruh vault (array entri) dienkripsi sebagai satu blob, IV baru di setiap penyimpanan.
//  - Master password TIDAK pernah disimpan. Kunci turunan hanya ada di chrome.storage.session
//    (memori saja, hilang saat browser ditutup, tidak bisa diakses content script).

const enc = new TextEncoder();
const dec = new TextDecoder();

export const ITERATIONS = 600_000;
const VAULT_KEY = 'vault';
const SESSION_KEY = 'sessionKey';
const DEFAULT_SETTINGS = { autoLockMin: 15 };

const b64 = {
  to(buf) {
    const a = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode(...a.subarray(i, i + 0x8000));
    return btoa(s);
  },
  from(str) {
    return Uint8Array.from(atob(str), (c) => c.charCodeAt(0));
  },
};

async function deriveKey(password, salt, iterations) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    base,
    { name: 'AES-GCM', length: 256 },
    true, // extractable agar bisa disimpan di storage.session selama sesi terbuka
    ['encrypt', 'decrypt']
  );
}

async function seal(key, data) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(data)));
  return { iv: b64.to(iv), ct: b64.to(ct) };
}

async function open(key, rec) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64.from(rec.iv) }, key, b64.from(rec.ct));
  return JSON.parse(dec.decode(pt));
}

async function sessionKey() {
  const { [SESSION_KEY]: jwk } = await chrome.storage.session.get(SESSION_KEY);
  if (!jwk) return null;
  return crypto.subtle.importKey('jwk', jwk, 'AES-GCM', true, ['encrypt', 'decrypt']);
}

async function setSessionKey(key) {
  await chrome.storage.session.set({ [SESSION_KEY]: await crypto.subtle.exportKey('jwk', key) });
}

async function getRecord() {
  return (await chrome.storage.local.get(VAULT_KEY))[VAULT_KEY] || null;
}

// ---------- Settings & auto-lock ----------

export async function getSettings() {
  const { settings } = await chrome.storage.local.get('settings');
  return { ...DEFAULT_SETTINGS, ...(settings || {}) };
}

export async function setSettings(patch) {
  const s = { ...(await getSettings()), ...patch };
  await chrome.storage.local.set({ settings: s });
  if (await isUnlocked()) await scheduleLock();
  return s;
}

async function scheduleLock() {
  const { autoLockMin } = await getSettings();
  await chrome.alarms.create('autolock', { delayInMinutes: Math.max(0.5, autoLockMin) });
}

// ---------- Public API ----------

export async function exists() {
  return !!(await getRecord());
}

export async function isUnlocked() {
  return !!(await chrome.storage.session.get(SESSION_KEY))[SESSION_KEY];
}

export async function create(master) {
  if (await exists()) throw new Error('Vault sudah ada');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveKey(master, salt, ITERATIONS);
  const rec = { v: 1, iter: ITERATIONS, salt: b64.to(salt), ...(await seal(key, [])) };
  await chrome.storage.local.set({ [VAULT_KEY]: rec });
  await setSessionKey(key);
  await scheduleLock();
}

export async function unlock(master) {
  const rec = await getRecord();
  if (!rec) throw new Error('Vault belum dibuat');
  const key = await deriveKey(master, b64.from(rec.salt), rec.iter);
  try {
    await open(key, rec);
  } catch {
    throw new Error('Master password salah');
  }
  await setSessionKey(key);
  await scheduleLock();
}

export async function lock() {
  await chrome.storage.session.remove(SESSION_KEY);
  await chrome.alarms.clear('autolock');
}

export async function load() {
  const key = await sessionKey();
  const rec = await getRecord();
  if (!key || !rec) throw new Error('locked');
  let entries;
  try {
    entries = await open(key, rec);
  } catch {
    await lock();
    throw new Error('locked');
  }
  await scheduleLock(); // aktivitas = reset timer
  return entries;
}

export async function save(entries) {
  const key = await sessionKey();
  const rec = await getRecord();
  if (!key || !rec) throw new Error('locked');
  await chrome.storage.local.set({ [VAULT_KEY]: { ...rec, ...(await seal(key, entries)) } });
  await scheduleLock();
}

export async function changeMaster(oldMaster, newMaster) {
  await unlock(oldMaster); // verifikasi
  const entries = await load();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveKey(newMaster, salt, ITERATIONS);
  const rec = { v: 1, iter: ITERATIONS, salt: b64.to(salt), ...(await seal(key, entries)) };
  await chrome.storage.local.set({ [VAULT_KEY]: rec });
  await setSessionKey(key);
}

// Backup = rekaman vault terenkripsi apa adanya (aman disimpan di mana pun, tetap butuh master password).
export async function exportBackup() {
  const rec = await getRecord();
  if (!rec) throw new Error('Vault belum dibuat');
  return JSON.stringify(rec);
}

export async function importBackup(json, master) {
  const rec = JSON.parse(json);
  if (!rec || rec.v !== 1 || !rec.salt || !rec.iv || !rec.ct || !Number.isInteger(rec.iter) || rec.iter < 100_000) {
    throw new Error('File backup tidak valid');
  }
  const key = await deriveKey(master, b64.from(rec.salt), rec.iter);
  try {
    await open(key, rec);
  } catch {
    throw new Error('Master password backup salah');
  }
  await chrome.storage.local.set({ [VAULT_KEY]: rec });
  await setSessionKey(key);
  await scheduleLock();
}

export async function wipe() {
  await lock();
  await chrome.storage.local.remove(VAULT_KEY);
}

// ---------- Util ----------

// Origin yang boleh dipakai untuk autofill/simpan: https atau localhost.
export function isSecureOrigin(origin) {
  try {
    const u = new URL(origin);
    return u.protocol === 'https:' || u.hostname === 'localhost' || u.hostname === '127.0.0.1';
  } catch {
    return false;
  }
}

export function normalizeOrigin(input) {
  const s = input.trim();
  return new URL(s.includes('://') ? s : 'https://' + s).origin;
}
