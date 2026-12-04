import * as vault from './vault.js';

chrome.alarms.onAlarm.addListener((a) => {
  if (a.name === 'autolock') vault.lock();
});

// Kunci saat layar OS terkunci.
chrome.idle.onStateChanged.addListener((state) => {
  if (state === 'locked') vault.lock();
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  handle(msg, sender).then(sendResponse, (e) => sendResponse({ error: e.message }));
  return true;
});

const PENDING_TTL = 60_000;

async function handle(msg, sender) {
  // Hanya content script dari tab nyata. Origin diambil dari sender, BUKAN dari pesan.
  if (!sender.tab || !sender.url) throw new Error('forbidden');
  const origin = new URL(sender.url).origin;
  const tabId = sender.tab.id;
  const pendingKey = `pending:${tabId}`;

  if (!vault.isSecureOrigin(origin)) return { insecure: true };
  if (!(await vault.isUnlocked())) return { locked: true };

  switch (msg.type) {
    case 'candidates': {
      const entries = await vault.load();
      return {
        items: entries
          .filter((e) => e.url === origin)
          .map(({ id, name, username }) => ({ id, name, username })),
      };
    }

    case 'getSecret': {
      const entries = await vault.load();
      const e = entries.find((x) => x.id === msg.id && x.url === origin);
      if (!e) throw new Error('not found');
      return { username: e.username, password: e.password };
    }

    case 'offerSave': {
      const entries = await vault.load();
      const username = String(msg.username || '');
      const password = String(msg.password || '');
      if (!password) return { status: 'none' };
      const existing = entries.find((e) => e.url === origin && e.username === username);
      let status = 'new';
      if (existing) status = existing.password === password ? 'same' : 'update';
      if (status === 'same') return { status };
      await chrome.storage.session.set({
        [pendingKey]: { origin, username, password, status, ts: Date.now() },
      });
      return { status, username };
    }

    case 'pending': {
      const p = (await chrome.storage.session.get(pendingKey))[pendingKey];
      if (!p || p.origin !== origin || Date.now() - p.ts > PENDING_TTL) {
        await chrome.storage.session.remove(pendingKey);
        return { status: 'none' };
      }
      return { status: p.status, username: p.username };
    }

    case 'save': {
      const p = (await chrome.storage.session.get(pendingKey))[pendingKey];
      if (!p || p.origin !== origin) throw new Error('nothing to save');
      const entries = await vault.load();
      const existing = entries.find((e) => e.url === origin && e.username === p.username);
      if (existing) {
        existing.password = p.password;
        existing.updated = Date.now();
      } else {
        entries.push({
          id: crypto.randomUUID(),
          name: new URL(origin).hostname.replace(/^www\./, ''),
          url: origin,
          username: p.username,
          password: p.password,
          notes: '',
          updated: Date.now(),
        });
      }
      await vault.save(entries);
      await chrome.storage.session.remove(pendingKey);
      return { ok: true };
    }

    case 'clearPending':
      await chrome.storage.session.remove(pendingKey);
      return { ok: true };

    default:
      throw new Error('unknown message');
  }
}
