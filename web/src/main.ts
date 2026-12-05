import 'katex/dist/katex.min.css';
import 'highlight.js/styles/github-dark.min.css';
import './style.css';
import {
  getFeed, getLocalFeed, getLocalSession, getSession, localViewer, makePool, openVault,
} from './archive';
import {
  ArchiveError, parseFragment, parseIdentity,
  type Capability, type FeedEntry, type FeedManifest, type SessionSnapshot,
} from './contract';
import { element, sessionNodes, toMarkdown } from './render';

function get<T extends HTMLElement = HTMLElement>(id: string): T {
  return document.getElementById(id) as T;
}

const ui = {
  archive: get('archive'), unlock: get('unlock'), status: get('status'),
  form: get<HTMLFormElement>('key-form'), key: get<HTMLInputElement>('key-input'),
  search: get<HTMLInputElement>('search'), sort: get<HTMLSelectElement>('sort'),
  sessions: get('sessions'), listStatus: get('list-status'), conversation: get('conversation'),
  title: get('conversation-title'), meta: get('conversation-meta'), messages: get('messages'),
  fork: get<HTMLButtonElement>('fork'), copyLink: get<HTMLButtonElement>('copy-link'), exports: get('exports'),
  hideKey: get<HTMLButtonElement>('hide-key'), theme: get<HTMLButtonElement>('theme'),
};

const date = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const shortDate = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' });
const pool = makePool(Number(import.meta.env.VITE_VEILSHARE_CONCURRENCY));
let vaultKey: CryptoKey | undefined;
let keyFingerprint: string | undefined;
let visibleKey: string | undefined;
let feed: FeedManifest | undefined;
let snapshot: SessionSnapshot | undefined;
let selected: string | undefined;
let vaultRequest: AbortController | undefined;
let sessionRequest: AbortController | undefined;
let followEpoch = 0;

const errors = {
  'malformed-link': 'This archive link is malformed. Open the original link or enter the archive key.',
  'bad-identity': 'This key could not open the archive. Check that you have the original private link.',
  'bad-tag': 'The encrypted data failed authentication. Check the archive link or try again later.',
  stale: 'The archive index and conversation do not match. Reload after publishing finishes.',
  capacity: 'This archive or conversation exceeds the viewer’s size limit.',
  unsupported: 'This browser cannot open the archive. Use an up-to-date browser over HTTPS or loopback.',
  unavailable: 'The archive is unavailable. Check the archive address and try again.',
};

function status(message: string, failed = false) {
  ui.status.textContent = message;
  ui.status.classList.toggle('error', failed);
}

function showError(error: unknown) {
  status(error instanceof ArchiveError ? errors[error.kind] : errors.unavailable, true);
}

function clearConversation() {
  snapshot = undefined;
  ui.title.textContent = 'Conversation';
  ui.meta.textContent = '';
  ui.messages.replaceChildren();
  ui.fork.hidden = true;
  ui.copyLink.hidden = true;
  ui.exports.hidden = true;
}

function resetVault() {
  vaultRequest?.abort();
  sessionRequest?.abort();
  vaultKey = undefined;
  keyFingerprint = undefined;
  visibleKey = undefined;
  feed = undefined;
  selected = undefined;
  clearConversation();
  ui.sessions.replaceChildren();
  ui.search.value = '';
  ui.archive.hidden = true;
  ui.hideKey.hidden = true;
  ui.unlock.hidden = localViewer;
  ui.conversation.setAttribute('aria-busy', 'false');
}

async function fingerprint(identity: string): Promise<string> {
  if (!globalThis.crypto?.subtle) throw new ArchiveError('unsupported');
  const bytes = new TextEncoder().encode(identity);
  try {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
    return Array.from(digest, (value) => value.toString(16).padStart(2, '0')).join('');
  } finally {
    bytes.fill(0);
  }
}

function writeRoute(route: Capability, replace = false) {
  const fields = new URLSearchParams();
  if (route.shareId) fields.set('s', route.shareId);
  if (route.key) fields.set('key', route.key);
  const path = location.pathname + (fields.size ? '#' + fields.toString() : '');
  if (replace) history.replaceState(null, '', path);
  else history.pushState(null, '', path);
}

function filteredSessions(): FeedEntry[] {
  const query = ui.search.value.trim().toLocaleLowerCase();
  const direction = ui.sort.value === 'old' ? 1 : -1;
  return [...(feed?.sessions ?? [])]
    .filter((entry) => !query || [entry.title, ...entry.models].some((value) => value.toLocaleLowerCase().includes(query)))
    .sort((a, b) => direction * (Date.parse(a.updated_at) - Date.parse(b.updated_at))
      || a.title.localeCompare(b.title)
      || a.share_id.localeCompare(b.share_id));
}

function showList() {
  const filtered = filteredSessions();
  ui.sessions.replaceChildren();
  ui.listStatus.textContent = filtered.length ? '' : 'No matching conversations';
  for (const entry of filtered) {
    const li = element('li');
    const button = element('button', undefined, 'session-button');
    button.type = 'button';
    if (entry.share_id === selected) button.setAttribute('aria-current', 'true');
    button.append(
      element('span', entry.title || 'Untitled conversation', 'session-title'),
      element('span', shortDate.format(new Date(entry.updated_at)), 'hint'),
    );
    button.addEventListener('click', () => navigate(entry.share_id));
    li.append(button);
    ui.sessions.append(li);
  }
}

async function select(id?: string, focus = false) {
  if ((!vaultKey && !localViewer) || !feed) return;
  const key = vaultKey;
  const archive = feed;
  const previous = sessionRequest;
  const request = new AbortController();
  sessionRequest = request;
  previous?.abort();
  const entry = id
    ? archive.sessions.find((item) => item.share_id === id)
    : filteredSessions()[0];
  selected = entry?.share_id;
  clearConversation();
  showList();
  ui.conversation.setAttribute('aria-busy', 'false');
  if (!entry) {
    status(id ? 'This link points to a conversation that is not in the current archive.' : 'The archive has no conversations.');
    return;
  }
  ui.title.textContent = entry.title || 'Untitled conversation';
  status(localViewer ? 'Loading conversation…' : 'Decrypting conversation…');
  ui.conversation.setAttribute('aria-busy', 'true');
  try {
    const value = await pool(() => {
      request.signal.throwIfAborted();
      return key ? getSession(key, entry, request.signal) : getLocalSession(entry, request.signal);
    });
    if (request.signal.aborted) return;
    snapshot = value;
    ui.meta.textContent = [
      date.format(new Date(entry.updated_at)),
      String(entry.turn_count) + (entry.turn_count === 1 ? ' message' : ' messages'),
      ...entry.models,
    ].join(' · ');
    ui.messages.append(sessionNodes(value));
    const parentId = value.forked_from;
    ui.fork.hidden = !parentId || !archive.sessions.some((item) => item.share_id === parentId);
    ui.copyLink.hidden = !visibleKey;
    ui.exports.hidden = false;
    status('');
    if (focus) ui.title.focus();
  } catch (error) {
    if (!request.signal.aborted) showError(error);
  } finally {
    if (!request.signal.aborted) ui.conversation.setAttribute('aria-busy', 'false');
  }
}

function navigate(id: string) {
  let key: string | undefined;
  if (!localViewer) {
    try { key = parseFragment(location.hash).key; } catch { /* replace the invalid fragment */ }
  }
  writeRoute({ key, shareId: id });
  void select(id, true);
}

async function unlock(identity: string, shareId?: string, digest?: string) {
  resetVault();
  const request = new AbortController();
  vaultRequest = request;
  status('Opening archive…');
  try {
    const key = await openVault(identity, request.signal);
    const archive = await getFeed(key, request.signal);
    const identifier = digest ?? await fingerprint(identity);
    if (request.signal.aborted) return;
    vaultKey = key;
    keyFingerprint = identifier;
    feed = archive;
    ui.unlock.hidden = true;
    ui.archive.hidden = false;
    visibleKey = parseFragment(location.hash).key === identity ? identity : undefined;
    ui.hideKey.hidden = !visibleKey;
    await select(shareId);
  } catch (error) {
    if (!request.signal.aborted) showError(error);
  }
}

async function followLink() {
  const epoch = ++followEpoch;
  try {
    const route = parseFragment(location.hash);
    if (localViewer) {
      if (route.key) throw new ArchiveError('malformed-link');
      if (feed) await select(route.shareId);
      return;
    }
    if (route.key) {
      const hash = await fingerprint(route.key);
      if (epoch !== followEpoch) return;
      if (!vaultKey || keyFingerprint !== hash) {
        await unlock(route.key, route.shareId, hash);
        return;
      }
    }
    if (vaultKey) {
      visibleKey = route.key;
      ui.hideKey.hidden = !visibleKey;
      await select(route.shareId);
    } else {
      vaultRequest?.abort();
      status('');
    }
  } catch (error) {
    if (epoch !== followEpoch) return;
    if (localViewer) {
      sessionRequest?.abort();
      clearConversation();
      ui.conversation.setAttribute('aria-busy', 'false');
      status('Use the local archive address with an optional conversation ID.', true);
    } else {
      resetVault();
      showError(error);
    }
  }
}

async function openLocal() {
  resetVault();
  status('Opening local archive…');
  try {
    feed = await getLocalFeed();
    ui.archive.hidden = false;
    await followLink();
  } catch (error) {
    showError(error);
  }
}

ui.form.addEventListener('submit', (event) => {
  event.preventDefault();
  const input = ui.key.value.trim();
  ui.key.value = '';
  try {
    const key = parseIdentity(input);
    let shareId: string | undefined;
    try { shareId = parseFragment(location.hash).shareId; } catch { /* discard the invalid link */ }
    ++followEpoch;
    writeRoute({ shareId }, true);
    void unlock(key, shareId);
  } catch (error) {
    showError(error);
  }
});

ui.search.addEventListener('input', showList);
ui.sort.addEventListener('change', showList);
ui.sessions.addEventListener('keydown', (event) => {
  if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) return;
  const buttons = Array.from(ui.sessions.querySelectorAll('button'));
  const index = buttons.indexOf(document.activeElement as HTMLButtonElement);
  if (index === -1) return;
  event.preventDefault();
  const target = event.key === 'Home' ? 0 : event.key === 'End' ? buttons.length - 1
    : Math.min(buttons.length - 1, Math.max(0, index + (event.key === 'ArrowDown' ? 1 : -1)));
  buttons[target].focus();
});

ui.fork.addEventListener('click', () => {
  if (snapshot?.forked_from) navigate(snapshot.forked_from);
});

ui.hideKey.addEventListener('click', () => {
  writeRoute({ shareId: selected ?? parseFragment(location.hash).shareId }, true);
  visibleKey = undefined;
  ui.hideKey.hidden = true;
  ui.copyLink.hidden = true;
  status('Key hidden from this URL. Earlier links may remain in your browser history or clipboard.');
});

ui.copyLink.addEventListener('click', async () => {
  if (!snapshot || !visibleKey) return;
  try {
    const { key } = parseFragment(location.hash);
    if (key !== visibleKey) return;
    const url = new URL(location.pathname, location.origin);
    url.hash = new URLSearchParams({ s: snapshot.share_id, key }).toString();
    await navigator.clipboard.writeText(url.href);
    status('Link copied.');
  } catch {
    status('Could not copy the link. You can copy it from the address bar.', true);
  }
});

ui.theme.addEventListener('click', () => {
  const theme = document.documentElement.dataset.theme ??
    (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  document.documentElement.dataset.theme = theme === 'dark' ? 'light' : 'dark';
});

get('skip').addEventListener('click', () => {
  if (!ui.archive.hidden) ui.title.focus();
  else if (!localViewer) ui.key.focus();
  else get('main').focus();
});

get('copy').addEventListener('click', async () => {
  if (!snapshot) return;
  try {
    await navigator.clipboard.writeText(toMarkdown(snapshot));
    status('Markdown copied.');
  } catch {
    status('Could not copy Markdown. Check this browser’s clipboard permissions.', true);
  }
});

get('export-json').addEventListener('click', () => {
  if (!snapshot) return;
  const file = new Blob([JSON.stringify(snapshot, null, 2) + '\n'], { type: 'application/json' });
  const url = URL.createObjectURL(file);
  const button = document.createElement('a');
  button.href = url;
  button.download = snapshot.share_id + '.json';
  button.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

window.addEventListener('hashchange', () => { void followLink(); });
if (localViewer) void openLocal();
else void followLink();
