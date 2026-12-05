import initWasm, { unwrap_vault_key } from './wasm/veilshare_wasm.js';
import {
  ArchiveError, blobPath, FEED, MAX_BLOB, MAX_ENVELOPE, MAX_PLAINTEXT, VAULT,
  validateBoundedJson, validateFeed, validateSnapshot,
  type FeedEntry, type FeedManifest, type SessionSnapshot,
} from './contract';

const LOCAL_MANIFEST = 'archive/manifest.json';
export const localViewer =
  (location.hostname === '127.0.0.1' || location.hostname === '[::1]') &&
  document.querySelector('meta[name="veilshare-local"][content="true"]') !== null;

const HEADER = 18;
const TAG = 16;
const utf8 = new TextDecoder('utf-8', { fatal: true });
const encoder = new TextEncoder();
let wasm: ReturnType<typeof initWasm> | undefined;

async function readBounded(
  stream: ReadableStream<Uint8Array>, limit: number, signal?: AbortSignal,
): Promise<Uint8Array<ArrayBuffer>> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      signal?.throwIfAborted();
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > limit) throw new ArchiveError('capacity');
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let position = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, position);
      position += chunk.length;
    }
    return bytes;
  } catch (error) {
    await reader.cancel().catch(() => undefined);
    throw error;
  } finally {
    reader.releaseLock();
  }
}

async function fetchBytes(
  path: string, limit: number, signal?: AbortSignal, expected?: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const localPath = path === LOCAL_MANIFEST || /^archive\/json\/[0-9a-f]{32}\.json$/.test(path);
  if (localViewer ? !localPath : path !== VAULT && !blobPath(path)) throw new ArchiveError('stale');
  const url = new URL(path, new URL('./', location.href));
  if (url.origin !== location.origin || url.hash || url.search) throw new ArchiveError('stale');

  const timeout = AbortSignal.timeout(30_000);
  const response = await fetch(url, {
    cache: 'no-store',
    credentials: localViewer ? 'same-origin' : 'omit',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
  });
  if (!response.ok || !response.body) throw new ArchiveError('unavailable');
  const declared = Number(response.headers.get('content-length'));
  if (declared > limit) {
    await response.body.cancel().catch(() => undefined);
    throw new ArchiveError('capacity');
  }
  const value = await readBounded(response.body, limit, signal);
  if (expected !== undefined && value.length !== expected) throw new ArchiveError('stale');
  return value;
}

export async function openVault(identity: string, signal?: AbortSignal): Promise<CryptoKey> {
  if (!globalThis.crypto?.subtle) throw new ArchiveError('unsupported');
  wasm ??= initWasm();
  const [envelope] = await Promise.all([fetchBytes(VAULT, MAX_ENVELOPE, signal), wasm]);
  signal?.throwIfAborted();
  let raw: Uint8Array<ArrayBufferLike> | undefined;
  let keyBytes: Uint8Array<ArrayBuffer> | undefined;
  try {
    raw = unwrap_vault_key(identity, envelope);
    if (raw.length !== 32) throw new ArchiveError('bad-identity');
    keyBytes = new Uint8Array(raw);
    return await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
  } catch {
    throw new ArchiveError('bad-identity');
  } finally {
    raw?.fill(0);
    keyBytes?.fill(0);
  }
}

export async function decodeBlob(
  blob: Uint8Array<ArrayBuffer>, path: string, key: CryptoKey, signal?: AbortSignal,
): Promise<unknown> {
  if (!blobPath(path) || blob.length < HEADER + TAG) throw new ArchiveError('stale');
  if (blob.length > MAX_BLOB) throw new ArchiveError('capacity');
  const header = blob.subarray(0, HEADER);
  if (header[0] !== 86 || header[1] !== 83 || header[2] !== 72 || header[3] !== 49 ||
    header[4] !== 1 || (header[5] !== 0 && header[5] !== 1)) throw new ArchiveError('stale');

  const authenticatedPath = encoder.encode(path);
  const aad = new Uint8Array(HEADER + authenticatedPath.length);
  aad.set(header);
  aad.set(authenticatedPath, HEADER);

  let opened: Uint8Array<ArrayBuffer>;
  try {
    opened = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: header.subarray(6), additionalData: aad, tagLength: 128 },
      key,
      blob.subarray(HEADER),
    ));
  } catch {
    throw new ArchiveError('bad-tag');
  }

  let plain: Uint8Array<ArrayBuffer> | undefined;
  try {
    signal?.throwIfAborted();
    if (header[5] === 1) {
      if (typeof DecompressionStream === 'undefined') throw new ArchiveError('unsupported');
      const stream = new Blob([opened]).stream().pipeThrough(new DecompressionStream('gzip'));
      plain = await readBounded(stream, MAX_PLAINTEXT, signal);
    } else {
      plain = opened;
    }
    return decodeJson(plain);
  } catch (error) {
    if (error instanceof ArchiveError || signal?.aborted) throw error;
    throw new ArchiveError('stale');
  } finally {
    opened.fill(0);
    plain?.fill(0);
  }
}

function decodeJson(bytes: Uint8Array<ArrayBuffer>): unknown {
  try {
    const decoded: unknown = JSON.parse(utf8.decode(bytes));
    validateBoundedJson(decoded);
    return decoded;
  } catch (error) {
    if (error instanceof ArchiveError) throw error;
    throw new ArchiveError('stale');
  }
}

async function getLocalJson(path: string, signal?: AbortSignal): Promise<unknown> {
  const bytes = await fetchBytes(path, MAX_PLAINTEXT, signal);
  try {
    return decodeJson(bytes);
  } finally {
    bytes.fill(0);
  }
}

export async function getLocalFeed(signal?: AbortSignal): Promise<FeedManifest> {
  return validateFeed(await getLocalJson(LOCAL_MANIFEST, signal));
}

export async function getLocalSession(entry: FeedEntry, signal?: AbortSignal): Promise<SessionSnapshot> {
  const decoded = await getLocalJson('archive/json/' + entry.share_id + '.json', signal);
  return validateSnapshot(decoded, entry);
}

export async function getFeed(key: CryptoKey, signal?: AbortSignal): Promise<FeedManifest> {
  const bytes = await fetchBytes(FEED, MAX_BLOB, signal);
  return validateFeed(await decodeBlob(bytes, FEED, key, signal));
}

export async function getSession(key: CryptoKey, entry: FeedEntry, signal?: AbortSignal): Promise<SessionSnapshot> {
  const bytes = await fetchBytes(entry.blob_path, MAX_BLOB, signal, entry.blob_size_bytes);
  return validateSnapshot(await decodeBlob(bytes, entry.blob_path, key, signal), entry);
}

export function makePool(requested?: number) {
  const hardware = navigator.hardwareConcurrency || 4;
  const deviceGiB = (navigator as Navigator & { deviceMemory?: number }).deviceMemory ?? 4;
  // Allow one job even on small devices, budgeting 40 MiB per in-progress decode.
  const memoryCap = Math.max(1, Math.floor(deviceGiB * 1024 * 0.05 / 40));
  const limit = Math.max(1, Math.min(requested || hardware, 8, memoryCap));
  let active = 0;
  const pending: (() => void)[] = [];

  function drain() {
    while (active < limit && pending.length) {
      active += 1;
      pending.shift()!();
    }
  }

  return function schedule<T>(task: () => Promise<T>): Promise<T> {
    return new Promise((resolve, reject) => {
      pending.push(() => {
        void Promise.resolve().then(task).then(resolve, reject).finally(() => {
          active -= 1;
          drain();
        });
      });
      drain();
    });
  };
}
