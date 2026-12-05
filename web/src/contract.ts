import canonicalize from 'canonicalize';

export const FEED = 'data/feed.json.enc';
export const VAULT = 'data/vault.key.age';
export const MAX_ENVELOPE = 8192;
export const MAX_BLOB = 8 * 1024 * 1024 + 34;
export const MAX_PLAINTEXT = 16 * 1024 * 1024;

const SHARE_ID = /^[0-9a-f]{32}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const ROLES = new Set(['user', 'assistant', 'system', 'tool']);
const LEGAL_FRAGMENT = /^(key|s)=([A-Za-z0-9-]+)$/;
const MAX_MESSAGES = 4096;
const MAX_SESSIONS = 10_000;

export type Problem =
  | 'malformed-link'
  | 'bad-identity'
  | 'bad-tag'
  | 'stale'
  | 'capacity'
  | 'unsupported'
  | 'unavailable';

export class ArchiveError extends Error {
  constructor(public readonly kind: Problem) {
    super(kind);
  }
}

export interface Capability {
  key?: string;
  shareId?: string;
}

export function parseIdentity(key: string): string {
  // The upstream decoder validates the Bech32 checksum and the hybrid identity.
  if (!/^AGE-SECRET-KEY-PQ-1[A-Z0-9]{32,109}$/i.test(key)) {
    throw new ArchiveError('bad-identity');
  }
  return key;
}

export function parseFragment(hash: string): Capability {
  if (hash === '' || hash === '#') return {};
  if (!hash.startsWith('#') || hash.length > 170) throw new ArchiveError('malformed-link');
  const result: Capability = {};
  for (const pair of hash.slice(1).split('&')) {
    const match = LEGAL_FRAGMENT.exec(pair);
    if (!match) throw new ArchiveError('malformed-link');
    const [, key, value] = match;
    if (key === 'key') {
      if (result.key !== undefined) throw new ArchiveError('malformed-link');
      result.key = parseIdentity(value);
    } else {
      if (result.shareId !== undefined || !SHARE_ID.test(value)) {
        throw new ArchiveError('malformed-link');
      }
      result.shareId = value;
    }
  }
  return result;
}

export function sessionPath(id: string): string {
  if (!SHARE_ID.test(id)) throw new ArchiveError('stale');
  return 'data/sessions/' + id + '.enc';
}

export function blobPath(path: string): boolean {
  return path === FEED || /^data\/sessions\/[0-9a-f]{32}\.enc$/.test(path);
}

type Dict = Record<string, unknown>;

export interface FeedEntry {
  share_id: string;
  title: string;
  revision: number;
  created_at: string;
  updated_at: string;
  turn_count: number;
  models: string[];
  content_sha256: string;
  blob_path: string;
  blob_size_bytes: number;
  forked_from: string | null;
  has_reasoning: boolean;
  has_tool_calls: boolean;
}

export interface FeedManifest {
  schema_version: 1;
  generated_at: string;
  sessions: FeedEntry[];
}

export interface Reasoning {
  summary?: string | null;
  text?: string | null;
}

export interface ToolCall {
  name: string;
  id?: string | null;
  arguments?: unknown;
  result?: unknown;
  status?: string | null;
}

export interface Source {
  id?: string | null;
  title?: string | null;
  url?: string | null;
  text?: string | null;
}

export interface Message {
  id: string;
  parent_id: string | null;
  role: 'user' | 'assistant' | 'system' | 'tool';
  content: string;
  timestamp?: number | null;
  model?: string | null;
  raw_content?: string | null;
  reasoning?: Reasoning[] | null;
  tool_calls?: ToolCall[] | null;
  sources?: Source[] | null;
  attachments_meta?: Dict[] | null;
  usage?: Dict | null;
}

export interface SessionSnapshot {
  schema_version: 1;
  share_id: string;
  revision: number;
  title: string;
  forked_from: string | null;
  exported_at: string;
  source_leaf_message_id: string;
  system_prompt: string | null;
  messages: Message[];
}

function object(value: unknown): value is Dict {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function string(value: unknown, max = 2 * 1024 * 1024): value is string {
  return typeof value === 'string' && value.length <= max && !/[\ud800-\udfff]/u.test(value);
}

function nonempty(value: unknown, max: number): value is string {
  return string(value, max) && value.length > 0;
}

function integer(value: unknown, min: number, max = Number.MAX_SAFE_INTEGER): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
}

function id(value: unknown): value is string {
  return typeof value === 'string' && SHARE_ID.test(value);
}

function time(value: unknown): value is string {
  if (!string(value, 50) || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(value)) {
    return false;
  }
  const milliseconds = Date.parse(value);
  return Number.isFinite(milliseconds) && new Date(milliseconds).toISOString().slice(0, 19) === value.slice(0, 19);
}

function list(value: unknown, max: number, validate: (entry: unknown) => boolean): value is unknown[] {
  return Array.isArray(value) && value.length <= max && value.every(validate);
}

function optionalText(value: unknown, limit?: number): boolean {
  return value == null || string(value, limit);
}

function fork(value: unknown, shareId: string): boolean {
  return value === null || (id(value) && value !== shareId);
}

export function validateBoundedJson(value: unknown): void {
  const pending: [unknown, number][] = [[value, 0]];
  let count = 0;
  while (pending.length > 0) {
    const [node, depth] = pending.pop()!;
    if (++count > 360_000 || depth > 24) throw new ArchiveError('capacity');
    if (typeof node === 'string' && !string(node)) throw new ArchiveError('capacity');
    if (typeof node === 'number' && !Number.isFinite(node)) throw new ArchiveError('stale');
    if (Array.isArray(node)) {
      if (node.length > 32_768) throw new ArchiveError('capacity');
      for (const item of node) pending.push([item, depth + 1]);
    } else if (object(node)) {
      const keys = Object.keys(node);
      if (keys.length > 4096 || !keys.every((key) => string(key, 4096))) throw new ArchiveError('capacity');
      for (const key of keys) pending.push([node[key], depth + 1]);
    }
  }
}

export function validateFeed(value: unknown): FeedManifest {
  if (!object(value) || value.schema_version !== 1 || !time(value.generated_at) || !Array.isArray(value.sessions)) {
    throw new ArchiveError('stale');
  }
  if (value.sessions.length > MAX_SESSIONS) throw new ArchiveError('capacity');
  const entries = new Set<string>();
  for (const entry of value.sessions as unknown[]) {
    if (
      !object(entry) || !id(entry.share_id) || entries.has(entry.share_id) ||
      !string(entry.title, 2048) || !integer(entry.revision, 1, 0xffffffff) ||
      !time(entry.created_at) || !time(entry.updated_at) ||
      Date.parse(entry.updated_at) < Date.parse(entry.created_at) ||
      !integer(entry.turn_count, 1, MAX_MESSAGES) ||
      !list(entry.models, entry.turn_count, (model) => string(model, 256)) ||
      !entry.models.every((model, n) => n === 0 || (entry.models as string[])[n - 1] < (model as string)) ||
      typeof entry.content_sha256 !== 'string' || !SHA256.test(entry.content_sha256) ||
      !integer(entry.blob_size_bytes, 34, MAX_BLOB) ||
      entry.blob_path !== sessionPath(entry.share_id) || !fork(entry.forked_from, entry.share_id) ||
      typeof entry.has_reasoning !== 'boolean' || typeof entry.has_tool_calls !== 'boolean'
    ) {
      throw new ArchiveError('stale');
    }
    entries.add(entry.share_id);
  }
  return value as unknown as FeedManifest;
}

function reasoning(value: unknown): boolean {
  return object(value) && optionalText(value.summary, 4096) && optionalText(value.text);
}

function tool(value: unknown): boolean {
  return object(value) && nonempty(value.name, 512) && optionalText(value.id, 512) && optionalText(value.status, 512);
}

function source(value: unknown): boolean {
  return object(value) && optionalText(value.id, 512) && optionalText(value.title, 4096) &&
    optionalText(value.url, 16_384) && optionalText(value.text);
}

function message(value: unknown): value is Message {
  return object(value) && nonempty(value.id, 512) &&
    (value.parent_id === null || nonempty(value.parent_id, 512)) &&
    typeof value.role === 'string' && ROLES.has(value.role) && string(value.content) &&
    (value.timestamp == null || integer(value.timestamp, -62_135_596_800, 253_402_300_799)) &&
    optionalText(value.model, 512) && optionalText(value.raw_content) &&
    (value.reasoning == null || list(value.reasoning, 256, reasoning)) &&
    (value.tool_calls == null || list(value.tool_calls, 256, tool)) &&
    (value.sources == null || list(value.sources, 256, source)) &&
    (value.attachments_meta == null || list(value.attachments_meta, 256, object)) &&
    (value.usage == null || object(value.usage));
}

export async function contentDigest(snapshot: SessionSnapshot): Promise<string> {
  const encoded = canonicalize({
    schema_version: snapshot.schema_version,
    title: snapshot.title,
    source_leaf_message_id: snapshot.source_leaf_message_id,
    system_prompt: snapshot.system_prompt ?? null,
    messages: snapshot.messages.map((message) => {
      if (message.raw_content !== message.content) return message;
      const copy = { ...message };
      delete copy.raw_content;
      return copy;
    }),
  });
  if (typeof encoded !== 'string') throw new ArchiveError('stale');
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(encoded));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export async function validateSnapshot(value: unknown, entry: FeedEntry): Promise<SessionSnapshot> {
  if (
    !object(value) || value.schema_version !== 1 || value.share_id !== entry.share_id ||
    value.revision !== entry.revision || value.title !== entry.title ||
    value.forked_from !== entry.forked_from || value.exported_at !== entry.updated_at || !time(value.exported_at) ||
    !nonempty(value.source_leaf_message_id, 512) || !optionalText(value.system_prompt) ||
    !list(value.messages, MAX_MESSAGES, message) || value.messages.length !== entry.turn_count
  ) {
    throw new ArchiveError('stale');
  }
  const snapshot = value as unknown as SessionSnapshot;
  const seen = new Set<string>();
  let parent: string | null = null;
  for (const current of snapshot.messages) {
    if (current.parent_id !== parent || seen.has(current.id)) throw new ArchiveError('stale');
    seen.add(current.id);
    parent = current.id;
  }
  const models = [...new Set(snapshot.messages.flatMap((message) => message.model == null ? [] : [message.model]))].sort();
  if (
    parent !== snapshot.source_leaf_message_id ||
    models.length !== entry.models.length || models.some((model, index) => model !== entry.models[index]) ||
    snapshot.messages.some((message) => !!message.reasoning?.length) !== entry.has_reasoning ||
    snapshot.messages.some((message) => !!message.tool_calls?.length) !== entry.has_tool_calls ||
    await contentDigest(snapshot) !== entry.content_sha256
  ) {
    throw new ArchiveError('stale');
  }
  return snapshot;
}
