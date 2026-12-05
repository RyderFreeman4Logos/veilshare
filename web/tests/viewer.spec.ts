import { expect, test } from '@playwright/test';
import canonicalize from 'canonicalize';
import { execFileSync } from 'node:child_process';
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { extname, resolve } from 'node:path';
import { gzipSync } from 'node:zlib';
import type { SessionSnapshot } from '../src/contract';

const prefix = '/nested/veilshare/';
const parentId = 'a'.repeat(32);
const childId = 'b'.repeat(32);
const absentId = 'c'.repeat(32);
const earlier = '2026-12-01T15:00:00Z';
const later = '2026-12-02T15:00:00Z';
const archiveKey = randomBytes(32);
const data = new Map<string, Buffer>();
const malicious = [
  'A **safe answer** and $x^2$. [a safe label](javascript:alert(3)).',
  '',
  '![remote image](https://invalid.example/image.png)',
  '<img src="https://invalid.example/b.png" onerror="alert(1)">',
  '<iframe src="https://invalid.example/frame"></iframe>',
  '<form id="search" name="archive"><input autofocus></form>',
  '<svg onload="alert(2)"><a href="https://invalid.example/">x</a></svg>',
  '<script>globalThis.attacked=true</script>',
  '<div style="background:url(https://invalid.example/c.png)">style</div>',
  '',
  'Math $\\href{https://invalid.example/}{click}$',
  '',
  '```js',
  'const sample = "<script>";',
  '```',
].join('\n');

function session(id: string, title: string, moment: string, fork: string | null, body: string): SessionSnapshot {
  return {
    schema_version: 1,
    share_id: id,
    revision: 3,
    title,
    forked_from: fork,
    exported_at: moment,
    source_leaf_message_id: 'answer',
    system_prompt: null,
    messages: [
      { id: 'question', parent_id: null, role: 'user', content: 'Synthetic question', timestamp: 1760000000 },
      {
        id: 'answer', parent_id: 'question', role: 'assistant', model: 'Example Model', content: body,
        raw_content: 'Original synthetic stored reply',
        reasoning: [{ summary: 'Structured reasoning', text: '<script>Reasoning fixture</script>' }],
        tool_calls: [{
          name: 'Synthetic tool', arguments: { label: '🧪' },
          result: '<img src="https://invalid.example/tool.png">', status: 'done',
        }],
        sources: [{ title: 'Synthetic source', url: 'https://invalid.example/source' }],
      },
    ],
  };
}

const parent = session(parentId, 'Original conversation', earlier, null, 'Original response');
const child = session(childId, 'Forked conversation', later, parentId, malicious);

function seal(wirePath: string, data: Buffer, flag = 0): Buffer {
  const header = Buffer.concat([Buffer.from('VSH1'), Buffer.from([1, flag]), randomBytes(12)]);
  const cipher = createCipheriv('aes-256-gcm', archiveKey, header.subarray(6));
  cipher.setAAD(Buffer.concat([header, Buffer.from(wirePath)]));
  return Buffer.concat([header, cipher.update(data), cipher.final(), cipher.getAuthTag()]);
}

function manifestEntry(snapshot: SessionSnapshot, compressed: boolean) {
  const wirePath = 'data/sessions/' + snapshot.share_id + '.enc';
  const plain = Buffer.from(JSON.stringify(snapshot));
  const sealed = seal(wirePath, compressed ? gzipSync(plain) : plain, compressed ? 1 : 0);
  const projection = {
    schema_version: snapshot.schema_version,
    title: snapshot.title,
    source_leaf_message_id: snapshot.source_leaf_message_id,
    system_prompt: snapshot.system_prompt,
    messages: snapshot.messages,
  };
  return { sealed, entry: {
    share_id: snapshot.share_id,
    title: snapshot.title,
    revision: snapshot.revision,
    created_at: earlier,
    updated_at: snapshot.exported_at,
    turn_count: snapshot.messages.length,
    models: [...new Set(snapshot.messages.flatMap((message) => message.model == null ? [] : [message.model]))].sort(),
    content_sha256: createHash('sha256').update(canonicalize(projection)!).digest('hex'),
    blob_path: wirePath,
    blob_size_bytes: sealed.length,
    forked_from: snapshot.forked_from,
    has_reasoning: snapshot.messages.some((message) => !!message.reasoning?.length),
    has_tool_calls: snapshot.messages.some((message) => !!message.tool_calls?.length),
  } };
}

let identity: string;
let anotherIdentity: string;
let origin: string;
let server: Server;
const accesses: { pathname: string; query: string; referer: string | undefined; }[] = [];
const feedPath = 'data/feed.json.enc';
const fixtures = [manifestEntry(parent, false), manifestEntry(child, true)];
for (const { entry, sealed } of fixtures) data.set(entry.blob_path, sealed);
const feed = { schema_version: 1, generated_at: later, sessions: fixtures.map(({ entry }) => entry) };
const types: Record<string, string> = {
  '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2', '.wasm': 'application/wasm',
};

function createIdentity() {
  const command = process.env.VEILSHARE_AGE_KEYGEN || 'age-keygen';
  const output = execFileSync(command, ['-pq'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  const privatePart = /^AGE-SECRET-KEY-PQ-1[A-Z0-9]+$/m.exec(output)?.[0];
  const publicPart = /^# public key: (age1pq1[a-z0-9]+)$/m.exec(output)?.[1];
  if (!privatePart || !publicPart) throw new Error('An age-keygen supporting hybrid -pq is required');
  return { privatePart, publicPart };
}

test.beforeAll(async () => {
  const pair = createIdentity();
  identity = pair.privatePart;
  anotherIdentity = createIdentity().privatePart;
  data.set('data/vault.key.age', execFileSync(process.env.VEILSHARE_AGE || 'age', ['-r', pair.publicPart], {
    input: JSON.stringify({ v: 1, alg: 'AES-256-GCM', dk_b64: archiveKey.toString('base64url'), created_at: earlier }),
  }));
  data.set(feedPath, seal(feedPath, Buffer.from(JSON.stringify(feed)), 0));
  const dist = resolve('dist');
  server = createServer(async (request, reply) => {
    try {
      const url = new URL(request.url ?? '/', 'http://127.0.0.1');
      accesses.push({ pathname: url.pathname, query: url.search, referer: request.headers.referer });
      if (request.method !== 'GET' || !url.pathname.startsWith(prefix)) {
        reply.writeHead(404).end();
        return;
      }
      const path = url.pathname.slice(prefix.length);
      let body = data.get(path);
      let type = 'application/octet-stream';
      if (!body) {
        if (path !== '' && !/^assets\/[A-Za-z0-9_.-]+$/.test(path)) {
          reply.writeHead(404).end();
          return;
        }
        const asset = path || 'index.html';
        body = await readFile(resolve(dist, asset));
        type = types[extname(asset)] || type;
      }
      reply.writeHead(200, { 'content-type': type, 'content-length': body.length });
      reply.end(body);
    } catch {
      reply.writeHead(404).end();
    }
  });
  await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));
  origin = 'http://127.0.0.1:' + (server.address() as AddressInfo).port;
});

test.afterAll(async () => {
  if (server) await new Promise<void>((done) => server.close(() => done()));
});

function url(fragment = '') {
  return origin + prefix + fragment;
}

test('opens a real hybrid age vault and renders a nested deep link without sending secrets', async ({ page, context }) => {
  const start = accesses.length;
  const outside: string[] = [];
  const dialog: string[] = [];
  page.on('request', (request) => {
    if (!request.url().startsWith(origin + '/') && !request.url().startsWith('blob:')) {
      outside.push(new URL(request.url()).origin);
    }
  });
  page.on('dialog', (event) => { dialog.push(event.type()); void event.dismiss(); });
  await page.goto(url('#s=' + childId + '&key=' + identity));
  await expect(page.locator('#messages strong')).toHaveText('safe answer');
  await expect(page.locator('#conversation-title')).toHaveText('Forked conversation');
  await expect(page.locator('#messages .katex')).toHaveCount(2);
  await expect(page.locator('#messages .hljs-keyword')).toHaveText('const');
  await expect(page.locator('#messages img, #messages a, #messages script, #messages svg, #messages iframe, #messages form, #messages [id]')).toHaveCount(0);
  const assistant = page.locator('#messages .assistant');
  expect(await assistant.locator(':scope > :is(.fold, .message-body)').evaluateAll((nodes) =>
    nodes.slice(0, 3).map((node) => node.querySelector('summary')?.textContent ?? node.className),
  )).toEqual(['Structured reasoning', 'Synthetic tool · done', 'message-body']);
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  const copyLink = page.getByRole('button', { name: 'Copy link', exact: true });
  await page.evaluate(() => navigator.clipboard.writeText('fixture clipboard'));
  const initialUrl = page.url();
  await page.evaluate((url) => history.replaceState(null, '', url), url('#s=' + childId + '&key=' + anotherIdentity));
  await copyLink.click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('fixture clipboard');
  await page.evaluate((url) => history.replaceState(null, '', url), initialUrl);
  await copyLink.click();
  await expect(page.locator('#status')).toHaveText('Link copied.');
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(url('#s=' + childId + '&key=' + identity));
  await page.getByRole('button', { name: 'Copy as Markdown' }).click();
  await expect(page.locator('#status')).toHaveText('Markdown copied.');
  const markdown = await page.evaluate(() => navigator.clipboard.readText());
  expect(markdown.indexOf('### Tool · Synthetic tool')).toBeGreaterThan(markdown.indexOf('### Structured reasoning'));
  expect(markdown.indexOf('safe answer')).toBeGreaterThan(markdown.indexOf('### Tool · Synthetic tool'));
  await page.getByText('Structured reasoning', { exact: true }).click();
  await expect(page.getByText('<script>Reasoning fixture</script>', { exact: true })).toBeVisible();
  await page.getByText('Synthetic tool · done', { exact: true }).click();
  await expect(page.getByText('<img src="https://invalid.example/tool.png">', { exact: true })).toBeVisible();

  const wait = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download JSON' }).click();
  const download = await wait;
  expect(JSON.parse(await readFile((await download.path())!, 'utf8'))).toEqual(child);
  await page.getByRole('button', { name: 'View parent' }).click();
  await expect(page.locator('#messages')).toContainText('Original response');
  await page.getByRole('button', { name: 'Hide key in URL' }).click();
  await expect(page.getByRole('button', { name: 'Copy link', exact: true })).toBeHidden();
  expect(new URL(page.url()).hash).toBe('#s=' + parentId);
  await expect(page.locator('#status')).toContainText('history or clipboard');
  await page.getByLabel('Search by title or model').fill('forked');
  await expect(page.locator('#sessions button')).toHaveCount(1);
  await page.locator('#sessions button').focus();
  await page.keyboard.press('End');
  await page.keyboard.press('Enter');
  await expect(page.locator('#messages strong')).toHaveText('safe answer');
  expect(new URL(page.url()).hash).toBe('#s=' + childId);

  const network = accesses.slice(start);
  const dataRequests = network.filter((access) => access.pathname.startsWith(prefix + 'data/'));
  expect(dataRequests.map((access) => access.pathname.slice(prefix.length))).toEqual([
    'data/vault.key.age', feedPath, 'data/sessions/' + childId + '.enc',
    'data/sessions/' + parentId + '.enc', 'data/sessions/' + childId + '.enc',
  ]);
  // Fonts loaded by CSS can use the same-origin stylesheet as the referrer.
  expect(network.every((access) => !access.query && !access.pathname.includes(identity) &&
    (!access.referer || (access.pathname.endsWith('.woff2') &&
      access.referer.startsWith(origin + prefix + 'assets/') &&
      access.referer.endsWith('.css'))))).toBe(true);
  expect(await page.evaluate(() => [localStorage.length, sessionStorage.length])).toEqual([0, 0]);
  expect(outside).toEqual([]);
  expect(dialog).toEqual([]);
});

test('opens a deep link with a pasted key and fits a mobile browser', async ({ browser }) => {
  const context = await browser.newContext({
    isMobile: true,
    hasTouch: true,
    deviceScaleFactor: 3,
    viewport: { width: 390, height: 750 },
  });
  const page = await context.newPage();
  await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
  await page.goto(url('#s=' + childId));
  await page.getByLabel('Archive key', { exact: true }).fill(identity);
  await page.getByRole('button', { name: 'Unlock archive' }).click();
  await expect(page.locator('#messages strong')).toHaveText('safe answer');
  expect(new URL(page.url()).hash).toBe('#s=' + childId);
  await expect(page.getByRole('button', { name: 'Hide key in URL' })).toBeHidden();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
  await page.getByRole('button', { name: 'Copy as Markdown' }).click();
  await expect(page.locator('#status')).toContainText('Markdown copied');
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  expect(copied).toContain('Structured reasoning');
  expect(copied).toContain('Reasoning fixture');
  expect(copied).toContain('https://invalid.example/tool.png');
  await context.close();
});

test('rejects duplicate keys, a valid wrong identity and unknown session IDs', async ({ page }) => {
  const start = accesses.length;
  await page.goto(url('#key=' + identity + '&key=' + identity));
  await expect(page.locator('#status')).toContainText('malformed');
  expect(accesses.slice(start).filter((access) => access.pathname.startsWith(prefix + 'data/'))).toEqual([]);
  await page.goto(url('#key=' + anotherIdentity));
  await expect(page.locator('#status')).toContainText('key could not open');
  await page.goto(url('#s=' + absentId + '&key=' + identity));
  await expect(page.locator('#status')).toContainText('not in the current archive');
});

test('rejects ciphertext swaps, tampered tags, metadata mismatches and multiple gzip members', async ({ browser }) => {
  const childEntry = feed.sessions[1];
  const snapshotPath = childEntry.blob_path;
  const normal = Buffer.from(data.get(snapshotPath)!);
  const alteredTag = Buffer.from(normal);
  alteredTag[alteredTag.length - 1] ^= 1;
  const plain = Buffer.from(JSON.stringify(child));
  const incorrectPath = seal(feed.sessions[0].blob_path, gzipSync(plain), 1);
  const extraGzip = seal(snapshotPath, Buffer.concat([gzipSync(plain), gzipSync(Buffer.alloc(0))]), 1);
  const wrongRevision = seal(snapshotPath, Buffer.from(JSON.stringify({ ...child, revision: child.revision + 1 })));
  for (const variant of [
    { ciphertext: alteredTag, message: 'failed authentication' },
    { ciphertext: incorrectPath, message: 'failed authentication' },
    { ciphertext: extraGzip, message: 'do not match' },
    { ciphertext: wrongRevision, message: 'do not match' },
    { ciphertext: normal, hash: '0'.repeat(64), message: 'do not match' },
    { ciphertext: normal, path: 'data/../../wrong', message: 'do not match' },
  ]) {
    const page = await browser.newPage();
    try {
      const entry = {
        ...childEntry,
        blob_size_bytes: variant.ciphertext.length,
        content_sha256: variant.hash ?? childEntry.content_sha256,
        blob_path: variant.path ?? childEntry.blob_path,
      };
      const index = { ...feed, sessions: [feed.sessions[0], entry] };
      await page.route(url(feedPath), (route) => route.fulfill({
        body: seal(feedPath, Buffer.from(JSON.stringify(index))),
      }));
      await page.route(url(snapshotPath), (route) => route.fulfill({ body: variant.ciphertext }));
      await page.goto(url('#s=' + childId + '&key=' + identity));
      await expect(page.locator('#status')).toContainText(variant.message);
      await expect(page.locator('#messages article')).toHaveCount(0);
    } finally {
      await page.close();
    }
  }
});

test('opens the opted-in loopback archive without fetching a vault or submitting a fragment', async ({ page }) => {
  const paths: string[] = [];
  const index = await readFile(resolve('dist', 'index.html'), 'utf8');
  await page.route(url(), (route) => route.fulfill({
    contentType: 'text/html',
    body: index.replace('<head>', '<head><meta name="veilshare-local" content="true">'),
  }));
  await page.route(url('archive/manifest.json'), (route) => route.fulfill({ json: feed }));
  await page.route(url('archive/json/' + childId + '.json'), (route) => route.fulfill({ json: child }));
  page.on('request', (request) => {
    const address = new URL(request.url());
    const privateMaterial = [request.url(), JSON.stringify(request.headers())].join('');
    expect(privateMaterial.includes(identity)).toBe(false);
    if (address.pathname.startsWith(prefix + 'archive/')) {
      paths.push(address.pathname.slice(prefix.length));
      expect(address.search).toBe('');
    }
  });

  await page.goto(url('#s=' + childId));
  await expect(page.locator('#messages strong')).toHaveText('safe answer');
  await expect(page.getByLabel('Archive key', { exact: true })).toBeHidden();
  await expect(page.getByRole('button', { name: 'Hide key in URL' })).toBeHidden();
  expect(paths).toEqual(['archive/manifest.json', 'archive/json/' + childId + '.json']);
  expect(accesses.some((access) => access.pathname.startsWith(prefix + 'archive/'))).toBe(false);
  await page.evaluate((testIdentity) => { location.hash = 'key=' + testIdentity; }, identity);
  await expect(page.locator('#status')).toContainText('optional conversation ID');
  expect(paths).toHaveLength(2);
});

test('renders legacy typed details and think as inert data while leaving fenced markup literal', async ({ page }) => {
  const legacyAnswer = [
    'Legacy answer',
    '<think><script>legacy thought</script></think>',
    '<details type="tool_calls" name="Legacy tool" arguments="&quot;fixture&quot;"><summary>Data</summary>',
    '<img src="https://invalid.example/legacy.png">',
    '</details>',
    '',
    '```html',
    '<think>literal code</think>',
    '```',
  ].join('\n');
  const { reasoning, tool_calls, ...rest } = child.messages[1];
  const archive = { ...child, messages: [child.messages[0], { ...rest, content: legacyAnswer }] };
  const { entry, sealed } = manifestEntry(archive, false);
  const index = { ...feed, sessions: [feed.sessions[0], entry] };
  await page.route(url(feedPath), (route) => route.fulfill({
    body: seal(feedPath, Buffer.from(JSON.stringify(index))),
  }));
  await page.route(url(entry.blob_path), (route) => route.fulfill({
    body: sealed,
  }));
  await page.goto(url('#s=' + childId + '&key=' + identity));
  await expect(page.locator('#messages .message-body').last()).toContainText('Legacy answer');
  await expect(page.locator('#messages code')).toContainText('<think>literal code</think>');
  await page.getByText('Reasoning', { exact: true }).click();
  await expect(page.getByText('<script>legacy thought</script>', { exact: true })).toBeVisible();
  await page.getByText('Legacy tool', { exact: true }).click();
  await expect(page.getByText('<img src="https://invalid.example/legacy.png">', { exact: true })).toBeVisible();
  await expect(page.locator('#messages img, #messages script')).toHaveCount(0);
});

test('opens a native-valid snapshot with many compact tool-result values', async ({ page }) => {
  const values = Array<number>(4096).fill(0);
  const messages: SessionSnapshot['messages'] = Array.from({ length: 90 }, (_, index) => ({
    id: 'm' + index,
    parent_id: index === 0 ? null : 'm' + (index - 1),
    role: 'assistant',
    content: 'Synthetic message ' + index,
    tool_calls: [{ name: 'Synthetic sample', result: values }],
  }));
  const archive = { ...child, messages, source_leaf_message_id: messages.at(-1)!.id };
  const { entry, sealed } = manifestEntry(archive, true);
  const index = { ...feed, sessions: [entry] };
  await page.route(url(feedPath), (route) => route.fulfill({
    body: seal(feedPath, Buffer.from(JSON.stringify(index))),
  }));
  await page.route(url(entry.blob_path), (route) => route.fulfill({ body: sealed }));
  await page.goto(url('#s=' + childId + '&key=' + identity));
  await expect(page.locator('#messages article')).toHaveCount(messages.length, { timeout: 1500 });
});

test('the Open WebUI Action copies only on a button press and removes the link on close', async ({ page, context }) => {
  const script = execFileSync('python3', ['-c', [
    'import ast, pathlib',
    'tree = ast.parse(pathlib.Path("../integrations/openwebui/veilshare_action.py").read_text())',
    'print(next(ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)',
    '    and any(isinstance(name, ast.Name) and name.id == "LINK_DIALOG" for name in node.targets)))',
  ].join('\n')], { encoding: 'utf8' });
  const link = url('#s=' + childId + '&key=' + identity);
  await page.route(url('action-dialog-test'), (route) => route.fulfill({ body: '<title>Action fixture</title>', contentType: 'text/html' }));
  await page.goto(url('action-dialog-test'));
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await page.evaluate(() => navigator.clipboard.writeText('fixture clipboard'));
  expect(await page.evaluate(({ link, script }) => new Function('link', script)(link), { link, script })).toBe(true);
  const dialog = page.getByRole('dialog', { name: 'VeilShare link' });
  await expect(dialog.getByRole('textbox')).toHaveValue(link);
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('fixture clipboard');
  await dialog.getByRole('button', { name: 'Copy link' }).click();
  await expect(dialog.getByRole('status')).toHaveText('Link copied.');
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(link);
  await dialog.getByRole('button', { name: 'Close' }).click();
  await expect(page.locator('#veilshare-link-dialog')).toHaveCount(0);
});
