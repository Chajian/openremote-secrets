import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { randomUUID } from 'node:crypto';
import { chromium } from 'playwright';
import { config, ephemeralDir, fixtureService, localCertificate, testProvider } from './fixture.mjs';
import { issueBootstrap } from '../src/identity.mjs';

async function localPort() {
  const socket = createServer();
  await new Promise(resolve => socket.listen(0, '127.0.0.1', resolve));
  const { port } = socket.address();
  await new Promise(resolve => socket.close(resolve));
  return port;
}

async function waitText(page, text) {
  await page.getByText(text, { exact: true }).first().waitFor({ timeout: 8000 });
}

test('T06 T21 T22 Chromium mobile viewport covers HTTPS passkey, fixture approval, recovery, rotation and disable', { timeout: 75_000 }, async t => {
  const { dir, remove } = ephemeralDir();
  const port = await localPort();
  const origin = 'https://localhost:' + port;
  const options = { https: localCertificate(dir) };
  const cfg = config(dir, origin);
  const kms = testProvider(cfg.keyId);
  let service = await fixtureService(cfg, kms, options);
  t.after(async () => {
    await service.close();
    remove();
  });
  await service.app.listen({ port, host: '127.0.0.1' });
  const browser = await chromium.launch({
    ...(process.env.CHROMIUM_EXECUTABLE ? { executablePath: process.env.CHROMIUM_EXECUTABLE } : {}),
    args: ['--disable-background-networking'],
  });
  t.after(() => browser.close());
  const context = await browser.newContext({
    ignoreHTTPSErrors: true, viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true,
  });
  const outgoing = [];
  await context.route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.origin === origin) return route.continue();
    outgoing.push(url.origin);
    return route.abort();
  });
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const virtualOptions = { options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true,
  } };
  const originalFactor = await cdp.send('WebAuthn.addVirtualAuthenticator', virtualOptions);
  const failures = [];
  page.on('response', response => {
    if (response.status() >= 400) failures.push([new URL(response.url()).pathname, response.status()]);
  });
  const marker = 'synthetic.' + randomUUID();
  const code = issueBootstrap(service.db, Date.now());
  await page.goto(origin);
  await page.getByLabel('初始化代码').fill(code);
  await page.getByRole('button', { name: '注册第一枚通行密钥' }).click();
  await page.getByRole('heading', { name: '审批与记录' }).waitFor({ timeout: 8000 }).catch(async error => {
    t.diagnostic('Browser setup status: ' + await page.locator('#status').textContent());
    t.diagnostic(JSON.stringify(failures));
    throw error;
  });
  assert.equal((await context.cookies(origin))[0].httpOnly, true);
  assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await page.getByLabel('别名', { exact: true }).fill('Local fixture key');
  await page.getByLabel('类型', { exact: true }).selectOption('synthetic');
  await page.getByLabel('凭据内容', { exact: true }).fill(marker);
  await page.getByRole('button', { name: '验证并保存' }).click();
  await page.getByRole('heading', { name: 'Local fixture key' }).waitFor({ timeout: 8000 });
  assert.equal(await page.getByLabel('凭据内容', { exact: true }).inputValue(), '');
  await page.getByLabel('目标别名').fill('Local fixture');
  await page.getByRole('button', { name: '验证并登记' }).click();
  await page.getByRole('button', { name: '申请使用' }).click();

  await page.getByRole('heading', { name: 'Local fixture · 待批准' }).waitFor();
  const detail = await page.getByRole('link', { name: '查看此审批单' }).getAttribute('href');
  const stranger = await browser.newContext({ ignoreHTTPSErrors: true });
  const outsider = await stranger.newPage();
  await outsider.goto(origin + detail);
  await outsider.getByRole('button', { name: '使用通行密钥登录' }).waitFor();
  assert.equal(await outsider.locator('body').textContent().then(text => text.includes('Local fixture')), false);
  assert.equal((await outsider.request.get(origin + '/v1' + detail)).status(), 401);
  await stranger.close();

  const approval = page.waitForRequest(req => req.url().endsWith(detail + '/approve'));
  await page.getByRole('button', { name: '批准一次' }).click();
  const signed = (await approval).postDataJSON();
  await page.getByRole('heading', { name: 'Local fixture · 已完成' }).waitFor();
  await waitText(page, '768');
  const csrf = (await (await page.request.get(origin + '/v1/session')).json()).csrf;
  const replay = await page.request.post(origin + '/v1' + detail + '/approve', {
    headers: { Origin: origin, 'X-CSRF-Token': csrf },
    data: signed,
  });
  assert.equal(replay.status(), 409);

  await service.close();
  service = await fixtureService(cfg, kms, options);
  await service.app.listen({ port, host: '127.0.0.1' });
  await page.goto(origin + detail);
  await page.getByRole('heading', { name: 'Local fixture · 已完成' }).waitFor();
  await page.getByRole('link', { name: '返回全部审批' }).click();
  await page.getByLabel('新版本内容').fill('synthetic.' + randomUUID());
  await page.getByRole('button', { name: '验证并替换' }).click();
  await waitText(page, '2');
  await page.getByRole('button', { name: '停用', exact: true }).click();
  await waitText(page, '已停用');
  await waitText(page, '当前没有启用的动作。');
  assert.equal(await page.locator('body').textContent().then(text => text.includes(marker)), false);
  assert.deepEqual(outgoing, []);
  assert.deepEqual(failures, []);
  await page.route('**/v1/authenticators/begin', async route => {
    const response = await route.fetch();
    // The first verifier proves attendance before the new hardware is selected.
    await cdp.send('WebAuthn.removeVirtualAuthenticator', originalFactor);
    await cdp.send('WebAuthn.addVirtualAuthenticator', virtualOptions);
    await route.fulfill({ response });
  }, { times: 1 });
  await page.getByRole('button', { name: '登记备用通行密钥' }).click();
  await page.getByRole('button', { name: '停用这枚通行密钥' }).waitFor();
  assert.equal(service.db.prepare('SELECT COUNT(*) AS n FROM authenticators WHERE disabled=0').get().n, 2);
  await page.getByRole('button', { name: '退出' }).click();
  await page.getByRole('button', { name: '使用通行密钥登录' }).click();
  await page.getByRole('heading', { name: '审批与记录' }).waitFor();
  await page.getByRole('button', { name: '停用这枚通行密钥' }).click();
  await page.locator('#factor-list').getByText(/已停用/).waitFor();
  assert.equal(service.db.prepare('SELECT COUNT(*) AS n FROM authenticators WHERE disabled=0').get().n, 1);
  assert.equal(service.db.prepare('SELECT COUNT(*) AS n FROM owner').get().n, 1);
});
