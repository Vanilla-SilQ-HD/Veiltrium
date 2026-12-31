import { test, expect } from '@playwright/test';
import { mockAPI, client } from './fixtures.mjs';
import en from '../../panel/web/src/locales/en.json' with { type: 'json' };
import ru from '../../panel/web/src/locales/ru.json' with { type: 'json' };

for (const [lang, t] of Object.entries({ en, ru })) {
  test.describe(lang + ' subscriptions', () => {
    let errors;
    const section = page => page.getByRole('region', { name: t['feed.title'], exact: true });
    const button = (page, key) => section(page).getByRole('button', { name: t['feed.' + key], exact: true });
    test.beforeEach(async ({ page }) => {
      await page.addInitScript(lang => localStorage.setItem('vt-lang', lang), lang);
      errors = await mockAPI(page);
    });
    test.afterEach(() => expect(errors).toEqual([]));

    test('quick import is local and hidden until requested', async ({ page }) => {
      const config = '[Interface]\nPrivateKey = synthetic-key\n' + '# QR test\n'.repeat(51);
      await page.route('**/api/clients/main', route => route.fulfill({ json: { ...client(), amneziawg: { config } } }));
      await page.goto('/#clients');
      const f = section(page);
      await expect(f).toContainText(t['feed.off']);
      await expect(f).toContainText(t['feed.region']);
      await expect(f.getByRole('img')).toHaveCount(0);
      await expect(f).not.toContainText('awg://');
      await button(page, 'show').click();
      await expect(f.getByRole('img')).toBeVisible();
      await expect(f).toContainText('awg://' + Buffer.from(config).toString('base64'));
      const scale = await f.getByRole('img').evaluate(svg => svg.getBoundingClientRect().width / svg.viewBox.baseVal.width);
      expect(scale).toBeGreaterThanOrEqual(2);
      expect(Number.isInteger(scale)).toBe(true);
      const details = page.getByRole('region', { name: 'main', exact: true });
      await expect(details).not.toContainText(client().hysteria2.auth);
      await expect(details).not.toContainText(client().subscription_base64);
      await details.getByRole('button', { name: t['cl.hideSecrets'], exact: true }).first().click();
      await expect(f.getByRole('img')).toHaveCount(0);
      await expect(f).not.toContainText('awg://');
      await f.getByRole('combobox').selectOption('quick-vless');
      await expect(f.getByRole('img')).toHaveCount(0);
      await button(page, 'show').click();
      await expect(f).toContainText(client().vless.link);
      await expect(f).not.toContainText('hysteria2://');
      await page.getByRole('button').filter({ hasText: 'alice' }).click();
      await expect(page.getByRole('region', { name: 'alice', exact: true })).toBeVisible();
      await expect(f).not.toContainText(client().vless.link);
      await expect(f.getByRole('img')).toHaveCount(0);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    });

    test('automatic IPv4 subscription waits for TLS and reveals the existing QR only on request', async ({ page }) => {
      let ready = false;
      const methods = [];
      const url = 'https://203.0.113.10:19443/s/' + 'a4'.repeat(32);
      await page.route('**/api/clients/main', route => route.fulfill({ json: { ...client(),
        subscription: { managed_ipv4: true, port: 19443, format: ready ? 'singbox' : '', ready, available: ready } } }));
      await page.route('**/api/clients/main/subscription', route => {
        methods.push(route.request().method());
        return route.fulfill({ json: { ok: true, format: 'singbox', available: true, url,
          link: 'sing-box://import-remote-profile?url=' + encodeURIComponent(url) + '#Veiltrium-main' } });
      });
      await page.goto('/#clients');
      const f = section(page);
      await expect(f).toContainText(t['feed.ipPending'].replace('{port}', '19443'));
      await expect(button(page, 'create')).toHaveCount(0);
      await expect(button(page, 'show')).toHaveCount(0);
      await expect(f.getByRole('img')).toHaveCount(0);
      ready = true;
      await page.reload();
      await expect(f).toContainText(t['feed.ipReady'].replace('{port}', '19443'));
      await expect(f).toContainText(t['feed.ipDirect']);
      await f.getByRole('combobox').selectOption('happ');
      await expect(f).not.toContainText(t['feed.ipDirect']);
      await f.getByRole('combobox').selectOption('singbox');
      await expect(f).not.toContainText(url);
      expect(methods).toEqual([]);
      await button(page, 'show').click();
      await expect(f.getByRole('img')).toBeVisible();
      await expect(f).toContainText(url);
      await expect(f).toContainText('sing-box://import-remote-profile');
      expect(methods).toEqual(['GET']);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    });

    test('private link, QR, confirmation, rotation and revocation', async ({ page }) => {
      const calls = [];
      const url = 'https://sub.example.org:9443/s/' + 'a1'.repeat(32);
      let format = '';
      await page.route('**/api/clients/main', route => route.fulfill({ json: { ...client(),
        routing: { requested: true, ru_direct: true }, subscription: { format, ready: true, available: !!format } } }));
      await page.route('**/api/clients/main/subscription', route => {
        const req = route.request();
        const method = req.method();
        calls.push(method);
        if (req.headers()['x-veiltrium'] !== '1') errors.push('missing session header');
        if (method === 'POST') format = req.postDataJSON().format;
        if (method === 'DELETE') format = '';
        const link = format === 'singbox' ? 'sing-box://import-remote-profile?url=' + encodeURIComponent(url) : url;
        return route.fulfill({ json: format ? { ok: true, format, available: true, link, url } : { ok: true, format, available: false } });
      });
      await page.goto('/#clients');
      const f = section(page);
      await expect(f).toContainText(t['feed.pin']);
      await expect(f).toContainText(t['feed.direct']);
      await button(page, 'create').click();
      await expect(f).toContainText('sing-box://import-remote-profile');
      await expect(f).toContainText(url);
      await expect(f.getByRole('img')).toBeVisible();
      await expect(page.getByRole('region', { name: 'main', exact: true })).not.toContainText(client().hysteria2.auth);
      await f.getByRole('button', { name: t['cl.hideSecrets'] }).click();
      await expect(f).not.toContainText(url);
      await expect(f.getByRole('img')).toHaveCount(0);
      expect(calls).toEqual(['POST']);
      await button(page, 'show').click();
      await expect(f).toContainText(url);
      await f.getByRole('combobox').selectOption('happ');
      await button(page, 'rotate').click();
      await expect(f).toContainText(t['feed.rotateWarning']);
      await button(page, 'cancel').click();
      expect(calls).toEqual(['POST', 'GET']);
      await button(page, 'rotate').click();
      await button(page, 'confirm').click();
      await expect(f.getByRole('img')).toBeVisible();
      await expect(f).not.toContainText('sing-box://');
      expect(format).toBe('happ');
      await button(page, 'stop').click();
      await expect(f).toContainText(t['feed.stopWarning']);
      await button(page, 'confirm').click();
      await expect(f).toContainText(t['feed.revoked']);
      await expect(f).not.toContainText(url);
      await expect(f.getByRole('img')).toHaveCount(0);
      expect(calls).toEqual(['POST', 'GET', 'POST', 'DELETE']);
    });
  });
}
