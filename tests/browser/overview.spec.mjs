import { test, expect } from '@playwright/test';
import { mockAPI } from './fixtures.mjs';
import en from '../../panel/web/src/locales/en.json' with { type: 'json' };
import ru from '../../panel/web/src/locales/ru.json' with { type: 'json' };

for (const [lang, t] of Object.entries({ en, ru })) {
  test(`${lang} overview follows node capabilities and routing availability`, async ({ page }) => {
    const status = {
      schema: 'veiltrium-status/1', generated_at: new Date().toISOString(), script_version: '2026-12-30',
      os: 'Ubuntu 24.04', node_name: 'Veiltrium-Test', server: '203.0.113.10', uptime_seconds: 6000,
      globalping: false, reboot_required: false, standby: [], standby_sync: { servers: [] }, clients: { added: 1 },
      protection: { firewall: true, ssh_ports: [22], scanner_networks: 321, fail2ban: 'active' },
      services: { 'hysteria-server': 'active', xray: 'active', trusttunnel: 'active', 'veiltrium-awg': 'active' },
      versions: { hysteria: 'v2.14.0', xray: 'v26.11.9', trusttunnel: 'v1.3.1' },
      hysteria2: { sni: 'hy.example.org', port: 443, home_network: 'untested' },
      reality: { sni: 'reality.example.org', port: 443, home_network: 'untested' },
      trusttunnel: { hostname: 'tt.example.org', port: 8443, home_network_h2: 'untested', home_network_h3: 'untested' },
      amneziawg: { ready: true, version: 'v3.1.20261221', port: 5252, mtu: 1372, active_peers: 2, ipv6: false },
      routing: { requested: true, ru_direct: true, date: '2026-12-28' },
    };
    await page.addInitScript(lang => localStorage.setItem('vt-lang', lang), lang);
    const errors = await mockAPI(page);
    await page.route('**/api/status', route => route.fulfill({ json: status }));
    await page.route('**/api/audit', route => route.fulfill({ json: [] }));
    await page.goto('/');
    const refresh = page.getByRole('button', { name: t['common.refresh'], exact: true });
    const text = s => page.getByText(s, { exact: true });
    const protocol = name => page.getByRole('heading', { name, exact: true });
    await expect(protocol('AmneziaWG 3.1')).toBeVisible();
    await text(t['health.evidence']).click();
    await expect(page.getByText(t['health.awg'], { exact: false })).toBeVisible();
    await text(t['health.evidence']).click();
    for (const label of ['5252/UDP', '1372', t['ov.ipv4']]) await expect(text(label)).toBeVisible();
    await expect(page.getByText(/RIPEstat.*2026-12-28/)).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

    status.amneziawg.ready = false;
    status.routing.ru_direct = false;
    await refresh.click();
    await expect(text(t['health.title.servicesDown'])).toBeVisible();
    await expect(text(t['ov.down'])).toBeVisible();
    await expect(text(t['setup.noList'])).toBeVisible();

    // Older nodes may omit both optional services and the routing object.
    delete status.amneziawg;
    delete status.trusttunnel;
    delete status.routing;
    await refresh.click();
    await expect(protocol('AmneziaWG 3.1')).toHaveCount(0);
    await expect(text(t['health.title.servicesDown'])).toHaveCount(0);
    await expect(text(t['setup.noList'])).toHaveCount(0);
    await expect(protocol('Hysteria 2')).toBeVisible();
    expect(errors).toEqual([]);
  });
}
