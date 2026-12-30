// A link, a complete client configuration and a router group are different
// import formats. Only a complete profile can define client-side routing.
export function setupChoices(device, client) {
  if (client.state === 'disabled') return [];
  const options = [];
  if (device === 'router') {
    if (client.vless) options.push('vless');
    if (client.hysteria2?.awg_group) options.push('awg');
    if (client.trusttunnel) options.push('tt');
    return options;
  }
  if (client.vless) options.push('vless');
  if (client.singbox_profile) options.push('singbox');
  if (client.amneziawg?.config) options.push('amneziawg');
  if (['linux', 'windows', 'mac'].includes(device) && client.trusttunnel?.config) options.push('ttcli');
  if (!client.vless && client.hysteria2) options.push('hy2');
  if (client.routing?.ru_direct && client.singbox_full && options.includes('singbox')) {
    return ['singbox', ...options.filter((o) => o !== 'singbox')];
  }
  return options;
}

export function canSplit(kind, c) {
  return !!(c.routing?.ru_direct && ({
    singbox: c.singbox_full, amneziawg: c.amneziawg?.config_ru, ttcli: c.trusttunnel?.config_ru,
  })[kind]);
}

export function setupPayload(kind, client, direct = canSplit(kind, client)) {
  if (client.state === 'disabled') return '';
  if (kind === 'singbox') return JSON.stringify((!direct && client.singbox_full) || client.singbox_profile, null, 2);
  if (kind === 'awg') return JSON.stringify(client.hysteria2.awg_group, null, 2);
  if (kind === 'amneziawg' || kind === 'ttcli') {
    const p = kind === 'amneziawg' ? client.amneziawg : client.trusttunnel;
    return (direct && p?.config_ru) || p?.config || '';
  }
  return ({ vless: client.vless?.link, hy2: client.hysteria2?.link, tt: client.trusttunnel?.link })[kind] ?? '';
}

export function profileName(kind, c, direct = false) {
  const suffix = direct ? '-ru' : '';
  // awg-quick uses the basename as a Linux interface name (15 bytes).
  // systemd-networkd configures TUN devices named vt-* as VM networks.
  if (kind === 'amneziawg') return `awg-${c.name.slice(0, 11 - suffix.length)}${suffix}.conf`;
  const ext = kind === 'ttcli' ? 'toml' : 'json';
  return `${c.node_name}-${c.name}-${kind}${suffix}.${ext}`;
}

export function downloadText(file, text) {
  const type = file.endsWith('.json') ? 'application/json' : 'text/plain';
  const url = URL.createObjectURL(new Blob([text], { type }));
  Object.assign(document.createElement('a'), { href: url, download: file }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
