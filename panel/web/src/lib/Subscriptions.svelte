<script>
  import { t } from './i18n.svelte.js';
  import { api } from './api.js';
  import CopyField from './CopyField.svelte';
  import QR from './QR.svelte';

  let { c, reveal = $bindable(false) } = $props();
  let active = $state('');
  let available = $state(false);
  let picked = $state('');
  let secret = $state(null);
  let pending = $state(false);
  let confirm = $state('');
  let message = $state('');

  let formats = $derived([
    ...(c.subscription ? ['singbox', ...(c.vless ? ['happ', 'hiddify'] : []),
      ...(c.amneziawg?.config ? ['hiddify-awg'] : [])] : []),
    ...(c.amneziawg?.config ? ['quick-awg'] : []),
    ...(c.vless ? ['quick-vless'] : []),
  ]);
  let kind = $derived(formats.includes(picked) ? picked : formats[0]);
  let quick = $derived(kind?.startsWith('quick-'));
  let current = $derived(active === kind && available);
  let regional = $derived(quick || kind?.startsWith('hiddify'));
  let direct = $derived(kind === 'happ' ? c.routing?.requested : c.routing?.ru_direct);
  let visible = $derived(reveal && secret?.format === kind && !!secret?.link);

  $effect(() => {
    active = c.subscription?.format ?? '';
    available = !!c.subscription?.available;
    picked = c.subscription?.format ?? '';
    reset();
  });
  $effect(() => { if (!reveal) secret = null; });

  function reset() {
    reveal = false;
    secret = null;
    message = '';
    confirm = '';
  }
  async function perform(action) {
    reset();
    if (action === 'quick') {
      secret = { format: kind, link: kind === 'quick-awg' ? 'awg://' + btoa(c.amneziawg.config) : c.vless.link };
      reveal = true;
      return;
    }
    pending = true;
    try {
      const result = action === 'subscribe' ? await api.subscribe(c.name, kind)
        : action === 'unsubscribe' ? await api.unsubscribe(c.name) : await api.subscription(c.name);
      if (!result.ok) throw new Error();
      active = result.format;
      available = result.available;
      if (action === 'unsubscribe') {
        message = 'revoked';
      } else {
        picked = result.format;
        secret = result;
        reveal = true;
      }
    } catch {
      message = 'error';
    } finally {
      pending = false;
    }
  }
  const actionClass = 'min-h-10 rounded-lg border border-line bg-surface px-3 text-sm text-fg disabled:opacity-50';
</script>

<section aria-label={t('feed.title')} class="flex min-w-0 flex-col gap-3 rounded-xl border border-line bg-surface2 p-4 text-[13px]">
  <h2 class="m-0 text-base font-semibold">{t('feed.title')}</h2>
  {#if formats.length}
    <label class="flex min-w-0 flex-col gap-1.5">
      <span class="text-xs text-muted">{t('feed.choose')}</span>
      <select value={kind} disabled={pending} onchange={(e) => { picked = e.currentTarget.value; reset(); }}
        class="h-11 min-w-0 max-w-full rounded-lg border border-line bg-bg px-2 text-fg">
        {#each formats as format}
          <option value={format}>{t('feed.' + format)}</option>
        {/each}
      </select>
    </label>
    {#if regional}
      <p class="m-0">{t('feed.region')}</p>
    {:else}
      <p class="m-0">{t(kind === 'singbox' ? 'feed.pin' : 'feed.happRules')}</p>
      <p class="m-0">{t(direct ? 'feed.direct' : 'feed.full')}</p>
    {/if}
    <p class="m-0 text-xs text-muted">{t(quick ? 'feed.once' : 'feed.auto')}</p>
  {/if}
  {#if !c.subscription}
    <p class="m-0 text-xs text-muted">{t('feed.off')}</p>
  {:else}
    {#if !c.subscription.ready}
      <p class="m-0 text-warn">{c.subscription.managed_ipv4
        ? t('feed.ipPending', { port: c.subscription.port }) : t('feed.down')}</p>
    {:else if c.subscription.managed_ipv4}
      <p class="m-0 text-xs text-muted">{t('feed.ipReady', { port: c.subscription.port })}</p>
    {/if}
    {#if c.subscription.managed_ipv4 && kind === 'singbox'}
      <p class="m-0 text-xs text-muted">{t('feed.ipDirect')}</p>
    {/if}
    {#if active && c.subscription.ready}
      <span>{t(available ? 'feed.active' : 'feed.paused', { format: t('feed.' + active) })}</span>
    {/if}
  {/if}
  <div class="flex flex-wrap gap-2" aria-busy={pending}>
    {#if confirm}
      <p class="m-0 w-full text-warn">{t(confirm === 'unsubscribe' ? 'feed.stopWarning' : 'feed.rotateWarning')}</p>
      <button type="button" class={actionClass} onclick={() => perform(confirm)}>{t('feed.confirm')}</button>
      <button type="button" class={actionClass} onclick={reset}>{t('feed.cancel')}</button>
    {:else}
      {#if visible}
        <button type="button" class={actionClass} onclick={reset}>{t('cl.hideSecrets')}</button>
      {:else if quick || (current && c.subscription?.ready)}
        <button type="button" class={actionClass} disabled={pending} onclick={() => perform(quick ? 'quick' : 'subscription')}>{t('feed.show')}</button>
      {/if}
      {#if !quick && c.subscription?.ready}
        <button type="button" class={actionClass} disabled={pending}
          onclick={() => { if (active) { reset(); confirm = 'subscribe'; } else perform('subscribe'); }}>
          {t(active ? 'feed.rotate' : 'feed.create')}
        </button>
      {/if}
      {#if active}
        <button type="button" disabled={pending} class="min-h-10 rounded-lg border border-danger-line px-3 text-sm text-danger"
          onclick={() => { reset(); confirm = 'unsubscribe'; }}>{t('feed.stop')}</button>
      {/if}
    {/if}
  </div>
  {#if message}<span role="status" class={message === 'error' ? 'text-danger' : 'text-muted'}>{t('feed.' + message)}</span>{/if}
  {#if visible}
    <p class="m-0 text-xs text-warn">{t('feed.private')}</p>
    <div class="flex flex-wrap items-center gap-4">
      <QR text={secret.link} label={t('feed.qr')} large />
      <div class="flex min-w-0 flex-[1_1_230px] flex-col gap-3">
        <CopyField title={t('feed.link')} hint="" value={secret.link} shown={secret.link} />
        {#if secret.url && secret.url !== secret.link}
          <CopyField title={t('feed.url')} hint="" value={secret.url} shown={secret.url} />
        {/if}
      </div>
    </div>
  {/if}
</section>
