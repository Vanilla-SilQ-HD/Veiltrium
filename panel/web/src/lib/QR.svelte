<script>
  import qrcode from 'qrcode-generator';
  import { t } from './i18n.svelte.js';

  // An SVG QR code drawn in the browser: the secret never leaves the page.
  let { text, label, large = false } = $props();
  let qr = $derived.by(() => {
    try {
      const q = qrcode(0, 'L');
      q.addData(text, 'Byte');
      q.make();
      const n = q.getModuleCount();
      let d = '';
      for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (q.isDark(r, c)) d += `M${c} ${r}h1v1h-1z`;
      // An integer number of pixels per module keeps dense codes readable at 1×.
      const cells = n + 8;
      const size = cells * Math.max(2, Math.round((large ? 240 : 180) / cells));
      return { cells, d, size };
    } catch {
      return null; // too long for a QR code
    }
  });
</script>

{#if qr}
  <svg role="img" aria-label={label} viewBox="-4 -4 {qr.cells} {qr.cells}" shape-rendering="crispEdges"
    class="aspect-square max-w-full rounded-lg bg-white" class:mx-auto={large}
    style:width={qr.size + 'px'}>
    <path d={qr.d} fill="#111111"></path>
  </svg>
{:else}
  <div class="flex h-[180px] w-[180px] items-center justify-center rounded-lg border border-line p-3 text-center text-xs text-muted">
    {t('cl.qrTooLong')}
  </div>
{/if}
