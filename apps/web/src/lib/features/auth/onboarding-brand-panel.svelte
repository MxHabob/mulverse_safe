<script lang="ts">
import AnimatedLogo from "#lib/shared/animated-logo.svelte";
</script>

<aside class="relative hidden overflow-hidden border-s border-border bg-card lg:grid lg:place-items-center">
  <div
    aria-hidden="true"
    class="pointer-events-none absolute inset-0 opacity-60"
    style="background-image: radial-gradient(color-mix(in srgb, var(--foreground) 14%, transparent) 1px, transparent 1px); background-size: 18px 18px;"
  ></div>
  <div
    aria-hidden="true"
    class="pointer-events-none absolute inset-0"
    style="background: radial-gradient(circle at 60% 45%, color-mix(in srgb, var(--brand-accent) 12%, transparent), transparent 65%);"
  ></div>
  <div class="relative z-10 flex flex-col items-center gap-4 text-center">
    <AnimatedLogo size={96} />
    <span class="text-xl font-semibold tracking-tight text-foreground" dir="ltr">
      Mulverse <strong class="text-brand-accent">Safe</strong>
    </span>
  </div>
</aside>
