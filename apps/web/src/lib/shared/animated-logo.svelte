<script lang="ts">
let {
  size = 82,
  class: className = "",
}: {
  size?: number;
  class?: string;
} = $props();

const OUTER_PATH =
  "M192 0L362 77C376.667 83.6667 384 95.3333 384 112V228C384 262.667 372 293.667 348 321L347 228V118L192 48L37 118V228L36 321C12 293.667 0 262.667 0 228V112C0 95.3333 7.33333 83.6667 22 77L192 0Z";
const INNER_PATH =
  "M64 142C64 125.333 71.6667 122 87 132L192 210L297 132C312.333 122 320 125.333 320 142V317L270 357V206L192 263L114 206V304C114 320 120 333.667 132 345L248 410L192 442L94 375C74 361 64 342.333 64 319V142Z";
</script>

<svg
  xmlns="http://www.w3.org/2000/svg"
  viewBox="0 0 384 442"
  width={size}
  height={size}
  fill="none"
  aria-hidden="true"
  class={["safe-animated-logo", className]}
>
  <defs>
    <linearGradient
      id="safe_anim_grad_0"
      x1="0"
      y1="0"
      x2="315.914"
      y2="377.916"
      gradientUnits="userSpaceOnUse"
    >
      <stop style="stop-color: var(--primary-light, #E53935)" />
      <stop offset="0.5" style="stop-color: var(--primary, #D32F2F)" />
      <stop offset="1" style="stop-color: var(--primary-dark, #B71C1C)" />
    </linearGradient>
    <linearGradient
      id="safe_anim_grad_1"
      x1="64"
      y1="126.375"
      x2="372.831"
      y2="376.864"
      gradientUnits="userSpaceOnUse"
    >
      <stop style="stop-color: var(--primary-light, #E53935)" />
      <stop offset="0.5" style="stop-color: var(--primary, #D32F2F)" />
      <stop offset="1" style="stop-color: var(--primary-dark, #B71C1C)" />
    </linearGradient>
  </defs>
  <path
    d={OUTER_PATH}
    fill="url(#safe_anim_grad_0)"
    stroke="url(#safe_anim_grad_0)"
    stroke-width="10"
    stroke-linecap="round"
    stroke-linejoin="round"
    class="safe-logo-outer"
  />
  <path
    d={INNER_PATH}
    fill="url(#safe_anim_grad_1)"
    stroke="url(#safe_anim_grad_1)"
    stroke-width="10"
    stroke-linecap="round"
    stroke-linejoin="round"
    class="safe-logo-inner"
  />
</svg>

<style>
  .safe-animated-logo {
    animation: safe-logo-scale 0.55s cubic-bezier(0.22, 1, 0.36, 1) 0.5s both;
  }

  .safe-logo-outer {
    stroke-dasharray: 1750;
    stroke-dashoffset: 1750;
    fill-opacity: 0;
    stroke-opacity: 1;
    animation:
      safe-draw-outer 0.85s cubic-bezier(0.22, 1, 0.36, 1) forwards,
      safe-fill-in 0.42s ease-out 0.62s forwards,
      safe-stroke-out 0.32s ease-out 0.88s forwards;
  }

  .safe-logo-inner {
    stroke-dasharray: 1950;
    stroke-dashoffset: 1950;
    fill-opacity: 0;
    stroke-opacity: 1;
    animation:
      safe-draw-inner 0.9s cubic-bezier(0.22, 1, 0.36, 1) 0.14s forwards,
      safe-fill-in 0.42s ease-out 0.62s forwards,
      safe-stroke-out 0.32s ease-out 0.88s forwards;
  }

  @keyframes safe-draw-outer {
    to {
      stroke-dashoffset: 0;
    }
  }

  @keyframes safe-draw-inner {
    to {
      stroke-dashoffset: 0;
    }
  }

  @keyframes safe-fill-in {
    to {
      fill-opacity: 1;
    }
  }

  @keyframes safe-stroke-out {
    to {
      stroke-opacity: 0;
    }
  }

  @keyframes safe-logo-scale {
    from {
      transform: scale(0.92);
    }
    to {
      transform: scale(1);
    }
  }
</style>
