<script lang="ts">
import * as ResizablePrimitive from "paneforge";
import { cn, type WithoutChildrenOrChild } from "../../../utils.js";

let {
  ref = $bindable(null),
  class: className,
  withHandle = false,
  ...restProps
}: WithoutChildrenOrChild<ResizablePrimitive.PaneResizerProps> & {
  withHandle?: boolean;
} = $props();
</script>

<ResizablePrimitive.PaneResizer
	bind:ref
	data-slot="resizable-handle"
	class={cn(
		"cn-resizable-handle bg-border hover:bg-brand-accent/70 active:bg-brand-accent focus-visible:ring-ring relative flex w-px cursor-col-resize items-center justify-center transition-colors after:absolute after:inset-y-0 after:left-1/2 after:w-2 after:-translate-x-1/2 focus-visible:ring-1 focus-visible:ring-offset-1 focus-visible:outline-hidden data-[direction=vertical]:h-px data-[direction=vertical]:w-full data-[direction=vertical]:cursor-row-resize data-[direction=vertical]:after:left-0 data-[direction=vertical]:after:h-2 data-[direction=vertical]:after:w-full data-[direction=vertical]:after:translate-x-0 data-[direction=vertical]:after:-translate-y-1/2 [&[data-direction=vertical]>div]:rotate-90",
		className
	)}
	{...restProps}
>
	{#if withHandle}
		<div class="bg-border h-6 w-1 rounded-lg z-10 flex shrink-0"></div>
	{/if}
</ResizablePrimitive.PaneResizer>
