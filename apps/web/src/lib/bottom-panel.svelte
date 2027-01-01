<script lang="ts">
import { onMount } from "svelte";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { Plus, Trash, XMark } from "@safe/icons/svelte";
import { Button } from "@safe/ui/button";
import * as Resizable from "@safe/ui/resizable";
import { l } from "#lib/i18n.svelte";

type PanelTab = "problems" | "output" | "terminal" | "ports";

type PtySession = {
  id: number;
  name: string;
  term: Terminal;
  fit: FitAddon;
  unlisten?: () => void;
};

type TauriGlobal = {
  __TAURI_INTERNALS__?: {
    invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
  };
};

let {
  open = $bindable(false),
  activeTab = $bindable<PanelTab>("terminal"),
  problems,
  logs,
}: {
  open: boolean;
  activeTab: PanelTab;
  problems: Array<{ title: string; severity: string; source: string }>;
  logs: string[];
} = $props();

let sessions = $state<PtySession[]>([]);
let activeSessionId = $state<number | null>(null);
let ports = $state<string[]>([]);
let loadingPorts = $state(false);
let terminalHostEl = $state<HTMLDivElement>();

async function invokeTauri<T>(
  cmd: string,
  args?: Record<string, unknown>,
): Promise<T | null> {
  const tauri = (globalThis as unknown as TauriGlobal).__TAURI_INTERNALS__;
  if (!tauri?.invoke) return null;
  return await tauri.invoke<T>(cmd, args);
}

async function refreshPorts() {
  loadingPorts = true;
  try {
    const res = await invokeTauri<string[]>("list_local_listeners");
    ports = res ?? [];
  } catch {
    ports = [];
  } finally {
    loadingPorts = false;
  }
}

function getTermTheme() {
  const isDark =
    typeof document !== "undefined" &&
    document.documentElement.classList.contains("dark");
  const accent =
    typeof document !== "undefined"
      ? getComputedStyle(document.documentElement)
          .getPropertyValue("--brand-accent")
          .trim()
      : "";
  return isDark
    ? {
        background: "#0a0a0a",
        foreground: "#fafafa",
        cursor: accent || "#ef5350",
        selectionBackground: "#27272a",
      }
    : {
        background: "#ffffff",
        foreground: "#18181b",
        cursor: accent || "#d32f2f",
        selectionBackground: "#e4e4e7",
      };
}

function mountActiveTerminal() {
  if (!terminalHostEl) return;
  const active = sessions.find((s) => s.id === activeSessionId);
  if (!active) return;
  terminalHostEl.innerHTML = "";
  active.term.options.theme = getTermTheme();
  active.term.open(terminalHostEl);
  active.fit.fit();
  active.term.focus();
  void invokeTauri("pty_resize", {
    id: active.id,
    rows: active.term.rows,
    cols: active.term.cols,
  });
}

async function createSession() {
  const term = new Terminal({
    cursorBlink: true,
    fontSize: 12.5,
    fontFamily: '"JetBrains Mono", "IBM Plex Mono", ui-monospace, monospace',
    theme: getTermTheme(),
  });
  const fit = new FitAddon();
  term.loadAddon(fit);

  const ptyId = await invokeTauri<number>("pty_spawn", { rows: 24, cols: 80 });
  if (ptyId === null) {
    term.writeln(
      "\x1b[33mMulverse Safe PTY requires the Desktop (Tauri) runtime.\x1b[0m",
    );
    const localId = -Date.now();
    sessions = [...sessions, { id: localId, name: "bash", term, fit }];
    activeSessionId = localId;
    return;
  }

  const { listen } = await import("@tauri-apps/api/event");
  const unlisten = await listen<{ id: number; data: string }>(
    "pty-output",
    (event) => {
      if (event.payload.id === ptyId) {
        term.write(event.payload.data);
      }
    },
  );

  term.onData((data) => {
    void invokeTauri("pty_write", { id: ptyId, data });
  });

  const name = sessions.length === 0 ? "bash" : `bash-${sessions.length + 1}`;
  sessions = [...sessions, { id: ptyId, name, term, fit, unlisten }];
  activeSessionId = ptyId;
}

function closeSession(id: number) {
  const target = sessions.find((s) => s.id === id);
  if (target) {
    target.unlisten?.();
    target.term.dispose();
    if (id > 0) void invokeTauri("pty_close", { id });
  }
  const remaining = sessions.filter((s) => s.id !== id);
  sessions = remaining;
  if (activeSessionId === id) {
    activeSessionId = remaining[0]?.id ?? null;
  }
  if (remaining.length === 0 && open && activeTab === "terminal") {
    void createSession();
  }
}

function clearActiveSession() {
  const active = sessions.find((s) => s.id === activeSessionId);
  active?.term.clear();
}

$effect(() => {
  if (open && activeTab === "ports") {
    void refreshPorts();
  }
});

$effect(() => {
  if (open && activeTab === "terminal" && sessions.length === 0) {
    void createSession();
  }
});

$effect(() => {
  if (
    open &&
    activeTab === "terminal" &&
    activeSessionId !== null &&
    terminalHostEl
  ) {
    mountActiveTerminal();
  }
});

onMount(() => {
  if (!terminalHostEl) return;
  const ro = new ResizeObserver(() => {
    const active = sessions.find((s) => s.id === activeSessionId);
    if (!active || !open || activeTab !== "terminal") return;
    active.fit.fit();
    if (active.id > 0) {
      void invokeTauri("pty_resize", {
        id: active.id,
        rows: active.term.rows,
        cols: active.term.cols,
      });
    }
  });
  ro.observe(terminalHostEl);
  return () => {
    ro.disconnect();
    for (const s of sessions) {
      s.unlisten?.();
      s.term.dispose();
      if (s.id > 0) void invokeTauri("pty_close", { id: s.id });
    }
  };
});
</script>

<section
  aria-label={l("safe_console_terminal_and_diagnostics_panel")}
  class="flex h-full w-full flex-col bg-background text-xs"
>
  <div class="flex h-9 shrink-0 items-center justify-between border-b border-border bg-card px-3">
    <div class="flex items-center gap-4">
      {#each [
        { id: "problems", label: l("safe_console_problems"), count: problems.length },
        { id: "output", label: l("safe_console_output"), count: 0 },
        { id: "terminal", label: l("safe_console_terminal"), count: 0 },
        { id: "ports", label: l("safe_console_ports"), count: ports.length },
      ] as tab}
        <button
          type="button"
          onclick={() => (activeTab = tab.id as PanelTab)}
          class={[
            "relative flex h-9 items-center gap-1.5 text-[11.5px] font-medium uppercase tracking-wide transition-colors",
            activeTab === tab.id
              ? "text-foreground"
              : "text-muted-foreground hover:text-foreground",
          ]}
        >
          <span>{tab.label}</span>
          {#if tab.count > 0}
            <span class="rounded bg-muted px-1.5 py-0.5 text-[10px] font-semibold">
              {tab.count}
            </span>
          {/if}
          {#if activeTab === tab.id}
            <span class="absolute inset-x-0 bottom-0 h-0.5 bg-brand-accent"></span>
          {/if}
        </button>
      {/each}
    </div>

    <div class="flex items-center gap-1">
      {#if activeTab === "terminal"}
        <Button
          variant="ghost"
          size="icon-xs"
          title={l("safe_console_new_terminal")}
          onclick={() => void createSession()}
        >
          <Plus size={14} />
        </Button>
        <Button
          variant="ghost"
          size="icon-xs"
          title={l("safe_console_clear")}
          onclick={clearActiveSession}
        >
          <Trash size={14} />
        </Button>
      {/if}
      <Button
        variant="ghost"
        size="icon-xs"
        title={l("safe_console_close")}
        onclick={() => (open = false)}
      >
        <XMark size={14} />
      </Button>
    </div>
  </div>

  <div class="flex min-h-0 flex-1 overflow-hidden">
    <div class={activeTab === "terminal" ? "h-full w-full" : "hidden"}>
      <Resizable.PaneGroup direction="horizontal" class="h-full w-full">
        <Resizable.Pane defaultSize={84} minSize={50}>
          <div
            bind:this={terminalHostEl}
            dir="ltr"
            class="h-full w-full overflow-hidden p-1.5"
          ></div>
        </Resizable.Pane>
        <Resizable.Handle withHandle class="hidden sm:flex" />
        <Resizable.Pane defaultSize={16} minSize={10} maxSize={35} collapsible collapsedSize={0} class="hidden sm:block">
          <div class="flex h-full w-full flex-col gap-0.5 bg-card p-1.5" dir="ltr">
            {#each sessions as s (s.id)}
              <div
                class={[
                  "flex items-center justify-between rounded px-2 py-1 text-[11px]",
                  s.id === activeSessionId
                    ? "bg-muted font-semibold text-foreground"
                    : "text-muted-foreground hover:bg-muted/60",
                ]}
              >
                <button
                  type="button"
                  class="flex-1 truncate text-start font-mono"
                  onclick={() => (activeSessionId = s.id)}
                >
                  &gt;_ {s.name}
                </button>
                <button
                  type="button"
                  class="ms-1 text-muted-foreground hover:text-destructive"
                  aria-label="Close session"
                  onclick={() => closeSession(s.id)}
                >
                  ×
                </button>
              </div>
            {/each}
          </div>
        </Resizable.Pane>
      </Resizable.PaneGroup>
    </div>

    {#if activeTab === "problems"}
      <div class="flex-1 overflow-y-auto p-3">
        {#if problems.length === 0}
          <p class="text-muted-foreground">
            {l("safe_console_no_active_security_problems_detected")}
          </p>
        {:else}
          <div class="grid gap-1.5">
            {#each problems as item}
              <div class="flex items-center justify-between rounded border border-border bg-card px-3 py-1.5">
                <span class="font-medium text-foreground">{item.title}</span>
                <span class="font-mono text-[11px] text-brand-text">{item.severity} · {item.source}</span>
              </div>
            {/each}
          </div>
        {/if}
      </div>
    {:else if activeTab === "output"}
      <pre class="m-0 flex-1 overflow-y-auto p-3 font-mono text-[11px] text-muted-foreground" dir="ltr">{logs.length ? logs.join("\n") : "[safe-soc] Waiting for telemetry events..."}</pre>
    {:else if activeTab === "ports"}
      <div class="flex flex-1 flex-col gap-2 overflow-y-auto p-3" dir="ltr">
        <div class="flex items-center justify-between">
          <span class="font-semibold text-foreground">Local Listening Sockets</span>
          <Button size="xs" variant="outline" disabled={loadingPorts} onclick={refreshPorts}>
            {loadingPorts ? "Refreshing..." : "Refresh"}
          </Button>
        </div>
        <pre class="m-0 flex-1 overflow-y-auto rounded border border-border bg-card p-2.5 font-mono text-[11px] text-muted-foreground">{ports.length ? ports.join("\n") : "No local socket data (available inside Desktop app)."}</pre>
      </div>
    {/if}
  </div>
</section>
