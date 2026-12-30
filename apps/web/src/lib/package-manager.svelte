<script lang="ts">
import { onMount } from "svelte";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Card from "@safe/ui/card";
import { Input } from "@safe/ui/input";
import { apiUrl } from "#lib/api/client";
import { L } from "#lib/i18n.svelte";

type ProjectProfile = {
  id: string;
  name: string;
  apiUrl: string;
};

type EntitlementItem = {
  id: string;
  display_name: string;
  mandatory: boolean;
  enabled: boolean;
};

let {
  accessKey,
  onSelectProject,
}: {
  accessKey: string;
  onSelectProject: (url: string) => void;
} = $props();

const STORAGE_KEY = "safe.projects.v1";

let projects = $state<ProjectProfile[]>([
  { id: "default", name: "Primary SOC", apiUrl },
]);
let activeProjectId = $state("default");
let newName = $state("");
let newUrl = $state("");

let checkingUpdate = $state(false);
let updateMessage = $state("");
let modules = $state<EntitlementItem[]>([]);
let loadingModules = $state(false);

async function fetchModules() {
  loadingModules = true;
  try {
    const res = await fetch(`${apiUrl}/api/v1/entitlements`, {
      headers: accessKey ? { Authorization: `Bearer ${accessKey}` } : undefined,
    });
    if (!res.ok) {
      modules = [];
      return;
    }
    const data = (await res.json()) as { modules?: EntitlementItem[] };
    modules = Array.isArray(data.modules) ? data.modules : [];
  } catch {
    modules = [];
  } finally {
    loadingModules = false;
  }
}

onMount(() => {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as ProjectProfile[];
      if (Array.isArray(parsed) && parsed.length > 0) {
        projects = parsed;
      }
    }
  } catch {
    // ignore storage errors
  }
  void fetchModules();
});

function saveProjects(next: ProjectProfile[]) {
  projects = next;
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    // ignore storage errors
  }
}

function addProject() {
  const name = newName.trim();
  const url = newUrl.trim();
  if (!name || !url) return;
  const id = `${Date.now()}`;
  saveProjects([...projects, { id, name, apiUrl: url }]);
  newName = "";
  newUrl = "";
}

function removeProject(id: string) {
  if (projects.length <= 1) return;
  saveProjects(projects.filter((p) => p.id !== id));
}

async function checkUpdates() {
  checkingUpdate = true;
  updateMessage = "";
  try {
    const tauri = (globalThis as { __TAURI_INTERNALS__?: { invoke: <T>(c: string, a?: unknown) => Promise<T> } }).__TAURI_INTERNALS__;
    if (tauri?.invoke) {
      const res = await tauri.invoke<{ available?: boolean; version?: string } | null>(
        "plugin:updater|check",
      );
      updateMessage = res?.available
        ? `Update available: v${res.version}`
        : L("safe_console_up_to_date");
    } else {
      updateMessage = L("safe_console_up_to_date");
    }
  } catch {
    updateMessage = L("safe_console_up_to_date");
  } finally {
    checkingUpdate = false;
  }
}
</script>

<div class="grid gap-3">
  <Card.Root>
    <Card.Content class="flex flex-wrap items-center justify-between gap-3 p-4">
      <div>
        <h2 class="text-sm font-semibold text-foreground">
          {L("safe_console_packages_updates")}
        </h2>
        <p class="mt-0.5 text-xs text-muted-foreground">
          Mulverse Safe Desktop <span class="font-mono">v0.1.1</span>
          {#if updateMessage} · <span class="text-foreground">{updateMessage}</span>{/if}
        </p>
      </div>
      <Button size="sm" variant="outline" disabled={checkingUpdate} onclick={checkUpdates}>
        {checkingUpdate ? L("safe_console_checking_updates") : L("safe_console_check_updates")}
      </Button>
    </Card.Content>
  </Card.Root>

  <Card.Root>
    <Card.Content class="grid gap-3 p-4">
      <div>
        <h3 class="text-sm font-semibold text-foreground">
          {L("safe_console_projects_workspaces")}
        </h3>
        <p class="mt-0.5 text-xs text-muted-foreground">
          {L("safe_console_projects_desc")}
        </p>
      </div>

      <div class="flex flex-wrap gap-2">
        <Input
          bind:value={newName}
          placeholder={L("safe_console_project_name")}
          class="max-w-[180px]"
        />
        <Input
          bind:value={newUrl}
          dir="ltr"
          placeholder="https://soc.client.com"
          class="min-w-[200px] flex-1"
        />
        <Button size="sm" onclick={addProject}>{L("safe_console_add_project")}</Button>
      </div>

      <div class="grid gap-1.5">
        {#each projects as proj (proj.id)}
          <div class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-surface px-3 py-2">
            <div>
              <div class="text-xs font-semibold text-foreground">{proj.name}</div>
              <div class="font-mono text-[11px] text-muted-foreground" dir="ltr">{proj.apiUrl}</div>
            </div>
            <div class="flex items-center gap-1.5">
              {#if activeProjectId === proj.id}
                <Badge variant="secondary">{L("safe_console_active")}</Badge>
              {:else}
                <Button
                  size="xs"
                  variant="outline"
                  onclick={() => {
                    activeProjectId = proj.id;
                    onSelectProject(proj.apiUrl);
                  }}
                >
                  {L("safe_console_switch")}
                </Button>
              {/if}
              {#if projects.length > 1}
                <Button size="xs" variant="ghost" onclick={() => removeProject(proj.id)}>
                  ×
                </Button>
              {/if}
            </div>
          </div>
        {/each}
      </div>
    </Card.Content>
  </Card.Root>

  <Card.Root>
    <Card.Content class="grid gap-3 p-4">
      <div class="flex items-center justify-between gap-2">
        <div>
          <h3 class="text-sm font-semibold text-foreground">
            {L("safe_console_modules_packages")}
          </h3>
          <p class="mt-0.5 text-xs text-muted-foreground">
            {L("safe_console_modules_desc")}
          </p>
        </div>
        <Button size="xs" variant="outline" disabled={loadingModules} onclick={fetchModules}>
          {loadingModules ? "…" : L("safe_console_refresh")}
        </Button>
      </div>

      {#if modules.length === 0}
        <p class="text-xs text-muted-foreground">
          {L("safe_console_connection_unavailable")}
        </p>
      {:else}
        <div class="grid gap-2 sm:grid-cols-2">
          {#each modules as mod (mod.id)}
            <div class="flex items-center justify-between gap-2 rounded-md border border-border bg-surface px-3 py-2">
              <div>
                <div class="text-xs font-semibold text-foreground">{mod.display_name}</div>
                <div class="font-mono text-[11px] text-muted-foreground">{mod.id}</div>
              </div>
              <Badge variant={mod.enabled ? "secondary" : "outline"}>
                {mod.mandatory ? "Core" : mod.enabled ? L("safe_console_active") : "Disabled"}
              </Badge>
            </div>
          {/each}
        </div>
      {/if}
    </Card.Content>
  </Card.Root>
</div>
