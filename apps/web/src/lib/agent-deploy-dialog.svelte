<script lang="ts">
import { createQuery } from "@tanstack/svelte-query";
import { Download } from "@safe/icons/svelte";
import { toast } from "@safe/ui";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Dialog from "@safe/ui/dialog";
import { Input } from "@safe/ui/input";
import { Label } from "@safe/ui/label";
import * as Select from "@safe/ui/select";
import {
  fetchAgentBundleInfo,
  invokeDesktop,
  isDesktopRuntime,
} from "#lib/api/client";
import { l } from "#lib/i18n.svelte";

type TargetOs = "linux-x86_64" | "windows-x86_64" | "macos-aarch64";

let {
  open = $bindable(false),
  accessKey,
  organizationId = "",
  serverUrl,
}: {
  open: boolean;
  accessKey: string;
  organizationId?: string;
  serverUrl: string;
} = $props();

function randomHex(bytesLen: number): string {
  const bytes = new Uint8Array(bytesLen);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function defaultMgmtIp(urlStr: string): string {
  try {
    const host = new URL(urlStr).hostname;
    if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return host;
  } catch {
    // ignore
  }
  return "__AUTO_MGMT_IP__";
}

let targetOs = $state<TargetOs>("linux-x86_64");
let enforceMode = $state<"enforce" | "simulate">("enforce");
let deviceId = $state(crypto.randomUUID());
let endpointKey = $state(randomHex(32));

const bundleQuery = createQuery(() => ({
  queryKey: ["agent-bundle-info", accessKey, serverUrl] as const,
  queryFn: () => fetchAgentBundleInfo(accessKey),
  enabled: open && Boolean(accessKey),
}));

const bundle = $derived(bundleQuery.data ?? null);
const resolvedOrgId = $derived(
  bundle?.organization_id ||
    organizationId ||
    "00000000-0000-0000-0000-000000000000",
);
const normalizedApiUrl = $derived(
  serverUrl.endsWith("/") ? serverUrl : `${serverUrl}/`,
);
const apiHost = $derived.by(() => {
  try {
    return new URL(normalizedApiUrl).hostname;
  } catch {
    return "127.0.0.1";
  }
});

const agentConfig = $derived({
  organization_id: resolvedOrgId,
  device_id: deviceId,
  endpoint_key: endpointKey,
  policy_public_key: bundle?.policy_public_key || "",
  ...(bundle?.policy_public_key_mqv1
    ? { policy_public_key_mqv1: bundle.policy_public_key_mqv1 }
    : {}),
  minimum_policy_version: bundle?.minimum_policy_version ?? 1,
  api_url: normalizedApiUrl,
  management_ip: defaultMgmtIp(serverUrl),
  enforce: enforceMode === "enforce",
});

const configJson = $derived(JSON.stringify(agentConfig, null, 2));
const manifestUrl = $derived(
  (
    bundle?.release_manifest_url ||
    "https://updates.mulverse.com/safe/releases/latest-agent.json"
  ).replace(
    "https://updates.mulverse.com/mulverse-safe/",
    "https://updates.mulverse.com/safe/",
  ),
);

const unixInstallerScript = $derived.by(() => {
  const isMac = targetOs === "macos-aarch64";
  const assetPattern = isMac ? "macos-aarch64.tar.gz" : "linux-x86_64.tar.gz";
  const binDir = "/usr/local/bin";
  const cfgDir = isMac
    ? "/Library/Application Support/MulverseSafe"
    : "/etc/mulverse-safe";
  const cfgPath = `${cfgDir}/agent.json`;

  const serviceSetup = isMac
    ? `cat <<'PLIST' > /Library/LaunchDaemons/com.mulverse.safe.agent.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.mulverse.safe.agent</string>
  <key>ProgramArguments</key><array><string>${binDir}/safe-agent</string><string>--service</string><string>${cfgPath}</string></array>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
</dict></plist>
PLIST
launchctl unload /Library/LaunchDaemons/com.mulverse.safe.agent.plist 2>/dev/null || true
launchctl load -w /Library/LaunchDaemons/com.mulverse.safe.agent.plist`
    : `cat <<'UNIT' > /etc/systemd/system/mulverse-safe-agent.service
[Unit]
Description=Mulverse Safe Endpoint Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${binDir}/safe-agent --service ${cfgPath}
Restart=always
RestartSec=5
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now mulverse-safe-agent`;

  return `#!/usr/bin/env bash
set -euo pipefail

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

MANIFEST_JSON="$(curl -fsSL "${manifestUrl}")"
AGENT_URL="$(printf '%s' "$MANIFEST_JSON" | grep -oE 'https://[^"]+${assetPattern}' | head -n 1)"
if [[ -z "$AGENT_URL" ]]; then
  echo "Unable to resolve ${assetPattern} download URL from manifest." >&2
  exit 1
fi

MGMT_IP="$(getent ahostsv4 "${apiHost}" 2>/dev/null | awk 'NR==1{print $1}' || true)"
if [[ -z "$MGMT_IP" ]]; then MGMT_IP="127.0.0.1"; fi

curl -fsSL "$AGENT_URL" -o "$TMP_DIR/agent.tar.gz"
tar -xzf "$TMP_DIR/agent.tar.gz" -C "$TMP_DIR"
install -m 0755 "$TMP_DIR/safe-agent" "${binDir}/safe-agent"

mkdir -p "${cfgDir}"
chmod 0700 "${cfgDir}"
cat <<'JSON' | sed "s/__AUTO_MGMT_IP__/$MGMT_IP/g" > "${cfgPath}"
${configJson}
JSON
chmod 0600 "${cfgPath}"

"${binDir}/safe-agent" --check-config "${cfgPath}"
${serviceSetup}
echo "Mulverse Safe Agent installed and running."
`;
});

const windowsInstallerScript = $derived.by(() => {
  return `$ErrorActionPreference = 'Stop'
$installDir = "$env:ProgramFiles\\MulverseSafe"
$cfgDir = "$env:ProgramData\\MulverseSafe"
$cfgPath = "$cfgDir\\agent.json"
New-Item -ItemType Directory -Force -Path $installDir, $cfgDir | Out-Null

$manifest = Invoke-RestMethod -Uri "${manifestUrl}"
$asset = $manifest.artifacts | Where-Object { $_.file_name -like "*windows-x86_64.zip" } | Select-Object -First 1
if (-not $asset) { throw "Windows agent package not found in release manifest." }

$mgmtIp = ([System.Net.Dns]::GetHostAddresses("${apiHost}") | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1).IPAddressToString
if (-not $mgmtIp) { $mgmtIp = "127.0.0.1" }

$zipPath = Join-Path $env:TEMP "mulverse-safe-agent.zip"
Invoke-WebRequest -Uri $asset.download_url -OutFile $zipPath
Expand-Archive -Path $zipPath -DestinationPath $installDir -Force
Remove-Item $zipPath -Force

@'
${configJson}
'@.Replace("__AUTO_MGMT_IP__", $mgmtIp) | Set-Content -Path $cfgPath -Encoding UTF8

& "$installDir\\safe-agent.exe" --check-config $cfgPath
if (Get-Service -Name "MulverseSafeAgent" -ErrorAction SilentlyContinue) {
  Stop-Service -Name "MulverseSafeAgent" -Force
  sc.exe delete "MulverseSafeAgent" | Out-Null
}
New-Service -Name "MulverseSafeAgent" -BinaryPathName "\`"$installDir\\safe-agent.exe\`" --service" -DisplayName "Mulverse Safe Endpoint Agent" -StartupType Automatic | Out-Null
Start-Service -Name "MulverseSafeAgent"
Write-Host "Mulverse Safe Agent installed and running."
`;
});

const oneLinerCommand = $derived.by(() => {
  if (targetOs === "windows-x86_64") {
    const b64 = btoa(unescape(encodeURIComponent(windowsInstallerScript)));
    return `powershell -NoProfile -ExecutionPolicy Bypass -Command "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64}')) | iex"`;
  }
  const b64 = btoa(unescape(encodeURIComponent(unixInstallerScript)));
  return `printf '%s' '${b64}' | base64 -d | sudo bash`;
});

async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text);
    toast.success(l("safe_console_copied"));
  } catch (err) {
    toast.error(err instanceof Error ? err.message : String(err));
  }
}

const resolvedConfigJson = $derived(
  configJson.replace("__AUTO_MGMT_IP__", defaultMgmtIp(serverUrl)),
);

let preparingBundle = $state(false);

async function downloadInstaller() {
  const isWin = targetOs === "windows-x86_64";
  const launcherName = isWin ? "run-agent.bat" : "run-agent.sh";
  const launcherScript = isWin
    ? `@echo off\r\ncd /d "%~dp0"\r\n"%~dp0safe-agent.exe" --service "%~dp0agent.json"\r\npause\r\n`
    : `#!/usr/bin/env bash\nset -euo pipefail\nDIR="$(cd "$(dirname "$0")" && pwd)"\nchmod +x "$DIR/safe-agent" 2>/dev/null || true\nexec "$DIR/safe-agent" --service "$DIR/agent.json"\n`;

  if (isDesktopRuntime()) {
    preparingBundle = true;
    try {
      const destDir = await invokeDesktop<string | null>("plugin:dialog|open", {
        options: {
          directory: true,
          multiple: false,
        },
      });
      if (!destDir) return;
      const outPath = await invokeDesktop<string>("prepare_agent_bundle", {
        destDir,
        manifestUrl,
        targetOs,
        configJson: resolvedConfigJson,
        launcherScript,
        launcherName,
      });
      if (outPath) {
        toast.success(outPath);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      preparingBundle = false;
    }
    return;
  }

  const content = isWin ? windowsInstallerScript : unixInstallerScript;
  const filename = isWin
    ? `install-mulverse-safe-agent-${deviceId.slice(0, 8)}.ps1`
    : `install-mulverse-safe-agent-${targetOs}-${deviceId.slice(0, 8)}.sh`;

  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
</script>

<Dialog.Root bind:open>
  <Dialog.Content class="max-w-lg">
    <Dialog.Header>
      <div class="flex flex-wrap items-center justify-between gap-2">
        <Dialog.Title>{l("safe_agent_deploy_title")}</Dialog.Title>
        {#if bundle?.policy_public_key_mqv1}
          <Badge variant="default">MS-PQV1</Badge>
        {/if}
      </div>
      <Dialog.Description class="sr-only">
        {l("safe_agent_deploy_title")}
      </Dialog.Description>
    </Dialog.Header>

    <div class="grid gap-4 py-1">
      <div class="grid gap-3 sm:grid-cols-2">
        <div class="grid gap-1.5">
          <Label class="text-xs">{l("safe_agent_target_os")}</Label>
          <Select.Root
            type="single"
            value={targetOs}
            onValueChange={(v) => {
              if (v === "linux-x86_64" || v === "windows-x86_64" || v === "macos-aarch64") {
                targetOs = v;
              }
            }}
          >
            <Select.Trigger class="w-full">
              <span>
                {targetOs === "linux-x86_64"
                  ? "Linux (x86_64)"
                  : targetOs === "windows-x86_64"
                    ? "Windows (x86_64)"
                    : "macOS (Apple Silicon)"}
              </span>
            </Select.Trigger>
            <Select.Content>
              <Select.Item value="linux-x86_64">Linux (x86_64)</Select.Item>
              <Select.Item value="windows-x86_64">Windows (x86_64)</Select.Item>
              <Select.Item value="macos-aarch64">macOS (Apple Silicon)</Select.Item>
            </Select.Content>
          </Select.Root>
        </div>

        <div class="grid gap-1.5">
          <Label class="text-xs">{l("safe_agent_mode_label")}</Label>
          <Select.Root
            type="single"
            value={enforceMode}
            onValueChange={(v) => {
              if (v === "enforce" || v === "simulate") enforceMode = v;
            }}
          >
            <Select.Trigger class="w-full">
              <span>
                {enforceMode === "enforce"
                  ? l("safe_agent_mode_enforce")
                  : l("safe_agent_mode_simulate")}
              </span>
            </Select.Trigger>
            <Select.Content>
              <Select.Item value="enforce">{l("safe_agent_mode_enforce")}</Select.Item>
              <Select.Item value="simulate">{l("safe_agent_mode_simulate")}</Select.Item>
            </Select.Content>
          </Select.Root>
        </div>
      </div>

      <div class="grid gap-1.5">
        <Label class="text-xs">{l("safe_agent_one_liner")}</Label>
        <div class="flex items-center gap-2">
          <Input
            dir="ltr"
            readonly
            value={oneLinerCommand}
            class="font-mono text-xs"
          />
          <Button type="button" variant="outline" size="sm" onclick={() => copyText(oneLinerCommand)}>
            {l("safe_console_copy")}
          </Button>
        </div>
      </div>

      <div class="flex items-center justify-end gap-2 pt-1">
        <Button type="button" variant="outline" size="sm" onclick={() => copyText(configJson)}>
          {l("safe_agent_copy_config")}
        </Button>
        <Button
          type="button"
          size="sm"
          disabled={preparingBundle}
          onclick={() => void downloadInstaller()}
        >
          <Download size={14} class="me-1.5" />
          {preparingBundle
            ? l("safe_console_loading")
            : l("safe_agent_download_installer")}
        </Button>
      </div>
    </div>
  </Dialog.Content>
</Dialog.Root>
