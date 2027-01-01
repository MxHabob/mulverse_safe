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
  enrollAgentWithOrgServer,
  fetchAgentBundleInfo,
  getOrgAgentUrl,
  invokeDesktop,
  isDesktopRuntime,
} from "#lib/api/client";
import { safeQueryKeys } from "#lib/core/queries";
import { l, localeState } from "#lib/i18n.svelte";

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
let enforceMode = $state<"enforce" | "simulate">("simulate");
let deviceId = $state(crypto.randomUUID());
let endpointKey = $state(randomHex(32));

const orgAgentUrl = $derived(getOrgAgentUrl() || serverUrl);

const bundleQuery = createQuery(() => ({
  queryKey: safeQueryKeys.agentBundle(accessKey, orgAgentUrl),
  queryFn: () => fetchAgentBundleInfo(accessKey, organizationId),
  enabled: open && (Boolean(accessKey) || Boolean(orgAgentUrl)),
}));

const bundle = $derived(bundleQuery.data ?? null);
const resolvedOrgId = $derived(
  bundle?.organization_id ||
    organizationId ||
    "00000000-0000-0000-0000-000000000000",
);
const normalizedApiUrl = $derived(
  orgAgentUrl.endsWith("/") ? orgAgentUrl : `${orgAgentUrl}/`,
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
  version_anchor_path:
    targetOs === "windows-x86_64"
      ? "C:\\ProgramData\\MulverseSafe\\policy-version.anchor"
      : targetOs === "macos-aarch64"
        ? "/Library/Application Support/MulverseSafe/policy-version.anchor"
        : "/etc/mulverse-safe/policy-version.anchor",
  api_url: normalizedApiUrl,
  management_ip: defaultMgmtIp(orgAgentUrl),
  enforce: enforceMode === "enforce",
  allow_isolation: enforceMode === "enforce",
  detection: {
    malicious_sha256: [],
    malicious_ips: [],
    protected_files:
      targetOs === "windows-x86_64"
        ? ["C:\\Windows\\System32\\drivers\\etc\\hosts"]
        : ["/etc/hosts"],
    confirm_established_peers: false,
  },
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
$downloadUrl = $null
if ($manifest.platforms -and $manifest.platforms.'windows-x86_64' -and $manifest.platforms.'windows-x86_64'.url) {
  $downloadUrl = $manifest.platforms.'windows-x86_64'.url
} elseif ($manifest.artifacts) {
  $asset = $manifest.artifacts | Where-Object { $_.file_name -like "*windows-x86_64.zip" } | Select-Object -First 1
  if ($asset) { $downloadUrl = $asset.download_url }
}
if (-not $downloadUrl) { throw "Windows agent package not found in release manifest." }

$mgmtIp = ([System.Net.Dns]::GetHostAddresses("${apiHost}") | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1).IPAddressToString
if (-not $mgmtIp) { $mgmtIp = "127.0.0.1" }

$zipPath = Join-Path $env:TEMP "mulverse-safe-agent.zip"
Invoke-WebRequest -Uri $downloadUrl -OutFile $zipPath
Expand-Archive -Path $zipPath -DestinationPath $installDir -Force
Remove-Item $zipPath -Force

@'
${configJson}
'@.Replace("__AUTO_MGMT_IP__", $mgmtIp) | Set-Content -Path $cfgPath -Encoding UTF8
icacls $cfgPath /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null

& "$installDir\\safe-agent.exe" --check-config $cfgPath
if (Get-Service -Name "MulverseSafeAgent" -ErrorAction SilentlyContinue) {
  Stop-Service -Name "MulverseSafeAgent" -Force
  sc.exe delete "MulverseSafeAgent" | Out-Null
}
New-Service -Name "MulverseSafeAgent" -BinaryPathName "\`"$installDir\\safe-agent.exe\`" --service \`"$cfgPath\`"" -DisplayName "Mulverse Safe Endpoint Agent" -StartupType Automatic | Out-Null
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
  configJson.replace("__AUTO_MGMT_IP__", defaultMgmtIp(orgAgentUrl)),
);

let preparingBundle = $state(false);
let instructionsOpen = $state(false);
let preparedBundle = $state<{
  path: string;
  version: string;
  targetOs: TargetOs;
} | null>(null);

const ar = $derived(localeState.locale === "ar");

let showAdvanced = $state(false);
let lastEnrolledSignature = $state("");

async function ensureAgentEnrolled(): Promise<boolean> {
  const sig = `${deviceId}:${endpointKey}:${enforceMode}:${resolvedOrgId}`;
  if (lastEnrolledSignature === sig) return true;
  const ok = await enrollAgentWithOrgServer(
    {
      device_id: deviceId,
      endpoint_key: endpointKey,
      enforce: enforceMode === "enforce",
    },
    accessKey,
    resolvedOrgId,
  );
  if (ok) {
    lastEnrolledSignature = sig;
  }
  return ok;
}

async function copyEnrolledText(text: string) {
  if (bundle?.policy_public_key) {
    const enrolled = await ensureAgentEnrolled();
    if (!enrolled) {
      toast.error(
        ar
          ? "تعذر تسجيل الوكيل في خادم بيانات المنظمة."
          : "Failed to enroll agent with the organization data server.",
      );
      return;
    }
  }
  await copyText(text);
}

async function downloadInstaller() {
  if (!bundle?.policy_public_key) {
    toast.error(
      ar
        ? "تعذر الاتصال بخادم بيانات المنظمة للحصول على مفتاح توقيع السياسات."
        : "Unable to fetch policy signing key from the organization data server.",
    );
    return;
  }

  const enrolled = await ensureAgentEnrolled();
  if (!enrolled) {
    toast.error(
      ar
        ? "تعذر تسجيل الوكيل في خادم بيانات المنظمة."
        : "Failed to enroll agent with the organization data server.",
    );
    return;
  }

  const currentTarget = targetOs;
  const isWin = currentTarget === "windows-x86_64";
  const launcherName = isWin ? "run-agent.bat" : "run-agent.sh";
  const launcherScript = isWin
    ? `@echo off\r\nsetlocal\r\ncd /d "%~dp0"\r\nnet session >nul 2>&1\r\nif errorlevel 1 (\r\n  echo Please run this script as Administrator.\r\n  pause\r\n  exit /b 1\r\n)\r\n"%~dp0safe-agent.exe" --check-config "%~dp0agent.json"\r\nif errorlevel 1 (\r\n  echo Agent configuration check failed.\r\n  pause\r\n  exit /b 1\r\n)\r\nsc.exe stop MulverseSafeAgent >nul 2>&1\r\nsc.exe delete MulverseSafeAgent >nul 2>&1\r\nsc.exe create MulverseSafeAgent binPath= "\\"%~dp0safe-agent.exe\\" --service \\"%~dp0agent.json\\"" start= auto DisplayName= "Mulverse Safe Endpoint Agent"\r\nif errorlevel 1 (\r\n  echo Failed to create MulverseSafeAgent service.\r\n  pause\r\n  exit /b 1\r\n)\r\nsc.exe start MulverseSafeAgent\r\nif errorlevel 1 (\r\n  echo Failed to start MulverseSafeAgent service.\r\n  pause\r\n  exit /b 1\r\n)\r\necho Mulverse Safe Agent service installed and started.\r\npause\r\n`
    : `#!/usr/bin/env bash\nset -euo pipefail\nDIR="$(cd "$(dirname "$0")" && pwd)"\nchmod +x "$DIR/safe-agent" 2>/dev/null || true\nif [ "$(id -u)" -eq 0 ]; then\n  chown 0:0 "$DIR/agent.json" 2>/dev/null || true\nfi\nchmod 600 "$DIR/agent.json" 2>/dev/null || true\nexec "$DIR/safe-agent" --service "$DIR/agent.json"\n`;

  if (isDesktopRuntime()) {
    const destDir = await invokeDesktop<string | null>("plugin:dialog|open", {
      options: {
        directory: true,
        multiple: false,
      },
    });
    if (!destDir) return;

    preparingBundle = true;
    const task = invokeDesktop<{
      path?: string;
      version?: string;
      target_os?: string;
    }>("prepare_agent_bundle", {
      destDir,
      manifestUrl,
      targetOs: currentTarget,
      configJson: resolvedConfigJson,
      launcherScript,
      launcherName,
    }).then((res) => {
      if (!res?.path) {
        throw new Error(
          ar ? "تعذر تجهيز حزمة الوكيل." : "Failed to prepare agent bundle.",
        );
      }
      const result = {
        path: res.path,
        version: res.version || "",
        targetOs: currentTarget,
      };
      preparedBundle = result;
      return result;
    });

    toast.promise(task, {
      loading: ar
        ? "جاري تحميل وتجهيز حزمة الوكيل..."
        : "Downloading & preparing agent bundle...",
      success: (res) =>
        ar
          ? `تم تجهيز الوكيل${res.version ? ` v${res.version}` : ""}`
          : `Agent bundle ready${res.version ? ` (v${res.version})` : ""}`,
      successDescription: (res) => res.path,
      successDuration: 12_000,
      successAction: (res) => ({
        label: ar ? "تعليمات" : "Instructions",
        onClick: () => {
          preparedBundle = res;
          instructionsOpen = true;
        },
      }),
      error: (err) => (err instanceof Error ? err.message : String(err)),
      finally: () => {
        preparingBundle = false;
      },
    });
    return;
  }

  const content = isWin ? windowsInstallerScript : unixInstallerScript;
  const filename = isWin
    ? `install-mulverse-safe-agent-${deviceId.slice(0, 8)}.ps1`
    : `install-mulverse-safe-agent-${currentTarget}-${deviceId.slice(0, 8)}.sh`;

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
  <Dialog.Content class="max-w-lg gap-5">
    <Dialog.Header class="pe-8 text-start">
      <div class="flex flex-wrap items-center gap-2">
        <Dialog.Title class="text-base font-semibold">
          {l("safe_agent_deploy_title")}
        </Dialog.Title>
        {#if bundle?.policy_public_key_mqv1}
          <Badge variant="default" class="text-[10px]">MS-PQV1</Badge>
        {/if}
      </div>
      <Dialog.Description class="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
        <span>{ar ? "خادم المنظمة:" : "Org server:"}</span>
        <code dir="ltr" class="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-foreground">
          {normalizedApiUrl}
        </code>
      </Dialog.Description>
    </Dialog.Header>

    <div class="grid gap-4">
      <div class="grid gap-3 sm:grid-cols-2">
        <div class="grid gap-1.5">
          <Label class="text-xs font-medium">{l("safe_agent_target_os")}</Label>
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
          <Label class="text-xs font-medium">{l("safe_agent_mode_label")}</Label>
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

      <div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border/60 bg-muted/30 px-3 py-2 text-xs">
        <span class="text-muted-foreground">
          {enforceMode === "enforce"
            ? ar
              ? "حماية فعالة: عزل تلقائي عند تأكيد التهديد."
              : "Active protection: auto-isolate confirmed threats."
            : ar
              ? "مراقبة آمنة: رصد وتنبيه فقط دون عزل."
              : "Safe monitoring: detect & alert without isolation."}
        </span>
        <span dir="ltr" class="font-mono text-[11px] text-muted-foreground">
          ID: {deviceId.slice(0, 8)}
        </span>
      </div>

      <div class="grid gap-2">
        <Button
          type="button"
          class="w-full"
          disabled={preparingBundle || bundleQuery.isPending}
          onclick={() => void downloadInstaller()}
        >
          <Download size={15} class="me-2" />
          {preparingBundle
            ? l("safe_console_loading")
            : l("safe_agent_download_installer")}
        </Button>

        <div class="flex items-center justify-between gap-2 pt-0.5">
          <button
            type="button"
            class="text-xs text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
            onclick={() => (showAdvanced = !showAdvanced)}
          >
            {showAdvanced
              ? ar
                ? "إخفاء خيارات الطرفية والتهيئة"
                : "Hide CLI & config options"
              : ar
                ? "خيارات متقدمة (أمر التثبيت / agent.json)"
                : "Advanced options (CLI / agent.json)"}
          </button>

          <Button
            type="button"
            variant="ghost"
            size="sm"
            class="h-7 px-2 text-xs"
            disabled={!bundle?.policy_public_key}
            onclick={() => void copyEnrolledText(configJson)}
          >
            {l("safe_agent_copy_config")}
          </Button>
        </div>
      </div>

      {#if showAdvanced}
        <div class="grid gap-2 rounded-lg border border-border/60 bg-muted/20 p-3">
          <Label class="text-xs text-muted-foreground">{l("safe_agent_one_liner")}</Label>
          <div class="flex items-center gap-2">
            <Input
              dir="ltr"
              readonly
              value={oneLinerCommand}
              class="h-8 font-mono text-xs"
            />
            <Button
              type="button"
              variant="outline"
              size="sm"
              class="h-8 shrink-0"
              disabled={!bundle?.policy_public_key}
              onclick={() => void copyEnrolledText(oneLinerCommand)}
            >
              {l("safe_console_copy")}
            </Button>
          </div>
        </div>
      {/if}
    </div>
  </Dialog.Content>
</Dialog.Root>

<Dialog.Root bind:open={instructionsOpen}>
  <Dialog.Content class="max-w-lg gap-4">
    {#if preparedBundle}
      {@const isWin = preparedBundle.targetOs === "windows-x86_64"}
      {@const isMac = preparedBundle.targetOs === "macos-aarch64"}
      {@const runCmd = isWin
        ? `cd "${preparedBundle.path}"\r\n.\\run-agent.bat`
        : `cd "${preparedBundle.path}" && sudo ./run-agent.sh`}
      <Dialog.Header class="pe-8 text-start">
        <div class="flex flex-wrap items-center gap-2">
          <Dialog.Title>
            {ar ? "تعليمات تشغيل الوكيل" : "Agent Run Instructions"}
          </Dialog.Title>
          <Badge variant="outline">
            {isWin
              ? "Windows (x86_64)"
              : isMac
                ? "macOS (Apple Silicon)"
                : "Linux (x86_64)"}
          </Badge>
          {#if preparedBundle.version}
            <Badge variant="default">v{preparedBundle.version}</Badge>
          {/if}
        </div>
        <Dialog.Description dir="ltr" class="truncate font-mono text-xs">
          {preparedBundle.path}
        </Dialog.Description>
      </Dialog.Header>

      <div class="grid gap-3 py-1 text-xs">
        <ol class="grid gap-2 text-muted-foreground">
          <li>
            1. {ar
              ? "انقل مجلد الحزمة إلى الجهاز المستهدف أو شغّله مباشرة من المسار المحفوظ."
              : "Copy the bundle folder to the target machine or run it directly from the saved path."}
          </li>
          <li>
            2. {isWin
              ? ar
                ? "انقر بالزر الأيمن على run-agent.bat واختر التشغيل كمسؤول (Run as administrator)."
                : "Right-click run-agent.bat and choose Run as administrator."
              : isMac
                ? ar
                  ? "افتح الطرفية داخل المجلد ونفّذ الأمر التالي بصلاحيات المدير:"
                  : "Open Terminal in the folder and run with administrator privileges:"
                : ar
                  ? "افتح الطرفية داخل المجلد ونفّذ الأمر التالي لتشغيل الوكيل:"
                  : "Open a terminal in the folder and run the following command:"}
          </li>
        </ol>

        <div class="flex items-center gap-2">
          <Input dir="ltr" readonly value={runCmd} class="font-mono text-xs" />
          <Button
            type="button"
            variant="outline"
            size="sm"
            onclick={() => copyText(runCmd)}
          >
            {l("safe_console_copy")}
          </Button>
        </div>

        <p class="text-[11px] text-muted-foreground">
          {ar
            ? "ملف الإعداد agent.json مهيأ مسبقاً ومربوط بالمؤسسة دون الحاجة لأي تعديل."
            : "agent.json is pre-configured for your organization with no manual editing required."}
        </p>

        <div class="flex justify-end pt-1">
          <Button type="button" size="sm" onclick={() => (instructionsOpen = false)}>
            {l("safe_console_close")}
          </Button>
        </div>
      </div>
    {/if}
  </Dialog.Content>
</Dialog.Root>
