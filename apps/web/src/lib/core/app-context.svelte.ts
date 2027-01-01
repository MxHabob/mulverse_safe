import { getContext, setContext } from "svelte";
import type { SecurityIncident, ThreatSeverity } from "@safe/sdk";
import {
  api,
  fetchLicenseSummary,
  getServerUrl,
  getSessionOrganizationId,
  getSessionRole,
  getSessionUserName,
  initEmbeddedOrgDataPlane,
  isJwtExpiringSoon,
  readStorage,
  registerAuthHooks,
  removeStorage,
  setServerUrl,
  subscribeSocStream,
  switchUserOrganization,
  writeStorage,
  type AuthSession,
  type LicenseSummary,
} from "#lib/api/client";
import { queryClient } from "#lib/core/query-client";
import { safeQueries, safeQueryKeys } from "#lib/core/queries";
import { l } from "#lib/i18n.svelte";
import {
  dailyCounts,
  loadSnapshot,
  startOfDay,
  type Section,
  type Snapshot,
} from "#lib/monitoring";

export const APP_CONTEXT = Symbol("safe-app");

const STORAGE_KEYS = {
  onboarded: "safe.onboarded",
  connectionMode: "safe.connection_mode",
  accessToken: "safe.access_token",
  refreshToken: "safe.refresh_token",
  userName: "safe.user_name",
  userRole: "safe.user_role",
  orgId: "safe.org_id",
  orgName: "safe.org_name",
  period: "safe.period",
  compact: "safe.sidebar_compact",
  theme: "safe.theme",
  teamMode: "safe.team_mode",
} as const;

export type TeamMode = "red" | "blue";

export const SECTION_CAPABILITIES: Partial<Record<Section, string>> = {
  alerts: "network_zeek",
  sessions: "packet_capture",
  policies: "core",
  compliance: "core",
};

export type ConnectionMode = "api" | "local";

export function createAppContext() {
  let booting = $state(true);
  let onboarded = $state(false);
  let connectionMode = $state<ConnectionMode>("api");
  let accessKey = $state("");
  let refreshToken = $state("");
  let userName = $state("");
  let userRole = $state("");
  let organizationId = $state("");
  let organizationName = $state("");
  let serverUrl = $state(getServerUrl());
  let license = $state<LicenseSummary | null>(null);
  let entitlements = $state<string[]>([]);
  let period = $state(7);
  let compact = $state(false);
  let themeMode = $state(readStorage(STORAGE_KEYS.theme) || "system");
  let teamMode = $state<TeamMode>(
    readStorage(STORAGE_KEYS.teamMode) === "blue" ? "blue" : "red",
  );
  let systemDark = $state(false);
  let filterLevel = $state<ThreatSeverity | "">("");
  let filterStatus = $state<"open" | "contained" | "">("");

  let snapshot = $state<Snapshot>();
  let now = $state(new Date());
  let loading = $state(false);
  let failed = $state(false);
  let truncated = $state(false);
  let request: AbortController | undefined;
  let initialization: Promise<void> | undefined;
  let refreshPromise: Promise<boolean> | undefined;

  const dark = $derived(
    themeMode === "system" ? systemDark : themeMode === "dark",
  );

  const dates = $derived(
    Array.from({ length: period * 2 }, (_, i) =>
      startOfDay(now, i - period * 2 + 1),
    ),
  );
  const start = $derived(dates[period].getTime());
  const within = (value: string) =>
    Date.parse(value) >= start && Date.parse(value) <= now.getTime();

  const recent = $derived.by(() => {
    if (!snapshot) return undefined;
    return {
      incidents: snapshot.incidents
        .filter((row) => within(row.created_at))
        .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)),
      alerts: snapshot.alerts.filter((row) => within(row.detected_at)),
      devices: snapshot.devices.filter((row) => within(row.last_seen_at)),
      sessions: snapshot.sessions.filter((row) => within(row.started_at)),
    };
  });

  const series = $derived.by(() => {
    if (!snapshot) return undefined;
    const incidents = snapshot.incidents;
    return [
      dailyCounts(
        dates,
        snapshot.devices.map((row) => row.last_seen_at),
      ),
      dailyCounts(
        dates,
        snapshot.alerts.map((row) => row.detected_at),
      ),
      dailyCounts(
        dates,
        incidents
          .filter(
            (row) => row.status === "open" || row.status === "investigating",
          )
          .map((row) => row.created_at),
      ),
      dailyCounts(
        dates,
        incidents
          .filter((row) => row.status === "contained")
          .map((row) => row.created_at),
      ),
    ];
  });

  const severity = $derived.by(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const incident of recent?.incidents ?? []) counts[incident.severity]++;
    return counts;
  });

  const severityLabels = $derived({
    critical: l("safe_console_critical"),
    high: l("safe_console_high"),
    medium: l("safe_console_medium"),
    low: l("safe_console_low"),
  });

  function persistSession(session: {
    accessKey?: string;
    refreshToken?: string;
    userName?: string;
    userRole?: string;
    organizationId?: string;
    organizationName?: string;
  }) {
    if (session.accessKey !== undefined) {
      accessKey = session.accessKey;
      writeStorage(STORAGE_KEYS.accessToken, session.accessKey);
    }
    if (session.refreshToken !== undefined) {
      refreshToken = session.refreshToken;
      writeStorage(STORAGE_KEYS.refreshToken, session.refreshToken);
    }
    if (session.userName !== undefined) {
      userName = session.userName;
      writeStorage(STORAGE_KEYS.userName, session.userName);
    }
    if (session.userRole !== undefined) {
      userRole = session.userRole;
      writeStorage(STORAGE_KEYS.userRole, session.userRole);
    }
    if (session.organizationId !== undefined) {
      organizationId = session.organizationId;
      writeStorage(STORAGE_KEYS.orgId, session.organizationId);
    }
    if (session.organizationName !== undefined) {
      organizationName = session.organizationName;
      writeStorage(STORAGE_KEYS.orgName, session.organizationName);
    }
  }

  async function refreshEntitlements() {
    if (!accessKey) {
      entitlements = [];
      return;
    }
    try {
      const res = await api.getEntitlements({
        headers: { Authorization: `Bearer ${accessKey}` },
      });
      const data = res.data as
        | {
            enabled_modules?: string[];
            modules?: Array<{ id: string; enabled?: boolean }>;
          }
        | undefined;
      if (Array.isArray(data?.enabled_modules)) {
        entitlements = data.enabled_modules;
      } else if (Array.isArray(data?.modules)) {
        entitlements = data.modules
          .filter((m) => m.enabled !== false)
          .map((m) => m.id);
      }
    } catch {
      // keep existing entitlements on transient error
    }
  }

  async function refreshAccessToken(): Promise<boolean> {
    if (!refreshToken) return false;
    if (refreshPromise) return refreshPromise;
    refreshPromise = (async () => {
      try {
        const res = await fetch(`${getServerUrl()}/api/v1/auth/refresh`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ refresh_token: refreshToken }),
        });
        if (res.status === 401) {
          signOut({ revokeServer: false });
          return false;
        }
        if (!res.ok) {
          return false;
        }
        const next = (await res.json()) as AuthSession | undefined;
        if (next?.access_token) {
          persistSession({
            accessKey: next.access_token,
            refreshToken: next.refresh_token ?? refreshToken,
            userName: getSessionUserName(next) || userName,
            userRole: getSessionRole(next) || userRole,
            organizationId: getSessionOrganizationId(next) || organizationId,
            organizationName: next.organization?.name ?? organizationName,
          });
          await refreshEntitlements();
          return true;
        }
      } catch {
        // Keep current session on transient network/server errors
      }
      return false;
    })().finally(() => {
      refreshPromise = undefined;
    });
    return refreshPromise;
  }

  async function ensureFreshSession(): Promise<boolean> {
    if (connectionMode !== "api") return true;
    if (accessKey && !isJwtExpiringSoon(accessKey, 60)) return true;
    return await refreshAccessToken();
  }

  async function hydrateSession() {
    if (!accessKey && !refreshToken) return;
    if (accessKey && !isJwtExpiringSoon(accessKey, 30)) {
      try {
        const res = await fetch(`${getServerUrl()}/api/v1/auth/me`, {
          headers: { Authorization: `Bearer ${accessKey}` },
          cache: "no-store",
        });
        if (res.ok) {
          const me = (await res.json()) as {
            organization_id?: string;
            role?: string;
            display_name?: string;
            name?: string;
            email?: string;
          };
          const resolvedName = me.display_name || me.name || me.email;
          persistSession({
            userName: resolvedName || userName,
            userRole: me.role || userRole,
            organizationId: me.organization_id || organizationId,
          });
          await refreshEntitlements();
          return;
        }
        if (res.status !== 401) {
          // Transient server error: keep valid local accessKey without forcing logout
          return;
        }
      } catch {
        // Network offline / transient error: keep valid local accessKey
        return;
      }
    }

    await refreshAccessToken();
  }

  async function refreshLicense() {
    try {
      license = await fetchLicenseSummary();
      if (
        license?.is_operational === true &&
        license.enabled_features?.length
      ) {
        const merged = new Set([...entitlements, ...license.enabled_features]);
        entitlements = [...merged];
      }
    } catch {
      license = null;
    }
  }

  async function refreshSnapshot() {
    if (connectionMode === "api") {
      const ok = await ensureFreshSession();
      if (!ok) return;
    }
    failed = false;
    loading = true;
    try {
      const key = safeQueryKeys.snapshot(accessKey);
      const data = await queryClient.fetchQuery({
        queryKey: key,
        queryFn: ({ signal }) => safeQueries.snapshot(signal, accessKey),
        staleTime: 10_000,
      });
      snapshot = data.snapshot;
      truncated = data.truncated;
      now = new Date();
    } catch {
      failed = true;
      truncated = false;
    } finally {
      loading = false;
    }
  }

  function updateIncident(incident: SecurityIncident) {
    if (!snapshot) return;
    const nextSnapshot: Snapshot = {
      ...snapshot,
      incidents: snapshot.incidents.map((item) =>
        item.id === incident.id ? incident : item,
      ),
    };
    snapshot = nextSnapshot;
    queryClient.setQueryData(safeQueryKeys.snapshot(accessKey), {
      snapshot: nextSnapshot,
      truncated,
    });
  }

  function addPcapResult(res: {
    session: Snapshot["sessions"][number];
    alerts: Snapshot["alerts"];
    incidents: Snapshot["incidents"];
  }) {
    if (!snapshot) return;
    const nextSnapshot: Snapshot = {
      ...snapshot,
      sessions: [res.session, ...snapshot.sessions],
      alerts: [...res.alerts, ...snapshot.alerts],
      incidents: [...res.incidents, ...snapshot.incidents],
    };
    snapshot = nextSnapshot;
    queryClient.setQueryData(safeQueryKeys.snapshot(accessKey), {
      snapshot: nextSnapshot,
      truncated,
    });
  }

  registerAuthHooks({
    refreshAccessToken: async () => {
      const ok = await refreshAccessToken();
      return ok ? accessKey || null : null;
    },
    onUnauthorized: () => {
      signOut({ revokeServer: false });
    },
  });

  async function initialize() {
    if (!initialization) {
      initialization = (async () => {
        try {
          if (typeof localStorage !== "undefined") {
            serverUrl = getServerUrl();
            onboarded = readStorage(STORAGE_KEYS.onboarded) === "true";
            const savedMode = readStorage(STORAGE_KEYS.connectionMode);
            connectionMode = savedMode === "local" ? "local" : "api";
            accessKey = readStorage(STORAGE_KEYS.accessToken);
            refreshToken = readStorage(STORAGE_KEYS.refreshToken);
            userName = readStorage(STORAGE_KEYS.userName);
            userRole = readStorage(STORAGE_KEYS.userRole);
            organizationId = readStorage(STORAGE_KEYS.orgId);
            organizationName = readStorage(STORAGE_KEYS.orgName);
            themeMode = readStorage(STORAGE_KEYS.theme) || "system";
            teamMode =
              readStorage(STORAGE_KEYS.teamMode) === "blue" ? "blue" : "red";
            const savedPeriod = Number(readStorage(STORAGE_KEYS.period));
            if (savedPeriod === 7 || savedPeriod === 14 || savedPeriod === 30) {
              period = savedPeriod;
            }
            compact = readStorage(STORAGE_KEYS.compact) === "true";
          }
          await Promise.all([
            initEmbeddedOrgDataPlane(),
            hydrateSession(),
            refreshLicense(),
          ]);
        } finally {
          booting = false;
        }
      })();
    }
    return initialization;
  }

  function completeOnboarding(result: {
    connectionMode: ConnectionMode;
    accessKey?: string;
    refreshToken?: string;
    userName?: string;
    userRole?: string;
    organizationId?: string;
    organizationName?: string;
    serverUrl?: string;
  }) {
    connectionMode = result.connectionMode;
    writeStorage(STORAGE_KEYS.connectionMode, result.connectionMode);
    if (result.serverUrl) {
      setServerUrl(result.serverUrl);
      serverUrl = getServerUrl();
    }
    onboarded = true;
    writeStorage(STORAGE_KEYS.onboarded, "true");
    persistSession(result);
    void Promise.all([
      refreshLicense(),
      refreshEntitlements(),
      refreshSnapshot(),
    ]);
  }

  function resetOnboarding() {
    onboarded = false;
    removeStorage(STORAGE_KEYS.onboarded);
  }

  function setPeriod(days: number) {
    period = days;
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(STORAGE_KEYS.period, String(days));
    }
  }

  function setCompact(next: boolean) {
    compact = next;
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(STORAGE_KEYS.compact, String(next));
    }
  }

  function setThemeMode(value: string) {
    themeMode = value;
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(STORAGE_KEYS.theme, value);
    }
  }

  function setTeamMode(value: TeamMode) {
    teamMode = value;
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(STORAGE_KEYS.teamMode, value);
    }
  }

  function setSystemDark(value: boolean) {
    systemDark = value;
  }

  function setFilters(
    level: ThreatSeverity | "",
    status: "open" | "contained" | "",
  ) {
    filterLevel = level;
    filterStatus = status;
  }

  function signInSuccess(
    token: string,
    name?: string,
    orgId?: string,
    orgName?: string,
    nextRefreshToken?: string,
    role?: string,
  ) {
    connectionMode = "api";
    writeStorage(STORAGE_KEYS.connectionMode, "api");
    persistSession({
      accessKey: token,
      refreshToken: nextRefreshToken,
      userName: name,
      userRole: role,
      organizationId: orgId,
      organizationName: orgName,
    });
    void Promise.all([refreshEntitlements(), refreshSnapshot()]);
  }

  async function switchOrganization(orgId: string, orgName?: string) {
    const next = await switchUserOrganization(orgId);
    queryClient.clear();
    snapshot = undefined;
    persistSession({
      accessKey: next.access_token,
      refreshToken: next.refresh_token ?? refreshToken,
      userName: getSessionUserName(next) || userName,
      userRole: getSessionRole(next) || userRole,
      organizationId: getSessionOrganizationId(next) || orgId,
      organizationName: orgName ?? next.organization?.name ?? organizationName,
    });
    await Promise.all([
      refreshLicense(),
      refreshEntitlements(),
      refreshSnapshot(),
    ]);
  }

  function signOut(options?: { revokeServer?: boolean }) {
    const tokenToRevoke = accessKey;
    request?.abort();
    if (options?.revokeServer !== false && tokenToRevoke) {
      void api
        .logout({ headers: { Authorization: `Bearer ${tokenToRevoke}` } })
        .catch(() => {});
    }
    entitlements = [];
    snapshot = undefined;
    filterLevel = "";
    filterStatus = "";
    queryClient.clear();
    persistSession({
      accessKey: "",
      refreshToken: "",
      userName: "",
      userRole: "",
    });
  }

  function connectStream() {
    if (!accessKey) return undefined;
    let lastAlerts = -1;
    let lastIncidents = -1;
    const heartbeat = setInterval(() => {
      if (
        connectionMode === "api" &&
        refreshToken &&
        isJwtExpiringSoon(accessKey, 90)
      ) {
        void refreshAccessToken();
      }
    }, 60_000);
    const unsubscribe = subscribeSocStream(accessKey, (payload) => {
      if (
        lastAlerts !== -1 &&
        (payload.alerts_count !== lastAlerts ||
          payload.incidents_count !== lastIncidents)
      ) {
        void refreshSnapshot();
      }
      lastAlerts = payload.alerts_count;
      lastIncidents = payload.incidents_count;
    });
    return () => {
      clearInterval(heartbeat);
      unsubscribe?.();
    };
  }

  const ctx = {
    get booting() {
      return booting;
    },
    get onboarded() {
      return onboarded;
    },
    get connectionMode() {
      return connectionMode;
    },
    get accessKey() {
      return accessKey;
    },
    get userName() {
      return userName;
    },
    get userRole() {
      return userRole;
    },
    get canManageOrg() {
      return userRole === "owner" || userRole === "admin" || !userRole;
    },
    get organizationId() {
      return organizationId;
    },
    get organizationName() {
      return organizationName;
    },
    get serverUrl() {
      return serverUrl;
    },
    get license() {
      return license;
    },
    get entitlements() {
      return entitlements;
    },
    get period() {
      return period;
    },
    get compact() {
      return compact;
    },
    get themeMode() {
      return themeMode;
    },
    get teamMode() {
      return teamMode;
    },
    get dark() {
      return dark;
    },
    get filterLevel() {
      return filterLevel;
    },
    get filterStatus() {
      return filterStatus;
    },
    get snapshot() {
      return snapshot;
    },
    get now() {
      return now;
    },
    get loading() {
      return loading;
    },
    get failed() {
      return failed;
    },
    get truncated() {
      return truncated;
    },
    get dates() {
      return dates;
    },
    get recent() {
      return recent;
    },
    get series() {
      return series;
    },
    get severity() {
      return severity;
    },
    get severityLabels() {
      return severityLabels;
    },
    initialize,
    refreshLicense,
    refreshSnapshot,
    updateIncident,
    addPcapResult,
    completeOnboarding,
    resetOnboarding,
    setPeriod,
    setCompact,
    setThemeMode,
    setTeamMode,
    setSystemDark,
    setFilters,
    signInSuccess,
    switchOrganization,
    signOut,
    connectStream,
  };

  setContext(APP_CONTEXT, ctx);
  return ctx;
}

export type AppContext = ReturnType<typeof createAppContext>;

export function getAppContext(): AppContext {
  return getContext<AppContext>(APP_CONTEXT);
}
