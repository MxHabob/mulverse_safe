import { invokeDesktop, isDesktopRuntime } from "#lib/api/client";
import releaseNotesFallback from "../../../../desktop/src-tauri/release-notes.json";

export type ReleaseNoteItem = {
  title: string;
  description: string;
};

export type ReleaseNoteSection = {
  type: string;
  title: string;
  items: ReleaseNoteItem[];
};

export type ReleaseNoteEntry = {
  version: string;
  releaseDate: string;
  title: string;
  subtitle?: string;
  sections: ReleaseNoteSection[];
};

export type ReleaseNotesDocument = {
  schemaVersion: number;
  releases: ReleaseNoteEntry[];
};

export type AppReleaseInfo = {
  version: string;
  notes: ReleaseNotesDocument;
};

export type DesktopUpdateCheckResult =
  | { status: "not_desktop" }
  | { status: "up_to_date" }
  | { status: "available"; version: string; notes: string }
  | { status: "error"; message: string };

const LAST_SEEN_CHANGELOG_KEY = "safe.last_seen_changelog_version";

export async function fetchAppReleaseInfo(): Promise<AppReleaseInfo> {
  const desktop = await invokeDesktop<{
    version?: string;
    notes?: ReleaseNotesDocument;
  }>("get_app_release_info");

  const fallbackNotes = releaseNotesFallback as ReleaseNotesDocument;
  const fallbackVersion = fallbackNotes.releases[0]?.version ?? "";

  return {
    version: desktop?.version?.trim() || fallbackVersion,
    notes: desktop?.notes?.releases?.length ? desktop.notes : fallbackNotes,
  };
}

export async function checkDesktopAppUpdate(): Promise<DesktopUpdateCheckResult> {
  if (!isDesktopRuntime()) {
    return { status: "not_desktop" };
  }
  try {
    const update = await invokeDesktop<{
      available?: boolean;
      version?: string;
      body?: string;
    }>("plugin:updater|check");
    if (!update) {
      return { status: "not_desktop" };
    }
    if (update.available) {
      return {
        status: "available",
        version: update.version ?? "",
        notes: update.body ?? "",
      };
    }
    return { status: "up_to_date" };
  } catch (err) {
    const message =
      err instanceof Error
        ? err.message
        : typeof err === "string"
          ? err
          : String(err);
    return { status: "error", message };
  }
}

export async function installDesktopAppUpdate(): Promise<void> {
  await invokeDesktop("plugin:updater|download_and_install");
  await invokeDesktop("plugin:process|restart");
}

export function shouldShowPostUpdateChangelog(currentVersion: string): boolean {
  if (typeof localStorage === "undefined" || !currentVersion) return false;
  try {
    const lastSeen = localStorage.getItem(LAST_SEEN_CHANGELOG_KEY);
    if (!lastSeen) {
      localStorage.setItem(LAST_SEEN_CHANGELOG_KEY, currentVersion);
      return false;
    }
    return lastSeen !== currentVersion;
  } catch {
    return false;
  }
}

export function acknowledgePostUpdateChangelog(currentVersion: string): void {
  if (typeof localStorage === "undefined" || !currentVersion) return;
  try {
    localStorage.setItem(LAST_SEEN_CHANGELOG_KEY, currentVersion);
  } catch {
    // ignore
  }
}
