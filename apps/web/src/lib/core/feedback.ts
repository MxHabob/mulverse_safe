import { invokeDesktop, isDesktopRuntime } from "#lib/api/client";

const SOUND_ENABLED_KEY = "safe.sound_enabled";
const NOTIFICATIONS_ENABLED_KEY = "safe.notifications_enabled";

let sharedAudioCtx: AudioContext | null = null;

export function getSoundEnabled(): boolean {
  if (typeof localStorage === "undefined") return true;
  return localStorage.getItem(SOUND_ENABLED_KEY) !== "false";
}

export function setSoundEnabled(enabled: boolean): void {
  if (typeof localStorage === "undefined") return;
  localStorage.setItem(SOUND_ENABLED_KEY, String(enabled));
}

export function getNotificationsEnabled(): boolean {
  if (typeof localStorage === "undefined") return true;
  return localStorage.getItem(NOTIFICATIONS_ENABLED_KEY) !== "false";
}

export function setNotificationsEnabled(enabled: boolean): void {
  if (typeof localStorage === "undefined") return;
  localStorage.setItem(NOTIFICATIONS_ENABLED_KEY, String(enabled));
}

export function playToastSound(variant: string): void {
  if (typeof window === "undefined" || !getSoundEnabled()) return;
  if (variant === "spinner" || variant === "progress") return;

  try {
    const Ctx =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext?: typeof AudioContext })
        .webkitAudioContext;
    if (!Ctx) return;
    if (!sharedAudioCtx) {
      sharedAudioCtx = new Ctx();
    }
    if (sharedAudioCtx.state === "suspended") {
      void sharedAudioCtx.resume();
    }

    const now = sharedAudioCtx.currentTime;
    const osc = sharedAudioCtx.createOscillator();
    const gain = sharedAudioCtx.createGain();
    osc.connect(gain);
    gain.connect(sharedAudioCtx.destination);

    if (variant === "error" || variant === "destructive") {
      osc.type = "triangle";
      osc.frequency.setValueAtTime(320, now);
      osc.frequency.exponentialRampToValueAtTime(220, now + 0.14);
    } else if (variant === "warning") {
      osc.type = "sine";
      osc.frequency.setValueAtTime(480, now);
      osc.frequency.exponentialRampToValueAtTime(420, now + 0.12);
    } else if (variant === "success") {
      osc.type = "sine";
      osc.frequency.setValueAtTime(520, now);
      osc.frequency.exponentialRampToValueAtTime(740, now + 0.12);
    } else {
      osc.type = "sine";
      osc.frequency.setValueAtTime(580, now);
    }

    gain.gain.setValueAtTime(0.001, now);
    gain.gain.exponentialRampToValueAtTime(0.045, now + 0.015);
    gain.gain.exponentialRampToValueAtTime(0.001, now + 0.15);

    osc.start(now);
    osc.stop(now + 0.16);
  } catch {
    // Ignore audio context autoplay restrictions
  }
}

export async function sendSystemNotification(
  title: string,
  body: string,
): Promise<void> {
  if (!getNotificationsEnabled()) return;
  try {
    if (isDesktopRuntime()) {
      await invokeDesktop("send_desktop_notification", { title, body });
      return;
    }
    if (
      typeof Notification !== "undefined" &&
      Notification.permission === "granted"
    ) {
      new Notification(title, { body });
    }
  } catch {
    // Ignore unsupported notification environment
  }
}
