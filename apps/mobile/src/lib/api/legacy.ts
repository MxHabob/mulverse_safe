import { getApiBaseUrl } from "./client";
import { getSecureItem, STORAGE_KEYS } from "./storage";

// Zero-knowledge 2-of-3 modes ONLY: `single_digital` (server plaintext share) is permanently eliminated.
export type LegacyMode = "single_paper" | "dual_heir" | "heir_kem_2of3";

export interface LegacyHeirSetupItem {
  email: string;
  name: string;
  share_index: number;
  role: "primary" | "co_guardian";
}

export interface SetupLegacyRequest {
  mode: LegacyMode;
  wrapped_vmk: string;
  wrapped_vmk_nonce: string;
  share_c_ciphertext?: string | null;
  silence_days?: number;
  grace_hours?: number;
  heirs: LegacyHeirSetupItem[];
  manifest_json?: string | null;
  manifest_mqg1?: string | null;
}

export interface LegacyHeirResponse {
  id: string;
  email: string;
  name: string;
  share_index: number;
  role: string;
  status: string;
}

export interface LegacyUnlockRequestResponse {
  id: string;
  plan_id: string;
  heir_email: string;
  verification_method: string;
  status: string;
  owner_was_active: boolean;
  unlock_at: string;
  created_at: string;
}

export interface LegacyPlanResponse {
  id: string;
  mode: LegacyMode;
  threshold: number;
  total_shares: number;
  silence_days: number;
  grace_hours: number;
  last_owner_heartbeat_at: string;
  status: string;
  key_version: number;
  manifest_json?: string | null;
  manifest_mqg1?: string | null;
  heirs: LegacyHeirResponse[];
  pending_requests: LegacyUnlockRequestResponse[];
  created_at: string;
}

export interface HeirGrantSummaryResponse {
  plan_id: string;
  owner_email: string;
  mode: LegacyMode;
  share_index: number;
  role: string;
  silence_days: number;
  grace_hours: number;
  owner_silent_days: number;
  latest_request?: LegacyUnlockRequestResponse | null;
}

export interface LegacyClaimResponse {
  plan_id: string;
  status: string;
  unlock_at: string;
  owner_was_active: boolean;
  wrapped_vmk?: string | null;
  wrapped_vmk_nonce?: string | null;
  share_c_ciphertext?: string | null;
  manifest_json?: string | null;
  manifest_mqg1?: string | null;
  owner_identity_mqv1_hex?: string | null;
}

async function legacyFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const token = await getSecureItem(STORAGE_KEYS.TOKEN);
  const res = await fetch(`${getApiBaseUrl()}/api/v1/vault/legacy${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers ?? {}),
    },
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `Legacy request failed (${res.status})`);
  }
  return (await res.json()) as T;
}

export const legacyApi = {
  getPlan: () => legacyFetch<{ plan: LegacyPlanResponse | null }>("/plan"),
  setupPlan: (body: SetupLegacyRequest) =>
    legacyFetch<LegacyPlanResponse>("/setup", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  heartbeat: () =>
    legacyFetch<{ ok: boolean }>("/heartbeat", { method: "POST" }),
  revokePlan: (planId: string) =>
    legacyFetch<{ ok: boolean }>("/revoke", {
      method: "POST",
      body: JSON.stringify({ plan_id: planId }),
    }),
  listGrants: () =>
    legacyFetch<{ grants: HeirGrantSummaryResponse[] }>("/grants"),
  requestUnlock: (planId: string) =>
    legacyFetch<LegacyClaimResponse>("/request-unlock", {
      method: "POST",
      body: JSON.stringify({ plan_id: planId }),
    }),
  rejectUnlock: (requestId: string) =>
    legacyFetch<{ ok: boolean }>("/reject", {
      method: "POST",
      body: JSON.stringify({ request_id: requestId }),
    }),
  claimShare: (planId: string) =>
    legacyFetch<LegacyClaimResponse>("/claim", {
      method: "POST",
      body: JSON.stringify({ plan_id: planId }),
    }),
};
