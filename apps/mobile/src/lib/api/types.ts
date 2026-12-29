export type {
  CompiledModuleDto,
  OrganizationEntitlementsDto,
  HealthResponse,
  LicenseStateResponse,
  ActivateLicenseRequest,
  NetworkDevice,
  ZeekAlert,
  PacketCaptureSession,
  SecurityIncident,
  ScamAnalysisResult,
  SignedRuleBundle,
  ScamAnalyzeRequest,
  LinkCheckRequest,
  ReviewAction,
  ReviewVerdict,
  FeedbackRequest,
  ThreatSeverity,
  IncidentStatus,
} from "@safe/sdk";

export type SafeRole = "admin" | "analyst" | "member" | "viewer";

export interface OrganizationSettingsDto {
  name?: string;
  locale?: "ar" | "en";
}

export interface OrgDto {
  id: string;
  name: string;
  name_ar?: string | null;
  name_en?: string | null;
  locale?: string | null;
  format_locale?: string | null;
  timezone?: string | null;
  date_format?: string | null;
  time_format?: string | null;
  base_currency_code?: string | null;
  is_hijri_enabled?: boolean | null;
}

export interface NotificationDto {
  id: string;
  title: string;
  title_ar?: string | null;
  body: string;
  source_event?: string | null;
  severity?: string;
  read_at?: string | null;
  created_at: string;
}

export class SafeError extends Error {
  code: string;
  details?: unknown;
  requestId?: string;

  constructor(
    message: string,
    code = "INTERNAL_ERROR",
    details?: unknown,
    requestId?: string,
  ) {
    super(message);
    this.name = "SafeError";
    this.code = code;
    this.details = details;
    this.requestId = requestId;
  }

  static fromUnknown(err: unknown): SafeError {
    if (err instanceof SafeError) return err;
    if (err instanceof Error) {
      return new SafeError(err.message, "INTERNAL_ERROR", err);
    }
    if (typeof err === "object" && err !== null) {
      const record = err as Record<string, unknown>;
      return new SafeError(
        typeof record.message === "string" ? record.message : "Unknown error",
        typeof record.code === "string" ? record.code : "INTERNAL_ERROR",
        err,
      );
    }
    return new SafeError(String(err));
  }
}
