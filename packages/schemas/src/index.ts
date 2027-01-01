import { z } from "zod";

export const ThreatSeveritySchema = z.enum([
  "low",
  "medium",
  "high",
  "critical",
]);
export type ThreatSeverity = z.infer<typeof ThreatSeveritySchema>;

export const IncidentStatusSchema = z.enum([
  "open",
  "investigating",
  "contained",
  "resolved",
  "false_positive",
]);
export type IncidentStatus = z.infer<typeof IncidentStatusSchema>;

export const ScamAnalysisRequestSchema = z.object({
  channel: z.enum(["sms", "notification", "url", "qr", "email"]),
  content: z.string().min(1),
  sender: z.string().optional(),
  locale: z.enum(["ar", "en"]).optional(),
});
export type ScamAnalysisRequest = z.infer<typeof ScamAnalysisRequestSchema>;

export const LinkCheckRequestSchema = z.object({
  url: z.string().url(),
  source: z
    .enum(["qr", "message", "browser", "notification"])
    .default("message"),
});
export type LinkCheckRequest = z.infer<typeof LinkCheckRequestSchema>;

export const FeedbackSubmissionSchema = z.object({
  target_id: z.string().min(1),
  target_type: z.enum([
    "scam_message",
    "phishing_url",
    "domain",
    "zeek_alert",
    "incident",
  ]),
  verdict: z.enum(["true_positive", "false_positive", "benign", "suspicious"]),
  notes: z.string().max(1000).optional(),
});
export type FeedbackSubmission = z.infer<typeof FeedbackSubmissionSchema>;

export const ActivateLicenseSchema = z.object({
  product_key: z.string().min(8),
  organization_id: z.string().uuid().optional(),
});
export type ActivateLicenseInput = z.infer<typeof ActivateLicenseSchema>;

export const OrganizationMemberRoleSchema = z.enum([
  "admin",
  "analyst",
  "responder",
  "viewer",
]);
export type OrganizationMemberRole = z.infer<
  typeof OrganizationMemberRoleSchema
>;

export const AddOrganizationMemberSchema = z.object({
  email: z.string().trim().email(),
  role: OrganizationMemberRoleSchema,
});
export type AddOrganizationMemberInput = z.infer<
  typeof AddOrganizationMemberSchema
>;

export const UpdateOrganizationMemberRoleSchema = z.object({
  role: OrganizationMemberRoleSchema,
});
export type UpdateOrganizationMemberRoleInput = z.infer<
  typeof UpdateOrganizationMemberRoleSchema
>;
