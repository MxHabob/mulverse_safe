use reqwest::Client;
use serde::Serialize;
use std::time::Duration;

#[derive(Clone)]
enum EmailProvider {
    Resend {
        api_key: String,
        from: String,
    },
    Postmark {
        token: String,
        from: String,
    },
    Webhook {
        url: String,
        secret: Option<String>,
        from: String,
    },
    LogOnly,
}

#[derive(Clone)]
pub struct EmailService {
    client: Client,
    provider: EmailProvider,
}

#[derive(Serialize)]
struct ResendPayload<'a> {
    from: &'a str,
    to: [&'a str; 1],
    subject: &'a str,
    html: &'a str,
    text: &'a str,
}

#[derive(Serialize)]
struct PostmarkPayload<'a> {
    #[serde(rename = "From")]
    from: &'a str,
    #[serde(rename = "To")]
    to: &'a str,
    #[serde(rename = "Subject")]
    subject: &'a str,
    #[serde(rename = "HtmlBody")]
    html_body: &'a str,
    #[serde(rename = "TextBody")]
    text_body: &'a str,
}

#[derive(Serialize)]
struct WebhookPayload<'a> {
    from: &'a str,
    to: &'a str,
    subject: &'a str,
    html: &'a str,
    text: &'a str,
}

impl EmailService {
    pub fn from_env() -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .pool_max_idle_per_host(8)
            .build()
            .unwrap_or_else(|_| Client::new());

        let from = std::env::var("EMAIL_FROM")
            .unwrap_or_else(|_| "Mulverse Safe <no-reply@mulverse.com>".to_string());

        let provider = if let Ok(api_key) = std::env::var("RESEND_API_KEY")
            && !api_key.trim().is_empty()
        {
            tracing::info!("EmailService configured with Resend provider");
            EmailProvider::Resend {
                api_key: api_key.trim().to_string(),
                from,
            }
        } else if let Ok(token) = std::env::var("POSTMARK_SERVER_TOKEN")
            && !token.trim().is_empty()
        {
            tracing::info!("EmailService configured with Postmark provider");
            EmailProvider::Postmark {
                token: token.trim().to_string(),
                from,
            }
        } else if let Ok(url) = std::env::var("EMAIL_WEBHOOK_URL")
            && !url.trim().is_empty()
        {
            tracing::info!("EmailService configured with Webhook provider");
            let secret = std::env::var("EMAIL_WEBHOOK_SECRET")
                .ok()
                .filter(|s| !s.trim().is_empty());
            EmailProvider::Webhook {
                url: url.trim().to_string(),
                secret,
                from,
            }
        } else {
            tracing::warn!(
                "EmailService running in log-only mode (no RESEND_API_KEY / POSTMARK_SERVER_TOKEN / EMAIL_WEBHOOK_URL set)"
            );
            EmailProvider::LogOnly
        };

        Self { client, provider }
    }

    pub fn is_live_provider(&self) -> bool {
        !matches!(self.provider, EmailProvider::LogOnly)
    }

    pub async fn send_otp_code(
        &self,
        to_email: &str,
        code: &str,
        expires_minutes: u64,
    ) -> Result<(), String> {
        let subject = "Mulverse Safe — Verification Code / رمز التحقق";
        let text = format!(
            "Your Mulverse Safe verification code is: {code}\nValid for {expires_minutes} minutes.\n\nرمز التحقق الخاص بك في مالفيرس سيف هو: {code}\nصالح لمدة {expires_minutes} دقائق."
        );
        let html = format!(
            r#"<div style="font-family:system-ui,-apple-system,sans-serif;max-width:480px;margin:24px auto;padding:28px;border-radius:16px;background:#0f1115;color:#f4f4f5">
  <h2 style="margin:0 0 12px;font-size:20px;color:#ffffff">Mulverse Safe</h2>
  <p style="margin:0 0 16px;color:#a1a1aa;font-size:14px">Use the verification code below to sign in. It expires in {expires_minutes} minutes.</p>
  <div style="padding:16px;border-radius:12px;background:#181b22;text-align:center;font-size:28px;font-weight:700;letter-spacing:6px;color:#ffffff;font-family:monospace">{code}</div>
  <p style="margin:18px 0 0;color:#71717a;font-size:12px;direction:rtl;text-align:right">استخدم الرمز أعلاه لتسجيل الدخول إلى حسابك في مالفيرس سيف.</p>
</div>"#
        );
        self.send_raw(to_email, subject, &html, &text).await
    }

    pub async fn send_legacy_heir_invite(
        &self,
        heir_email: &str,
        heir_name: &str,
        owner_email: &str,
        mode: &str,
    ) -> Result<(), String> {
        let subject = "Mulverse Safe — Digital Legacy Designation / تعيين وصي رقمي";
        let text = format!(
            "Hello {heir_name},\n{owner_email} has designated you as a Digital Legacy guardian ({mode}) on Mulverse Safe."
        );
        let html = format!(
            r#"<div style="font-family:system-ui,-apple-system,sans-serif;max-width:480px;margin:24px auto;padding:28px;border-radius:16px;background:#0f1115;color:#f4f4f5">
  <h2 style="margin:0 0 12px;font-size:18px;color:#ffffff">Digital Legacy / الوصاية الرقمية</h2>
  <p style="margin:0 0 12px;color:#d4d4d8;font-size:14px">Hello {heir_name},</p>
  <p style="margin:0 0 12px;color:#a1a1aa;font-size:14px"><strong>{owner_email}</strong> designated you as a Digital Legacy guardian (<code>{mode}</code>) in Mulverse Safe.</p>
</div>"#
        );
        self.send_raw(heir_email, subject, &html, &text).await
    }

    pub async fn send_legacy_unlock_alert(
        &self,
        owner_email: &str,
        heir_email: &str,
        owner_was_active: bool,
    ) -> Result<(), String> {
        let subject = "URGENT: Digital Legacy Unlock Requested / تنبيه: طلب فتح الوصية الرقمية";
        let status_note = if owner_was_active {
            "A safety grace period is active. Open Mulverse Safe immediately to reject this request if you are safe."
        } else {
            "Your account showed prolonged inactivity and the legacy unlock request was processed."
        };
        let text = format!(
            "URGENT: {heir_email} requested access to your Digital Legacy plan on Mulverse Safe.\n{status_note}"
        );
        let html = format!(
            r#"<div style="font-family:system-ui,-apple-system,sans-serif;max-width:480px;margin:24px auto;padding:28px;border-radius:16px;background:#0f1115;color:#f4f4f5;border:1px solid #ef4444">
  <h2 style="margin:0 0 12px;font-size:18px;color:#f87171">Digital Legacy Unlock Alert</h2>
  <p style="margin:0 0 12px;color:#e4e4e7;font-size:14px"><strong>{heir_email}</strong> requested access to your Digital Legacy vault.</p>
  <p style="margin:0;color:#a1a1aa;font-size:14px">{status_note}</p>
</div>"#
        );
        self.send_raw(owner_email, subject, &html, &text).await
    }

    async fn send_raw(
        &self,
        to_email: &str,
        subject: &str,
        html: &str,
        text: &str,
    ) -> Result<(), String> {
        match &self.provider {
            EmailProvider::Resend { api_key, from } => {
                let res = self
                    .client
                    .post("https://api.resend.com/emails")
                    .bearer_auth(api_key)
                    .json(&ResendPayload {
                        from,
                        to: [to_email],
                        subject,
                        html,
                        text,
                    })
                    .send()
                    .await
                    .map_err(|e| format!("Resend request error: {e}"))?;
                if !res.status().is_success() {
                    let status = res.status();
                    let body = res.text().await.unwrap_or_default();
                    return Err(format!("Resend returned {status}: {body}"));
                }
                Ok(())
            }
            EmailProvider::Postmark { token, from } => {
                let res = self
                    .client
                    .post("https://api.postmarkapp.com/email")
                    .header("X-Postmark-Server-Token", token)
                    .json(&PostmarkPayload {
                        from,
                        to: to_email,
                        subject,
                        html_body: html,
                        text_body: text,
                    })
                    .send()
                    .await
                    .map_err(|e| format!("Postmark request error: {e}"))?;
                if !res.status().is_success() {
                    let status = res.status();
                    let body = res.text().await.unwrap_or_default();
                    return Err(format!("Postmark returned {status}: {body}"));
                }
                Ok(())
            }
            EmailProvider::Webhook { url, secret, from } => {
                let mut req = self.client.post(url).json(&WebhookPayload {
                    from,
                    to: to_email,
                    subject,
                    html,
                    text,
                });
                if let Some(sec) = secret {
                    req = req.header("X-Webhook-Secret", sec);
                }
                let res = req
                    .send()
                    .await
                    .map_err(|e| format!("Email webhook error: {e}"))?;
                if !res.status().is_success() {
                    let status = res.status();
                    let body = res.text().await.unwrap_or_default();
                    return Err(format!("Webhook returned {status}: {body}"));
                }
                Ok(())
            }
            EmailProvider::LogOnly => {
                tracing::info!(target: "email_log_only", to = %to_email, subject = %subject, "Email logged (no live provider configured)");
                Ok(())
            }
        }
    }
}
