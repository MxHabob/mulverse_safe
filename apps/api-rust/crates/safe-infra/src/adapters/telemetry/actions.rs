use super::*;
use safe_domain::entities::response::*;
use safe_domain::entities::{security::IncidentStatus, telemetry::Recommendation};
use sea_orm::{DatabaseTransaction, QueryResult};

fn record(row: QueryResult) -> Result<ActionRecord, DbErr> {
    let command = decode(&row.try_get::<String>("", "command")?)?;
    let receipt = row
        .try_get::<Option<String>>("", "ack")?
        .map(|value| decode::<(Outcome, DateTime<Utc>)>(&value))
        .transpose()?;
    Ok(ActionRecord {
        command,
        outcome: receipt.map(|r| r.0),
        reported_at: receipt.map(|r| r.1),
    })
}

async fn latest(
    tx: &DatabaseTransaction,
    org: Uuid,
    device: Uuid,
) -> Result<Option<ActionRecord>, DbErr> {
    tx.query_one(sql(
        "SELECT command,ack FROM device_actions WHERE org=? AND device=? ORDER BY seq DESC LIMIT 1",
        vec![org.to_string().into(), device.to_string().into()],
    ))
    .await?
    .map(record)
    .transpose()
}

async fn issue(
    tx: &DatabaseTransaction,
    org: Uuid,
    incident: &SecurityIncident,
    action: Action,
    actor: Option<Uuid>,
    version: u32,
    now: DateTime<Utc>,
) -> Result<Command, StoreError> {
    let target = incident.assessment.as_ref().ok_or(StoreError::Invalid)?;
    let command = Command {
        id: Uuid::new_v4(),
        incident_id: incident.id,
        action,
        destination_ip: if action == Action::BlockIp {
            target.destination_ip.clone()
        } else {
            None
        },
        requested_by: actor,
        policy_version: version,
        issued_at: now,
        expires_at: now + Duration::seconds(MAX_LEASE_SECONDS),
    };
    tx.execute(sql(
        "INSERT INTO device_actions(org,device,incident,id,command,created) VALUES(?,?,?,?,?,?)",
        vec![
            org.to_string().into(),
            target.device_id.to_string().into(),
            incident.id.to_string().into(),
            command.id.to_string().into(),
            encode(&command)?.into(),
            now.timestamp_millis().into(),
        ],
    ))
    .await?;
    Ok(command)
}

impl TelemetryStore {
    pub async fn response_panel(
        &self,
        org: Uuid,
        id: Uuid,
        policy: Policy,
        devices: &[Uuid],
        can_manage: bool,
    ) -> Result<ResponsePanel, StoreError> {
        let tx = self.0.begin().await?;
        let incident = Self::current(&tx, org, id, policy.retention_days).await?;
        let device = incident
            .assessment
            .as_ref()
            .ok_or(StoreError::NotFound)?
            .device_id;
        let enabled = devices.contains(&device);
        let last = latest(&tx, org, device).await?;
        let available = if enabled && can_manage {
            available_actions(
                &incident,
                last.as_ref().map(|r| &r.command),
                policy.version,
                Utc::now(),
            )
        } else {
            vec![]
        };
        let records=tx.query_all(sql("SELECT command,ack FROM device_actions WHERE org=? AND incident=? ORDER BY seq DESC LIMIT 20",
            vec![org.to_string().into(),id.to_string().into()])).await?.into_iter().map(record).collect::<Result<Vec<_>,_>>()?;
        let contact=tx.query_one(sql("SELECT data FROM security_records WHERE org=? AND kind='agent' AND id=? AND observed>?",
            vec![org.to_string().into(),device.to_string().into(),(Utc::now()-Duration::days(policy.retention_days.into())).timestamp_millis().into()])).await?
            .map(|row|decode::<AgentContact>(&row.try_get::<String>("","data")?)).transpose()?;
        tx.commit().await?;
        Ok(ResponsePanel {
            contact,
            enabled,
            available,
            records,
        })
    }

    pub async fn request_action(
        &self,
        org: Uuid,
        id: Uuid,
        policy: Policy,
        devices: &[Uuid],
        actor: Uuid,
        request: ActionRequest,
    ) -> Result<Command, StoreError> {
        let tx = self.0.begin().await?;
        let incident = Self::current(&tx, org, id, policy.retention_days).await?;
        let device = incident
            .assessment
            .as_ref()
            .ok_or(StoreError::NotFound)?
            .device_id;
        if !devices.contains(&device) {
            return Err(StoreError::Invalid);
        }
        let previous = latest(&tx, org, device).await?;
        let current = previous.as_ref().map(|r| &r.command);
        // The caller must have reviewed the latest action on this incident.
        let known=tx.query_one(sql("SELECT id FROM device_actions WHERE org=? AND incident=? ORDER BY seq DESC LIMIT 1",
            vec![org.to_string().into(),id.to_string().into()])).await?
            .map(|r|r.try_get::<String>("","id")).transpose()?;
        if request.expected_revision != incident.revision
            || known != request.previous_id.map(|v| v.to_string())
        {
            return Err(StoreError::Conflict);
        }
        let now = Utc::now();
        if !available_actions(&incident, current, policy.version, now).contains(&request.action) {
            return Err(StoreError::Invalid);
        }
        let command = issue(
            &tx,
            org,
            &incident,
            request.action,
            Some(actor),
            policy.version,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(command)
    }

    pub async fn sync_actions(
        &self,
        org: Uuid,
        device: Uuid,
        policy: Policy,
        request: &SyncRequest,
        enabled: bool,
    ) -> Result<DevicePolicy, StoreError> {
        let now = Utc::now();
        let tx = self.0.begin().await?;
        let last = latest(&tx, org, device).await?;
        let contact = AgentContact {
            device_id: Some(device),
            last_seen_at: now,
            mode: request.mode,
            detection: request.detection.clone(),
        };
        tx.execute(sql("INSERT INTO security_records(org,kind,id,observed,received,data) VALUES (?,'agent',?,?,?,?)
            ON CONFLICT(org,kind,id) DO UPDATE SET observed=excluded.observed,received=excluded.received,data=excluded.data",
            vec![org.to_string().into(),device.to_string().into(),now.timestamp_millis().into(),now.timestamp_millis().into(),encode(&contact)?.into()])).await?;
        let mut command = last
            .as_ref()
            .map(|r| r.command.clone())
            .filter(|c| c.expires_at > now && c.policy_version == policy.version && enabled);
        if let Some(ack) = &request.acknowledgement {
            let valid = last
                .as_ref()
                .filter(|r| r.command.id == ack.command_id && r.command.expires_at > now)
                .is_some_and(|r| match ack.outcome {
                    Outcome::FiltersInstalled => r.command.action != Action::Release,
                    Outcome::Released => r.command.action == Action::Release,
                    _ => true,
                });
            if valid {
                tx.execute(sql(
                    "UPDATE device_actions SET ack=? WHERE org=? AND device=? AND id=?",
                    vec![
                        encode(&(ack.outcome, now))?.into(),
                        org.to_string().into(),
                        device.to_string().into(),
                        ack.command_id.to_string().into(),
                    ],
                ))
                .await?;
            }
        }
        if let Some(c) = &command
            && c.action != Action::Release
        {
            let incident = Self::current(&tx, org, c.incident_id, policy.retention_days).await?;
            if !matches!(
                incident.status,
                IncidentStatus::Open | IncidentStatus::Investigating
            ) || (c.requested_by.is_none() && !policy.auto_isolate)
            {
                command = Some(
                    issue(
                        &tx,
                        org,
                        &incident,
                        Action::Release,
                        None,
                        policy.version,
                        now,
                    )
                    .await?,
                );
            }
        }
        // An operator release takes priority. Never renew isolation from replayed evidence.
        if command.is_none() && enabled && policy.auto_isolate {
            let candidate=tx.query_one(sql("SELECT r.data FROM security_records r
                WHERE r.org=? AND r.kind='incident' AND r.observed>=? AND r.observed<=?
                AND json_extract(r.data,'$.assessment.device_id')=?
                AND json_extract(r.data,'$.assessment.recommendation')='isolate_device'
                AND json_extract(r.data,'$.assessment.policy_version')=?
                AND json_extract(r.data,'$.status') IN ('open','investigating')
                AND NOT EXISTS (SELECT 1 FROM device_actions a WHERE a.org=r.org AND a.incident=r.id)
                ORDER BY r.observed DESC LIMIT 1",
                vec![org.to_string().into(),(now-Duration::minutes(10)).timestamp_millis().into(),now.timestamp_millis().into(),device.to_string().into(),policy.version.into()])).await?;
            if let Some(row) = candidate {
                let incident = decode::<SecurityIncident>(&row.try_get::<String>("", "data")?)?;
                if incident
                    .assessment
                    .as_ref()
                    .is_some_and(|a| a.recommendation == Recommendation::IsolateDevice)
                    && available_actions(&incident, None, policy.version, now)
                        .contains(&Action::Isolate)
                {
                    command = Some(
                        issue(
                            &tx,
                            org,
                            &incident,
                            Action::Isolate,
                            None,
                            policy.version,
                            now,
                        )
                        .await?,
                    );
                }
            }
        }
        tx.commit().await?;
        Ok(DevicePolicy {
            organization_id: org,
            device_id: device,
            nonce: request.nonce,
            issued_at: now,
            version: policy.version,
            command,
        })
    }
}
