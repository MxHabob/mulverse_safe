use chrono::{DateTime, Duration, Utc};
use safe_app::defense::{self, Policy, Principal};
use safe_domain::entities::{security::SecurityIncident, telemetry::*};
use sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseConnection, DbBackend, DbErr, Statement,
    TransactionTrait, Value,
};
use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;

pub struct TelemetryStore(DatabaseConnection);

#[derive(Debug)]
pub enum StoreError {
    Conflict,
    NotFound,
    Invalid,
    Database(DbErr),
}
impl From<DbErr> for StoreError {
    fn from(e: DbErr) -> Self {
        Self::Database(e)
    }
}

fn sql(query: &str, values: Vec<Value>) -> Statement {
    Statement::from_sql_and_values(DbBackend::Sqlite, query, values)
}

fn encode<T: Serialize>(value: &T) -> Result<String, DbErr> {
    serde_json::to_string(value).map_err(|_| DbErr::Custom("Invalid event".into()))
}
fn decode<T: DeserializeOwned>(value: &str) -> Result<T, DbErr> {
    serde_json::from_str(value).map_err(|_| DbErr::Custom("Invalid stored record".into()))
}

pub trait Projection: DeserializeOwned {
    const KIND: &'static str;
}
use safe_domain::entities::security::{NetworkDevice, PacketCaptureSession, ZeekAlert};
impl Projection for safe_domain::entities::response::AgentContact {
    const KIND: &'static str = "agent";
}
impl Projection for NetworkDevice {
    const KIND: &'static str = "device";
}
impl Projection for SecurityIncident {
    const KIND: &'static str = "incident";
}
impl Projection for ZeekAlert {
    const KIND: &'static str = "alert";
}
impl Projection for PacketCaptureSession {
    const KIND: &'static str = "session";
}

impl TelemetryStore {
    pub async fn open(url: &str) -> Result<Self, DbErr> {
        let mut options = ConnectOptions::new(url);
        options.max_connections(1).sqlx_logging(false);
        let db = Database::connect(options).await?;
        db.execute_unprepared(
            "CREATE TABLE IF NOT EXISTS security_records (
            org TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL,
            observed INTEGER NOT NULL, received INTEGER NOT NULL, data TEXT NOT NULL,
            PRIMARY KEY(org,kind,id))",
        )
        .await?;
        db.execute_unprepared("CREATE INDEX IF NOT EXISTS security_by_date ON security_records(org,kind,observed DESC)").await?;
        db.execute_unprepared(
            "CREATE TABLE IF NOT EXISTS incident_changes (
            org TEXT NOT NULL, incident TEXT NOT NULL, revision INTEGER NOT NULL,
            data TEXT NOT NULL, PRIMARY KEY(org,incident,revision))",
        )
        .await?;
        db.execute_unprepared("CREATE TABLE IF NOT EXISTS device_actions (
            seq INTEGER PRIMARY KEY AUTOINCREMENT, org TEXT NOT NULL, device TEXT NOT NULL, incident TEXT NOT NULL,
            id TEXT NOT NULL UNIQUE, command TEXT NOT NULL, created INTEGER NOT NULL, ack TEXT)").await?;
        db.execute_unprepared(
            "CREATE INDEX IF NOT EXISTS actions_by_device ON device_actions(org,device,seq DESC)",
        )
        .await?;
        db.execute_unprepared("CREATE INDEX IF NOT EXISTS actions_by_incident ON device_actions(org,incident,seq DESC)").await?;
        db.execute_unprepared(
            "CREATE TABLE IF NOT EXISTS enrolled_endpoints (
            org TEXT NOT NULL, device_id TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE,
            enforce INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL,
            PRIMARY KEY(org,device_id))",
        )
        .await?;
        Ok(Self(db))
    }

    pub async fn enroll_endpoint(
        &self,
        org: Uuid,
        device_id: Uuid,
        key_hash: &str,
        enforce: bool,
    ) -> Result<(), DbErr> {
        let now = Utc::now().timestamp_millis();
        self.0
            .execute(sql(
                "INSERT INTO enrolled_endpoints (org, device_id, key_hash, enforce, created)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(org, device_id) DO UPDATE SET
                   key_hash = excluded.key_hash,
                   enforce = excluded.enforce,
                   created = excluded.created",
                vec![
                    org.to_string().into(),
                    device_id.to_string().into(),
                    key_hash.to_string().into(),
                    (if enforce { 1i64 } else { 0i64 }).into(),
                    now.into(),
                ],
            ))
            .await?;
        Ok(())
    }

    pub async fn lookup_endpoint(
        &self,
        key_hash: &str,
    ) -> Result<Option<(Uuid, Uuid, bool)>, DbErr> {
        let row = self
            .0
            .query_one(sql(
                "SELECT org, device_id, enforce FROM enrolled_endpoints WHERE key_hash = ?1 LIMIT 1",
                vec![key_hash.to_string().into()],
            ))
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let org_str: String = row.try_get("", "org")?;
        let dev_str: String = row.try_get("", "device_id")?;
        let enforce_int: i64 = row.try_get("", "enforce")?;
        let org =
            Uuid::parse_str(&org_str).map_err(|_| DbErr::Custom("Invalid org uuid".into()))?;
        let dev =
            Uuid::parse_str(&dev_str).map_err(|_| DbErr::Custom("Invalid device uuid".into()))?;
        Ok(Some((org, dev, enforce_int != 0)))
    }

    pub async fn purge(&self, org: Uuid, days: u16) -> Result<(), DbErr> {
        let cutoff = (Utc::now() - Duration::days(days.into())).timestamp_millis();
        let txn = self.0.begin().await?;
        txn.execute(sql(
            "DELETE FROM security_records WHERE org=? AND observed<=?",
            vec![org.to_string().into(), cutoff.into()],
        ))
        .await?;
        txn.execute(sql("DELETE FROM incident_changes WHERE org=? AND NOT EXISTS
            (SELECT 1 FROM security_records r WHERE r.org=incident_changes.org AND r.kind='incident' AND r.id=incident_changes.incident)",
            vec![org.to_string().into()])).await?;
        txn.execute(sql(
            "DELETE FROM device_actions WHERE org=? AND created<=?",
            vec![org.to_string().into(), cutoff.into()],
        ))
        .await?;
        txn.commit().await?;
        Ok(())
    }

    pub async fn purge_all_orgs(
        &self,
        default_days: u16,
        overrides: &std::collections::HashMap<Uuid, u16>,
    ) -> Result<usize, DbErr> {
        let rows = self
            .0
            .query_all(sql(
                "SELECT DISTINCT org FROM security_records UNION SELECT DISTINCT org FROM device_actions",
                vec![],
            ))
            .await?;
        let mut orgs: std::collections::HashSet<Uuid> = overrides.keys().copied().collect();
        for row in rows {
            if let Ok(org_str) = row.try_get::<String>("", "org")
                && let Ok(org_id) = Uuid::parse_str(&org_str)
            {
                orgs.insert(org_id);
            }
        }
        for org_id in &orgs {
            let days = overrides.get(org_id).copied().unwrap_or(default_days);
            self.purge(*org_id, days).await?;
        }
        Ok(orgs.len())
    }

    pub async fn list<T: Projection>(&self, org: Uuid, days: u16) -> Result<Vec<T>, DbErr> {
        let cutoff = (Utc::now() - Duration::days(days.into())).timestamp_millis();
        let rows=self.0.query_all(sql("SELECT data FROM security_records WHERE org=? AND kind=? AND observed>? ORDER BY observed DESC,id LIMIT 1001",
            vec![org.to_string().into(),T::KIND.into(),cutoff.into()])).await?;
        rows.into_iter()
            .map(|row| decode(&row.try_get::<String>("", "data")?))
            .collect()
    }

    pub async fn ingest(
        &self,
        org: Uuid,
        principal: Principal,
        policy: Policy,
        event: TelemetryEvent,
    ) -> Result<Receipt, StoreError> {
        let now = Utc::now();
        if !defense::validate(&event, principal, now, policy.retention_days) {
            return Err(StoreError::Invalid);
        }
        let sensor = match principal {
            Principal::Gateway => Sensor::Gateway,
            Principal::Endpoint(_) => Sensor::Endpoint,
            Principal::Reader | Principal::Analyst(_) | Principal::Responder(_) => {
                return Err(StoreError::Invalid);
            }
        };
        let tenant = org.to_string();
        let event_id = event.event_id.to_string();
        let (at, incident_id) = match &event.payload {
            Observation::Finding(f) => (f.observed_at, Some(f.correlation_id)),
            Observation::Device(d) => (d.last_seen_at, None),
            Observation::Alert(a) => (a.detected_at, None),
            Observation::Session(s) => (s.started_at, None),
        };
        let record = encode(&(sensor, &event))?;
        let txn = self.0.begin().await?;
        let inserted = txn
            .execute(sql(
                "INSERT INTO security_records(org,kind,id,observed,received,data)
            VALUES (?,'event',?,?,?,?) ON CONFLICT(org,kind,id) DO NOTHING",
                vec![
                    tenant.clone().into(),
                    event_id.clone().into(),
                    at.timestamp_millis().into(),
                    now.timestamp_millis().into(),
                    record.clone().into(),
                ],
            ))
            .await?;
        if inserted.rows_affected() == 0 {
            let stored = txn
                .query_one(sql(
                    "SELECT data FROM security_records WHERE org=? AND kind='event' AND id=?",
                    vec![tenant.into(), event_id.into()],
                ))
                .await?
                .ok_or(StoreError::Conflict)?;
            if stored.try_get::<String>("", "data")? != record {
                return Err(StoreError::Conflict);
            }
            txn.commit().await?;
            return Ok(Receipt {
                duplicate: true,
                incident_id,
            });
        }
        let (kind, id, observed, data): (&str, Uuid, DateTime<Utc>, String) = match event.payload {
            Observation::Device(d) => (NetworkDevice::KIND, d.id, at, encode(&d)?),
            Observation::Alert(a) => (ZeekAlert::KIND, a.id, at, encode(&a)?),
            Observation::Session(s) => (PacketCaptureSession::KIND, s.id, at, encode(&s)?),
            Observation::Finding(f) => {
                let previous=txn.query_one(sql("SELECT data FROM security_records WHERE org=? AND kind='incident' AND id=?",
                    vec![tenant.clone().into(),f.correlation_id.to_string().into()])).await?
                    .map(|row|decode::<SecurityIncident>(&row.try_get::<String>("","data")?)).transpose()?;
                let previous_status = previous.as_ref().map(|record| record.status);
                let incident = defense::correlate(previous, &f, sensor, policy, now)
                    .ok_or(StoreError::Conflict)?;
                if let Some(previous) = previous_status.filter(|status| *status != incident.status)
                {
                    let change = IncidentChange {
                        revision: incident.revision,
                        previous,
                        status: incident.status,
                        analyst_id: None,
                        note: "new_evidence".into(),
                        changed_at: now,
                    };
                    Self::audit(&txn, org, incident.id, &change).await?;
                }
                (
                    SecurityIncident::KIND,
                    incident.id,
                    incident.created_at,
                    encode(&incident)?,
                )
            }
        };
        txn.execute(sql("INSERT INTO security_records(org,kind,id,observed,received,data) VALUES (?,?,?,?,?,?)
            ON CONFLICT(org,kind,id) DO UPDATE SET observed=excluded.observed,received=excluded.received,data=excluded.data
            WHERE excluded.kind='incident' OR excluded.observed>=security_records.observed",
            vec![tenant.into(),kind.into(),id.to_string().into(),observed.timestamp_millis().into(),now.timestamp_millis().into(),data.into()])).await?;
        txn.commit().await?;
        Ok(Receipt {
            duplicate: false,
            incident_id,
        })
    }
}

impl TelemetryStore {
    async fn audit(
        txn: &sea_orm::DatabaseTransaction,
        org: Uuid,
        id: Uuid,
        entry: &IncidentChange,
    ) -> Result<(), DbErr> {
        txn.execute(sql(
            "INSERT INTO incident_changes(org,incident,revision,data) VALUES (?,?,?,?)",
            vec![
                org.to_string().into(),
                id.to_string().into(),
                entry.revision.into(),
                encode(entry)?.into(),
            ],
        ))
        .await?;
        Ok(())
    }

    async fn current(
        txn: &sea_orm::DatabaseTransaction,
        org: Uuid,
        id: Uuid,
        days: u16,
    ) -> Result<SecurityIncident, StoreError> {
        let cutoff = (Utc::now() - Duration::days(days.into())).timestamp_millis();
        let row=txn.query_one(sql("SELECT data FROM security_records WHERE org=? AND kind='incident' AND id=? AND observed>?",
            vec![org.to_string().into(),id.to_string().into(),cutoff.into()])).await?.ok_or(StoreError::NotFound)?;
        Ok(decode(&row.try_get::<String>("", "data")?)?)
    }

    pub async fn change_status(
        &self,
        org: Uuid,
        id: Uuid,
        days: u16,
        actor: Uuid,
        update: IncidentUpdate,
    ) -> Result<SecurityIncident, StoreError> {
        let txn = self.0.begin().await?;
        let mut incident = Self::current(&txn, org, id, days).await?;
        if update.expected_revision != incident.revision {
            return Err(StoreError::Conflict);
        }

        let entry = defense::transition(&mut incident, actor, update, Utc::now())
            .ok_or(StoreError::Invalid)?;
        // Revision is rechecked at write time. The audit event and projection commit together.
        let result=txn.execute(sql("UPDATE security_records SET data=? WHERE org=? AND kind='incident' AND id=? AND COALESCE(json_extract(data,'$.revision'),0)=?",
            vec![encode(&incident)?.into(),org.to_string().into(),id.to_string().into(),(entry.revision-1).into()])).await?;
        if result.rows_affected() != 1 {
            return Err(StoreError::Conflict);
        }
        Self::audit(&txn, org, id, &entry).await?;
        txn.commit().await?;
        Ok(incident)
    }

    pub async fn history(
        &self,
        org: Uuid,
        id: Uuid,
        days: u16,
        can_manage: bool,
    ) -> Result<IncidentHistory, StoreError> {
        let txn = self.0.begin().await?;
        let current = Self::current(&txn, org, id, days).await?;
        let rows=txn.query_all(sql("SELECT data FROM incident_changes WHERE org=? AND incident=? ORDER BY revision DESC LIMIT 101",
            vec![org.to_string().into(),id.to_string().into()])).await?;
        let truncated = rows.len() > 100;
        let changes = rows
            .into_iter()
            .take(100)
            .map(|row| decode::<IncidentChange>(&row.try_get::<String>("", "data")?))
            .collect::<Result<Vec<_>, DbErr>>()?;
        txn.commit().await?;
        Ok(IncidentHistory {
            can_manage,
            revision: current.revision,
            changes,
            truncated,
        })
    }
}

mod actions;
