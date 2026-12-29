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
        Ok(Self(db))
    }

    pub async fn purge(&self, org: Uuid, days: u16) -> Result<(), DbErr> {
        let cutoff = (Utc::now() - Duration::days(days.into())).timestamp_millis();
        self.0
            .execute(sql(
                "DELETE FROM security_records WHERE org=? AND observed<=?",
                vec![org.to_string().into(), cutoff.into()],
            ))
            .await?;
        Ok(())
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
            Principal::Reader => return Err(StoreError::Invalid),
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
                let incident = defense::correlate(previous, &f, sensor, policy, now)
                    .ok_or(StoreError::Conflict)?;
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
