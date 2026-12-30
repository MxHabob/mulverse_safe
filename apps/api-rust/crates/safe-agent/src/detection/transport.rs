use super::*;
use safe_domain::entities::telemetry::Receipt;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::sync::mpsc;

const CAPACITY: usize = 256;
#[derive(Default)]
struct Delivery {
    errors: AtomicU32,
    pending: AtomicU32,
}

fn failed(delivery: &Delivery) {
    let _ = delivery
        .errors
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            Some(n.saturating_add(1))
        });
}

async fn upload(
    mut rx: mpsc::Receiver<TelemetryEvent>,
    delivery: Arc<Delivery>,
    client: reqwest::Client,
    url: url::Url,
    key: String,
) {
    while let Some(event) = rx.recv().await {
        let mut delay = 1;
        loop {
            let response = client
                .post(url.clone())
                .bearer_auth(&key)
                .json(&event)
                .send()
                .await;
            if let Ok(response) = response {
                if matches!(response.status().as_u16(), 400 | 409 | 413 | 422) {
                    failed(&delivery);
                    break;
                }
                if let Ok(receipt) = crate::bounded_json::<Receipt>(response).await
                    && let Observation::Finding(finding) = &event.payload
                    && receipt.incident_id == Some(finding.correlation_id)
                {
                    break;
                }
            }
            failed(&delivery);
            tokio::time::sleep(Duration::from_secs(delay)).await;
            delay = (delay * 2).min(30);
        }
        delivery.pending.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct Monitor {
    status: tokio::sync::watch::Receiver<DetectionHealth>,
    delivery: Arc<Delivery>,
    task: tokio::task::JoinHandle<()>,
}

impl Monitor {
    pub fn health(&self) -> DetectionHealth {
        let mut health = self.status.borrow().clone();
        health.subscribed &= self.status.has_changed().is_ok() && !self.task.is_finished();
        health.pending = self.delivery.pending.load(Ordering::Relaxed);
        health.errors = health
            .errors
            .saturating_add(self.delivery.errors.load(Ordering::Relaxed));
        health
    }
}
impl Drop for Monitor {
    fn drop(&mut self) {
        crate::STOP.store(true, Ordering::Release);
        self.task.abort();
    }
}

pub fn start(config: &Config, client: reqwest::Client, url: url::Url) -> Result<Monitor, ()> {
    let mut engine = Engine::new(config)?;
    let (tx, rx) = mpsc::channel(CAPACITY);
    let (status_tx, status) = tokio::sync::watch::channel(DetectionHealth::default());
    let delivery = Arc::new(Delivery::default());
    let counters = delivery.clone();
    std::thread::Builder::new()
        .name("safe-collector".into())
        .spawn(move || {
            let stopped = || crate::STOP.load(Ordering::Acquire) || tx.is_closed();
            let mut emit = |event: TelemetryEvent| {
                counters.pending.fetch_add(1, Ordering::Relaxed);
                if tx.blocking_send(event).is_err() {
                    counters.pending.fetch_sub(1, Ordering::Relaxed);
                    failed(&counters);
                }
            };
            #[cfg(unix)]
            native::collect(&mut engine, &status_tx, &stopped, &mut emit);
            #[cfg(windows)]
            {
                engine.health.collector = Some(safe_domain::entities::response::Collector::Sysmon);
                while !stopped() {
                    if let Ok(mut source) = sysmon::Subscription::open() {
                        engine.health.subscribed = true;
                        status_tx.send_replace(engine.health.clone());
                        while !stopped() {
                            let result = source.poll(|xml| {
                                match xml.and_then(|s| engine.observe(&s, Utc::now())) {
                                    Ok(Some(event)) => emit(event),
                                    Ok(None) => (),
                                    Err(()) => failed(&counters),
                                }
                                status_tx.send_replace(engine.health.clone());
                            });
                            if result.is_err() {
                                break;
                            }
                        }
                    }
                    if stopped() {
                        break;
                    }
                    failed(&counters);
                    engine.health.subscribed = false;
                    status_tx.send_replace(engine.health.clone());
                    for _ in 0..20 {
                        if stopped() {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                }
            }
        })
        .map_err(|_| ())?;
    let task = tokio::spawn(upload(
        rx,
        delivery.clone(),
        client,
        url,
        config.endpoint_key.clone(),
    ));
    Ok(Monitor {
        status,
        delivery,
        task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn transient_failure_retries_identical_event_with_endpoint_key() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let (tx, rx) = mpsc::channel(CAPACITY);
        let correlation_id = Uuid::new_v4();
        let event = TelemetryEvent {
            event_id: Uuid::new_v4(),
            payload: Observation::Finding(Finding {
                device_id: Uuid::new_v4(),
                sysmon_record_id: Some(123),
                correlation_id,
                observed_at: Utc::now(),
                kind: EvidenceKind::FileHashMatch,
                destination_ip: None,
            }),
        };
        let body = serde_json::to_string(&event).unwrap();
        tx.send(event).await.unwrap();
        drop(tx);
        let delivery = Arc::new(Delivery::default());
        delivery.pending.store(1, Ordering::Relaxed);
        let task = tokio::spawn(upload(
            rx,
            delivery.clone(),
            reqwest::Client::builder().no_proxy().build().unwrap(),
            format!("http://{address}/api/v1/desktop/events")
                .parse()
                .unwrap(),
            "test-only".into(),
        ));
        tokio::time::timeout(Duration::from_secs(6), async {
            let ack = serde_json::json!({"duplicate":true,"incident_id":correlation_id}).to_string();
            for (code, reply) in [("503 Unavailable",""), ("200 OK","{}"), ("200 OK",ack.as_str())] {
                let (mut socket, _) = server.accept().await.unwrap();
                let mut buf = vec![0; 4096];
                let mut used = 0;
                while !buf[..used].ends_with(body.as_bytes()) {
                    let n = socket.read(&mut buf[used..]).await.unwrap();
                    assert!(n > 0);
                    used += n;
                }
                let request = std::str::from_utf8(&buf[..used]).unwrap();
                assert!(request.starts_with("POST /api/v1/desktop/events "));
                assert!(request.contains("authorization: Bearer test-only"));
                socket
                    .write_all(
                        format!(
                            "HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
            task.await.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(delivery.errors.load(Ordering::Relaxed), 2);
        assert_eq!(delivery.pending.load(Ordering::Relaxed), 0);
    }
}
