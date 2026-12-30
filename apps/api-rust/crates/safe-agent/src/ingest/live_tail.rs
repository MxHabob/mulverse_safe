use crate::ingest::zeek_suricata::parse_log_line;
use safe_domain::entities::security::ZeekAlert;
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Incremental log tailer for Suricata `eve.json` and Zeek JSON logs.
/// Handles file rotation/truncation safely by resetting the byte offset.
pub struct LiveLogTailer {
    path: PathBuf,
    offset: u64,
}

impl LiveLogTailer {
    pub fn new(path: impl Into<PathBuf>, start_at_end: bool) -> Self {
        let path = path.into();
        let offset = if start_at_end {
            std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0)
        } else {
            0
        };
        Self { path, offset }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads any newly appended lines since the previous poll and normalizes them.
    pub fn poll_alerts(&mut self, max_lines: usize) -> Vec<ZeekAlert> {
        let Ok(meta) = std::fs::metadata(&self.path) else {
            return Vec::new();
        };
        let len = meta.len();
        if len < self.offset {
            self.offset = 0;
        }
        if len == self.offset {
            return Vec::new();
        }
        let Ok(mut file) = File::open(&self.path) else {
            return Vec::new();
        };
        if file.seek(SeekFrom::Start(self.offset)).is_err() {
            return Vec::new();
        }

        let mut reader = BufReader::new(file);
        let mut alerts = Vec::new();
        let mut line = String::new();
        let mut read_count = 0usize;

        while read_count < max_lines {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(n) => {
                    if !line.ends_with('\n') {
                        // Incomplete write in progress; wait for next poll.
                        break;
                    }
                    self.offset += n as u64;
                    read_count += 1;
                    if let Some(alert) = parse_log_line(&line) {
                        alerts.push(alert);
                    }
                }
                Err(_) => break,
            }
        }

        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use uuid::Uuid;

    #[test]
    fn tails_suricata_eve_incrementally_and_handles_truncation() {
        let path = std::env::temp_dir().join(format!("safe-eve-{}.json", Uuid::new_v4()));
        {
            let mut f = File::create(&path).unwrap();
            writeln!(
                f,
                r#"{{"timestamp":"2026-12-30T10:00:00+00:00","flow_id":1,"event_type":"alert","src_ip":"10.0.0.2","dest_ip":"198.51.100.9","dest_port":4444,"proto":"TCP","alert":{{"signature":"ET MALWARE C2","severity":1}}}}"#
            )
            .unwrap();
        }

        let mut tailer = LiveLogTailer::new(&path, false);
        let first = tailer.poll_alerts(64);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].destination_ip, "198.51.100.9");

        // Second poll with no new data yields nothing
        assert!(tailer.poll_alerts(64).is_empty());

        // Simulate log rotation / truncation
        {
            let mut f = File::create(&path).unwrap();
            writeln!(
                f,
                r#"{{"timestamp":"2026-12-30T10:01:00+00:00","flow_id":2,"event_type":"alert","src_ip":"10.0.0.3","dest_ip":"203.0.113.5","dest_port":22,"proto":"TCP","alert":{{"signature":"SSH Brute","severity":2}}}}"#
            )
            .unwrap();
        }
        let rotated = tailer.poll_alerts(64);
        assert_eq!(rotated.len(), 1);
        assert_eq!(rotated[0].destination_port, 22);

        let _ = std::fs::remove_file(&path);
    }
}
