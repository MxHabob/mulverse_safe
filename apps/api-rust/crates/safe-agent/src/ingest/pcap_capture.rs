use chrono::Utc;
use safe_domain::entities::security::{PacketCaptureSession, ThreatSeverity, ZeekAlert};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use uuid::Uuid;

pub struct PcapInspection {
    pub session: PacketCaptureSession,
    pub alerts: Vec<ZeekAlert>,
}

/// Pure-Rust `.pcap` parser (libpcap little/big endian) extracting packet counts,
/// byte volume, and suspicious IPv4/TCP/UDP flow alerts without external libpcap.
pub fn inspect_pcap_bytes(
    bytes: &[u8],
    interface_name: &str,
    bpf_filter: Option<String>,
) -> Result<PcapInspection, &'static str> {
    if bytes.len() < 24 {
        return Err("PCAP header too short");
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().map_err(|_| "Bad magic")?);
    let little_endian = match magic {
        0xa1b2c3d4 | 0xa1b23c4d => true,
        0xd4c3b2a1 | 0x4d3cb2a1 => false,
        _ => return Err("Unsupported PCAP magic header"),
    };

    let read_u32 = |slice: &[u8]| -> u32 {
        let arr: [u8; 4] = slice.try_into().unwrap_or([0; 4]);
        if little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }
    };

    let mut offset = 24usize;
    let mut packet_count = 0u64;
    let mut bytes_captured = 0u64;
    let mut flow_counts: HashMap<(String, String, u16, &'static str), u64> = HashMap::new();

    while offset + 16 <= bytes.len() {
        let incl_len = read_u32(&bytes[offset + 8..offset + 12]) as usize;
        offset += 16;
        if incl_len > 65_535 || offset + incl_len > bytes.len() {
            break;
        }
        let pkt = &bytes[offset..offset + incl_len];
        offset += incl_len;
        packet_count += 1;
        bytes_captured += incl_len as u64;

        // Parse Ethernet + IPv4 + TCP/UDP
        if pkt.len() >= 34 && pkt[12] == 0x08 && pkt[13] == 0x00 {
            let ihl = ((pkt[14] & 0x0f) as usize) * 4;
            let proto = pkt[23];
            if ihl >= 20 && pkt.len() >= 14 + ihl + 4 {
                let src = Ipv4Addr::new(pkt[26], pkt[27], pkt[28], pkt[29]).to_string();
                let dst = Ipv4Addr::new(pkt[30], pkt[31], pkt[32], pkt[33]).to_string();
                let l4 = &pkt[14 + ihl..];
                let dport = u16::from_be_bytes([l4[2], l4[3]]);
                let proto_name = match proto {
                    6 => "tcp",
                    17 => "udp",
                    _ => "ip",
                };
                *flow_counts
                    .entry((src, dst, dport, proto_name))
                    .or_insert(0) += 1;
            }
        }
    }

    let now = Utc::now();
    let mut alerts = Vec::new();
    for ((src, dst, dport, proto), count) in flow_counts {
        let suspicious_port = matches!(dport, 23 | 445 | 3389 | 4444 | 5555 | 6667 | 31337);
        if suspicious_port || count >= 50 {
            alerts.push(ZeekAlert {
                id: Uuid::new_v4(),
                uid: Uuid::new_v4().to_string(),
                protocol: proto.to_string(),
                source_ip: src,
                destination_ip: dst,
                destination_port: dport,
                signature: if suspicious_port {
                    format!("Suspicious destination port {dport}/{proto} ({count} pkts)")
                } else {
                    format!("High-volume flow to port {dport}/{proto} ({count} pkts)")
                },
                severity: if matches!(dport, 4444 | 31337) {
                    ThreatSeverity::High
                } else {
                    ThreatSeverity::Medium
                },
                detected_at: now,
            });
        }
    }

    Ok(PcapInspection {
        session: PacketCaptureSession {
            id: Uuid::new_v4(),
            interface_name: interface_name.to_string(),
            bpf_filter,
            packet_count,
            bytes_captured,
            status: "completed".to_string(),
            started_at: now,
        },
        alerts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_libpcap_and_flags_c2_port() {
        let mut buf = Vec::new();
        // Global header (24 bytes, little-endian)
        buf.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&65535u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());

        // Minimal Ethernet + IPv4 + TCP packet (54 bytes) to port 4444
        let mut pkt = vec![0u8; 54];
        pkt[12] = 0x08;
        pkt[13] = 0x00;
        pkt[14] = 0x45; // IPv4, IHL=5 (20 bytes)
        pkt[23] = 6; // TCP
        pkt[26..30].copy_from_slice(&[10, 0, 0, 10]);
        pkt[30..34].copy_from_slice(&[198, 51, 100, 9]);
        pkt[36..38].copy_from_slice(&4444u16.to_be_bytes());

        // Packet header (16 bytes)
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
        buf.extend_from_slice(&pkt);

        let inspected = inspect_pcap_bytes(&buf, "eth0", None).unwrap();
        assert_eq!(inspected.session.packet_count, 1);
        assert_eq!(inspected.alerts.len(), 1);
        assert_eq!(inspected.alerts[0].destination_port, 4444);
        assert_eq!(inspected.alerts[0].severity, ThreatSeverity::High);
    }
}
