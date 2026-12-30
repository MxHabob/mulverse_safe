use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DgaAssessment {
    pub domain: String,
    pub entropy: f64,
    pub score: u8,
    pub suspicious: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitreMapping {
    pub technique_id: String,
    pub tactic: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichedNetworkEvent {
    pub community_id: String,
    pub dga: Option<DgaAssessment>,
    pub mitre: MitreMapping,
}

/// Minimal FIPS 180-4 SHA-1 for standard Corelight/Suricata Community ID v1 (`1:<b64>`).
fn sha1_bytes(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (input.len() as u64) * 8;
    let mut data = input.to_vec();
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in data.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, val) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&val.to_be_bytes());
    }
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((b1 & 0x0f) << 2) | (b2 >> 6)] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[b2 & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

/// Computes a standard Corelight/Suricata Community ID v1 flow hash (`1:<base64>`)
/// to correlate process connections (`safe-agent`), network alerts, and PCAPs.
pub fn compute_community_id(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    proto_num: u8,
) -> String {
    let ordered = (src_ip, src_port) <= (dst_ip, dst_port);
    let (ip_a, port_a, ip_b, port_b) = if ordered {
        (src_ip, src_port, dst_ip, dst_port)
    } else {
        (dst_ip, dst_port, src_ip, src_port)
    };

    let mut buf = Vec::with_capacity(40);
    buf.extend_from_slice(&0u16.to_be_bytes()); // default seed = 0
    match ip_a {
        IpAddr::V4(v4) => buf.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => buf.extend_from_slice(&v6.octets()),
    }
    match ip_b {
        IpAddr::V4(v4) => buf.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => buf.extend_from_slice(&v6.octets()),
    }
    buf.push(proto_num);
    buf.push(0); // padding
    buf.extend_from_slice(&port_a.to_be_bytes());
    buf.extend_from_slice(&port_b.to_be_bytes());

    let digest = sha1_bytes(&buf);
    format!("1:{}", base64_encode(&digest))
}

/// Detects Domain Generation Algorithm (DGA) C2 domains using Shannon entropy
/// and lexical heuristics.
pub fn detect_dga_domain(domain: &str) -> DgaAssessment {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let label = clean.split('.').next().unwrap_or("");
    if label.is_empty() {
        return DgaAssessment {
            domain: clean,
            entropy: 0.0,
            score: 0,
            suspicious: false,
            reason: "Empty domain label".into(),
        };
    }

    let mut counts = [0usize; 256];
    let bytes = label.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum();

    let digits = bytes.iter().filter(|b| b.is_ascii_digit()).count();
    let digit_ratio = digits as f64 / len;

    let mut score = 0u8;
    if entropy > 3.6 {
        score = score.saturating_add(45);
    } else if entropy > 3.2 {
        score = score.saturating_add(25);
    }
    if label.len() >= 16 {
        score = score.saturating_add(25);
    }
    if digit_ratio >= 0.25 {
        score = score.saturating_add(20);
    }
    if !label.contains('-') && label.len() >= 14 && entropy > 3.3 {
        score = score.saturating_add(10);
    }

    let suspicious = score >= 60;
    DgaAssessment {
        domain: clean,
        entropy,
        score: score.min(100),
        suspicious,
        reason: if suspicious {
            format!("High lexical entropy ({entropy:.2}) consistent with DGA")
        } else {
            "Normal domain lexical profile".into()
        },
    }
}

pub fn map_mitre_technique(protocol: &str, port: u16, signature: &str) -> MitreMapping {
    let sig = signature.to_ascii_lowercase();
    let proto = protocol.to_ascii_lowercase();
    if sig.contains("brute") || matches!(port, 22 | 3389) {
        MitreMapping {
            technique_id: "T1110".into(),
            tactic: "Credential Access".into(),
            name: "Brute Force".into(),
        }
    } else if sig.contains("scan") || sig.contains("recon") {
        MitreMapping {
            technique_id: "T1046".into(),
            tactic: "Discovery".into(),
            name: "Network Service Discovery".into(),
        }
    } else if proto == "smb" || port == 445 {
        MitreMapping {
            technique_id: "T1021.002".into(),
            tactic: "Lateral Movement".into(),
            name: "SMB/Windows Admin Shares".into(),
        }
    } else if proto == "dns" && (sig.contains("tunnel") || sig.contains("dga")) {
        MitreMapping {
            technique_id: "T1572".into(),
            tactic: "Command and Control".into(),
            name: "Protocol Tunneling".into(),
        }
    } else {
        MitreMapping {
            technique_id: "T1071".into(),
            tactic: "Command and Control".into(),
            name: "Application Layer Protocol".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn community_id_is_symmetric_and_standard_prefix() {
        let a: IpAddr = "10.0.0.5".parse().unwrap();
        let b: IpAddr = "198.51.100.20".parse().unwrap();
        let id1 = compute_community_id(a, b, 51234, 443, 6);
        let id2 = compute_community_id(b, a, 443, 51234, 6);
        assert!(id1.starts_with("1:"));
        assert_eq!(id1, id2);
    }

    #[test]
    fn detects_high_entropy_dga_domain() {
        let dga = detect_dga_domain("x9k4m2p8q1z7w3v5n8c4.example.net");
        let normal = detect_dga_domain("api.mulverse.com");
        assert!(dga.suspicious);
        assert!(!normal.suspicious);
    }
}
