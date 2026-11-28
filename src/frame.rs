//! Compact 180-byte binary framing for encrypted Sub-GHz LoRa mesh links (paper §3).
//!
//! ```text
//! offset size field
//! 0      3    magic + version   (0x4D 0x54 0x01)
//! 3      1    flags             (FLAG_HITL | FLAG_ACK | FLAG_ABORT)
//! 4      1    topic id          (0..=11)
//! 5      4    epoch quantizer   (big-endian u32, floor(tau / 300))
//! 9      16   audit fingerprint (truncated 128-bit SHA-256 prefix)
//! 25     2    action descriptor (big-endian u16)
//! 27     8    challenge nonce   (big-endian u64)
//! 35     145  TLV payload body
//! total  180
//! ```

use crate::schema::Topic;

pub const FRAME_LEN: usize = 180;
pub const MAGIC: [u8; 2] = [0x4D, 0x54];
pub const VERSION: u8 = 0x01;
pub const FLAG_HITL: u8 = 0x01;
pub const FLAG_ACK: u8 = 0x02;
pub const FLAG_ABORT: u8 = 0x04;
pub const PAYLOAD_LEN: usize = 145;

/// Canonical 16-bit containment action opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioAction {
    PauseExecution,
    RevokeCredentials,
    IsolateNode,
    NotifyOperator,
}

impl RadioAction {
    pub fn code(self) -> u16 {
        match self {
            RadioAction::PauseExecution => 0x0001,
            RadioAction::RevokeCredentials => 0x0002,
            RadioAction::IsolateNode => 0x0003,
            RadioAction::NotifyOperator => 0x0004,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            RadioAction::PauseExecution => "PAUSE_EXECUTION",
            RadioAction::RevokeCredentials => "REVOKE_CREDENTIALS",
            RadioAction::IsolateNode => "ISOLATE_NODE",
            RadioAction::NotifyOperator => "NOTIFY_OPERATOR",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "PAUSE_EXECUTION" => Some(RadioAction::PauseExecution),
            "REVOKE_CREDENTIALS" => Some(RadioAction::RevokeCredentials),
            "ISOLATE_NODE" => Some(RadioAction::IsolateNode),
            "NOTIFY_OPERATOR" => Some(RadioAction::NotifyOperator),
            _ => None,
        }
    }

    pub fn from_code(code: u16) -> Option<Self> {
        match code {
            0x0001 => Some(RadioAction::PauseExecution),
            0x0002 => Some(RadioAction::RevokeCredentials),
            0x0003 => Some(RadioAction::IsolateNode),
            0x0004 => Some(RadioAction::NotifyOperator),
            _ => None,
        }
    }
}

/// Fixed 180-byte binary escalation envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadioFrame {
    pub flags: u8,
    pub topic: u8,
    pub epoch_bucket: u32,
    pub fingerprint: [u8; 16],
    pub action: u16,
    pub nonce: u64,
    pub payload: [u8; PAYLOAD_LEN],
}

impl RadioFrame {
    pub fn new(
        topic: Topic,
        epoch_bucket: u64,
        fingerprint: [u8; 16],
        action: RadioAction,
        nonce: u64,
        payload: &[u8],
    ) -> Self {
        let mut flags = FLAG_HITL;
        if action == RadioAction::NotifyOperator {
            flags &= !FLAG_HITL;
        }
        Self {
            flags,
            topic: topic.id(),
            epoch_bucket: epoch_bucket as u32,
            fingerprint,
            action: action.code(),
            nonce,
            payload: pack_tlv(payload),
        }
    }

    pub fn encode(&self) -> [u8; FRAME_LEN] {
        let mut out = [0u8; FRAME_LEN];
        out[0] = MAGIC[0];
        out[1] = MAGIC[1];
        out[2] = VERSION;
        out[3] = self.flags;
        out[4] = self.topic;
        out[5..9].copy_from_slice(&self.epoch_bucket.to_be_bytes());
        out[9..25].copy_from_slice(&self.fingerprint);
        out[25..27].copy_from_slice(&self.action.to_be_bytes());
        out[27..35].copy_from_slice(&self.nonce.to_be_bytes());
        out[35..].copy_from_slice(&self.payload);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != FRAME_LEN {
            return Err(format!(
                "radio frame must be {FRAME_LEN} bytes, got {}",
                bytes.len()
            ));
        }
        if bytes[0] != MAGIC[0] || bytes[1] != MAGIC[1] {
            return Err("radio frame magic mismatch".to_string());
        }
        if bytes[2] != VERSION {
            return Err(format!("unsupported radio frame version {}", bytes[2]));
        }
        let flags = bytes[3];
        let topic = bytes[4];
        if Topic::from_id(topic).is_none() {
            return Err(format!("radio frame topic id {topic} out of range 0..=11"));
        }
        let epoch_bucket = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
        let mut fingerprint = [0u8; 16];
        fingerprint.copy_from_slice(&bytes[9..25]);
        let action = u16::from_be_bytes([bytes[25], bytes[26]]);
        let nonce = u64::from_be_bytes([
            bytes[27], bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34],
        ]);
        let mut payload = [0u8; PAYLOAD_LEN];
        payload.copy_from_slice(&bytes[35..]);
        Ok(Self {
            flags,
            topic,
            epoch_bucket,
            fingerprint,
            action,
            nonce,
            payload,
        })
    }

    pub fn topic(&self) -> Option<Topic> {
        Topic::from_id(self.topic)
    }

    pub fn action_kind(&self) -> Option<RadioAction> {
        RadioAction::from_code(self.action)
    }
}

/// Packs payload bytes into the fixed 145-byte TLV field (`[len:u16 BE][bytes...]`).
pub fn pack_tlv(payload: &[u8]) -> [u8; PAYLOAD_LEN] {
    let mut out = [0u8; PAYLOAD_LEN];
    let mut offset = 0usize;
    let mut cursor = 0usize;
    while cursor < payload.len() && offset + 2 <= PAYLOAD_LEN {
        let remaining = payload.len() - cursor;
        let take = remaining.min(PAYLOAD_LEN - offset - 2);
        out[offset] = (take >> 8) as u8;
        out[offset + 1] = (take & 0xff) as u8;
        out[offset + 2..offset + 2 + take].copy_from_slice(&payload[cursor..cursor + take]);
        offset += 2 + take;
        cursor += take;
    }
    out
}

/// Unpacks TLV segments from the 145-byte payload field.
pub fn unpack_tlv(payload: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset + 2 <= payload.len() {
        let len = ((payload[offset] as usize) << 8) | payload[offset + 1] as usize;
        offset += 2;
        if len == 0 {
            break;
        }
        let end = (offset + len).min(payload.len());
        out.push(payload[offset..end].to_vec());
        offset = end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_layout_and_roundtrip_are_exact_180_bytes() {
        let frame = RadioFrame::new(
            Topic::Topic01,
            5_666_666,
            [0x11; 16],
            RadioAction::IsolateNode,
            0xdead_beef_cafe_babe,
            b"node=edge-01;threshold=9.8",
        );
        let bytes = frame.encode();
        assert_eq!(bytes.len(), FRAME_LEN);
        assert_eq!(&bytes[0..3], &[0x4D, 0x54, 0x01]);
        assert_eq!(bytes[3] & FLAG_HITL, FLAG_HITL);
        assert_eq!(bytes[4], Topic::Topic01.id());
        let decoded = RadioFrame::decode(&bytes).expect("decode");
        assert_eq!(decoded, frame);
        assert_eq!(decoded.topic(), Some(Topic::Topic01));
        assert_eq!(decoded.action_kind(), Some(RadioAction::IsolateNode));
        assert_eq!(
            unpack_tlv(&decoded.payload),
            vec![b"node=edge-01;threshold=9.8".to_vec()]
        );
    }

    #[test]
    fn decode_rejects_malformed_frames() {
        let mut bytes = [0u8; FRAME_LEN];
        assert!(RadioFrame::decode(&bytes[..10]).is_err());
        assert!(RadioFrame::decode(&bytes).is_err());
        bytes[0] = MAGIC[0];
        bytes[1] = MAGIC[1];
        bytes[2] = VERSION;
        bytes[4] = 12;
        assert!(RadioFrame::decode(&bytes).is_err());
    }
}
