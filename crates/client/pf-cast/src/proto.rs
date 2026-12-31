//! Cast V2 framing and wire codec for `extensions.api.cast_channel.CastMessage`.
//!
//! Every message on TCP `:8009` is a 4-byte big-endian byte length (`<= 65_536`) followed by a
//! protobuf-encoded [`CastMessage`]. Unknown tags are skipped by wire type; truncated or
//! oversized inputs return [`CastError::Proto`] without panicking.

use crate::CastError;
use std::io::{Read, Write};

/// Built-in Chrome Mirroring / Cast Streaming receiver application ID.
pub const CAST_MIRRORING_APP_ID: &str = "0F5096E8";

/// Default Cast V2 control port.
pub const DEFAULT_CAST_PORT: u16 = 8009;

/// Largest framed `CastMessage` accepted from the socket (64 KiB).
pub const MAX_CAST_MESSAGE_BYTES: usize = 65_536;

/// Cast V2 virtual-connection namespace.
pub const NS_CONNECTION: &str = "urn:x-cast:com.google.cast.tp.connection";
/// Cast V2 heartbeat (`PING` / `PONG`) namespace.
pub const NS_HEARTBEAT: &str = "urn:x-cast:com.google.cast.tp.heartbeat";
/// Cast V2 receiver lifecycle (`LAUNCH`, `STOP`, `GET_STATUS`) namespace.
pub const NS_RECEIVER: &str = "urn:x-cast:com.google.cast.receiver";
/// Cast Streaming `OFFER` / `ANSWER` / `GET_CAPABILITIES` namespace.
pub const NS_WEBRTC: &str = "urn:x-cast:com.google.cast.webrtc";

/// Platform receiver destination ID before an application transport is opened.
pub const RECEIVER_ID: &str = "receiver-0";
/// Default sender source ID used on the Cast V2 control bus.
pub const SENDER_ID: &str = "sender-0";

/// Payload discriminator on [`CastMessage`] (field 5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PayloadType {
    #[default]
    String = 0,
    Binary = 1,
}

/// One framed message on the Cast V2 control bus.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CastMessage {
    /// `0` for `CASTV2_1_0`.
    pub protocol_version: u32,
    pub source_id: String,
    pub destination_id: String,
    pub namespace: String,
    pub payload_type: PayloadType,
    pub payload_utf8: Option<String>,
    pub payload_binary: Option<Vec<u8>>,
}

impl CastMessage {
    /// Build a UTF-8 JSON control message.
    pub fn utf8(
        source_id: impl Into<String>,
        destination_id: impl Into<String>,
        namespace: impl Into<String>,
        payload: impl Into<String>,
    ) -> Self {
        Self {
            protocol_version: 0,
            source_id: source_id.into(),
            destination_id: destination_id.into(),
            namespace: namespace.into(),
            payload_type: PayloadType::String,
            payload_utf8: Some(payload.into()),
            payload_binary: None,
        }
    }

    /// Encode this message into its raw protobuf body (without the 4-byte length prefix).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.payload_utf8.as_ref().map_or(0, String::len));
        // Field 1: protocol_version (varint). Always written: proto2 `required`.
        push_tag(&mut out, 1, 0);
        push_varint(&mut out, u64::from(self.protocol_version));
        // Field 2: source_id (required string).
        push_bytes_field(&mut out, 2, self.source_id.as_bytes());
        // Field 3: destination_id (required string).
        push_bytes_field(&mut out, 3, self.destination_id.as_bytes());
        // Field 4: namespace (required string).
        push_bytes_field(&mut out, 4, self.namespace.as_bytes());
        // Field 5: payload_type (required enum varint).
        push_tag(&mut out, 5, 0);
        push_varint(&mut out, self.payload_type as u64);
        // Field 6: payload_utf8 (optional string).
        if let Some(s) = &self.payload_utf8 {
            push_bytes_field(&mut out, 6, s.as_bytes());
        }
        // Field 7: payload_binary (optional bytes).
        if let Some(b) = &self.payload_binary {
            push_bytes_field(&mut out, 7, b);
        }
        out
    }

    /// Encode this message with its 4-byte big-endian length prefix.
    pub fn encode_framed(&self) -> Result<Vec<u8>, CastError> {
        let body = self.encode();
        if body.len() > MAX_CAST_MESSAGE_BYTES {
            return Err(CastError::Proto("outbound cast message exceeds 64 KiB"));
        }
        let len = (body.len() as u32).to_be_bytes();
        let mut framed = Vec::with_capacity(4 + body.len());
        framed.extend_from_slice(&len);
        framed.extend_from_slice(&body);
        Ok(framed)
    }

    /// Decode a `CastMessage` from a raw protobuf body (without the 4-byte length prefix).
    pub fn decode(mut input: &[u8]) -> Result<Self, CastError> {
        if input.len() > MAX_CAST_MESSAGE_BYTES {
            return Err(CastError::Proto("inbound cast message exceeds 64 KiB"));
        }
        let mut msg = CastMessage::default();
        let mut saw_source = false;
        let mut saw_dest = false;
        let mut saw_ns = false;
        while !input.is_empty() {
            let tag = read_varint(&mut input)?;
            let field = tag >> 3;
            let wire = (tag & 0x07) as u8;
            match (field, wire) {
                (1, 0) => {
                    msg.protocol_version = u32::try_from(read_varint(&mut input)?)
                        .map_err(|_| CastError::Proto("protocol_version overflow"))?;
                }
                (2, 2) => {
                    msg.source_id = read_string(&mut input)?;
                    saw_source = true;
                }
                (3, 2) => {
                    msg.destination_id = read_string(&mut input)?;
                    saw_dest = true;
                }
                (4, 2) => {
                    msg.namespace = read_string(&mut input)?;
                    saw_ns = true;
                }
                (5, 0) => {
                    msg.payload_type = match read_varint(&mut input)? {
                        0 => PayloadType::String,
                        1 => PayloadType::Binary,
                        _ => return Err(CastError::Proto("unknown cast payload_type")),
                    };
                }
                (6, 2) => {
                    msg.payload_utf8 = Some(read_string(&mut input)?);
                }
                (7, 2) => {
                    msg.payload_binary = Some(read_bytes(&mut input)?.to_vec());
                }
                (_, w) => skip_field(&mut input, w)?,
            }
        }
        if !saw_source || !saw_dest || !saw_ns {
            return Err(CastError::Proto("missing required cast header field"));
        }
        Ok(msg)
    }
}

/// Write one length-prefixed [`CastMessage`] and flush the stream.
pub fn write_framed(stream: &mut impl Write, msg: &CastMessage) -> Result<(), CastError> {
    let framed = msg.encode_framed()?;
    stream.write_all(&framed)?;
    stream.flush()?;
    Ok(())
}

/// Read one length-prefixed [`CastMessage`] from `stream`.
pub fn read_framed(stream: &mut impl Read) -> Result<CastMessage, CastError> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CAST_MESSAGE_BYTES {
        return Err(CastError::Proto("invalid cast frame length"));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    CastMessage::decode(&body)
}

fn push_tag(out: &mut Vec<u8>, field: u32, wire_type: u8) {
    push_varint(out, (u64::from(field) << 3) | u64::from(wire_type));
}

fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn push_bytes_field(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    push_tag(out, field, 2);
    push_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn read_varint(input: &mut &[u8]) -> Result<u64, CastError> {
    let mut out = 0u64;
    let mut shift = 0u32;
    for i in 0..10 {
        let Some((&byte, rest)) = input.split_first() else {
            return Err(CastError::Proto("truncated varint"));
        };
        *input = rest;
        if i == 9 && byte > 1 {
            return Err(CastError::Proto("varint overflow"));
        }
        out |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Ok(out);
        }
        shift += 7;
    }
    Err(CastError::Proto("varint exceeds 10 bytes"))
}

fn read_bytes<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], CastError> {
    let len = usize::try_from(read_varint(input)?)
        .map_err(|_| CastError::Proto("field length overflow"))?;
    if input.len() < len {
        return Err(CastError::Proto("truncated length-delimited field"));
    }
    let (head, tail) = input.split_at(len);
    *input = tail;
    Ok(head)
}

fn read_string(input: &mut &[u8]) -> Result<String, CastError> {
    let bytes = read_bytes(input)?;
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| CastError::Proto("invalid utf-8 in cast string"))
}

fn skip_field(input: &mut &[u8], wire_type: u8) -> Result<(), CastError> {
    match wire_type {
        0 => {
            let _ = read_varint(input)?;
            Ok(())
        }
        1 => {
            if input.len() < 8 {
                return Err(CastError::Proto("truncated 64-bit field"));
            }
            *input = &input[8..];
            Ok(())
        }
        2 => {
            let _ = read_bytes(input)?;
            Ok(())
        }
        5 => {
            if input.len() < 4 {
                return Err(CastError::Proto("truncated 32-bit field"));
            }
            *input = &input[4..];
            Ok(())
        }
        _ => Err(CastError::Proto("unsupported protobuf wire type")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Cursor;

    #[test]
    fn cast_message_round_trips_framed_and_skips_unknown_fields() {
        let msg = CastMessage::utf8(
            SENDER_ID,
            RECEIVER_ID,
            NS_RECEIVER,
            r#"{"type":"LAUNCH","requestId":1,"appId":"0F5096E8"}"#,
        );
        let mut wire = Vec::new();
        write_framed(&mut wire, &msg).unwrap();
        let decoded = read_framed(&mut Cursor::new(&wire)).unwrap();
        assert_eq!(decoded, msg);

        // Append unknown varint (field 15), 32-bit (field 16) and bytes (field 17).
        let mut extended = msg.encode();
        push_tag(&mut extended, 15, 0);
        push_varint(&mut extended, 999);
        push_tag(&mut extended, 16, 5);
        extended.extend_from_slice(&0x1234_5678u32.to_le_bytes());
        push_bytes_field(&mut extended, 17, b"future-extension");
        assert_eq!(CastMessage::decode(&extended).unwrap(), msg);
    }

    #[test]
    fn binary_payload_round_trips() {
        let msg = CastMessage {
            protocol_version: 0,
            source_id: "sender-0".into(),
            destination_id: "web-4".into(),
            namespace: NS_HEARTBEAT.into(),
            payload_type: PayloadType::Binary,
            payload_utf8: None,
            payload_binary: Some(vec![0xDE, 0xAD, 0xBE, 0xEF]),
        };
        assert_eq!(CastMessage::decode(&msg.encode()).unwrap(), msg);
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_decode_or_fail_cleanly(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = CastMessage::decode(&bytes);
        }

        #[test]
        fn arbitrary_utf8_messages_round_trip(
            src in "[a-z0-9-]{1,24}",
            dst in "[a-z0-9-]{1,24}",
            ns in "urn:x-cast:[a-z.]{3,32}",
            body in ".{0,256}",
        ) {
            let msg = CastMessage::utf8(src, dst, ns, body);
            prop_assert_eq!(CastMessage::decode(&msg.encode()).unwrap(), msg);
        }
    }
}
