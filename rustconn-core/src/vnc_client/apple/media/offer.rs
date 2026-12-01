use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::write::ZlibEncoder;
use flate2::{Compression, Decompress, FlushDecompress, Status};
use uuid::Uuid;

use super::audio::AudioPacketization;
use super::bplist::{BplistValue, decode_bplist00, encode_bplist00};
use super::{VncClientError, protocol_error};

const BLOB: &str = "avcMediaStreamNegotiatorMediaBlob";
const MODE: &str = "avcMediaStreamNegotiatorMode";
const SCREEN_MODE: i64 = 7;
const AUDIO_MODE: i64 = 8;
const MAX_PROTOBUF: usize = 1 << 18;
pub(super) const HEVC_PAYLOAD_TYPE: u8 = 100;
const PRIMARY_PAYLOAD_TYPE: u8 = 123;

pub(super) fn make_video_offer(ssrc: u32, call_id: Uuid) -> Result<Vec<u8>, VncClientError> {
    make_offer(SCREEN_MODE, ssrc, call_id, ntp_timestamp())
}

pub(super) fn make_audio_offer(ssrc: u32, call_id: Uuid) -> Result<Vec<u8>, VncClientError> {
    make_offer(AUDIO_MODE, ssrc, call_id, ntp_timestamp())
}

fn make_offer(
    mode: i64,
    ssrc: u32,
    call_id: Uuid,
    timestamp: u64,
) -> Result<Vec<u8>, VncClientError> {
    let mut compressed = ZlibEncoder::new(Vec::new(), Compression::best());
    compressed
        .write_all(&media_blob(mode, ssrc, timestamp).0)
        .map_err(|error| VncClientError::IoError(error.to_string()))?;
    let compressed = compressed
        .finish()
        .map_err(|error| VncClientError::IoError(error.to_string()))?;
    let mut endpoint = Proto::from_varints(&[(1, 0), (2, 1)]);
    endpoint.bytes(3, std::env::consts::ARCH.as_bytes());
    endpoint.bytes(4, env!("CARGO_PKG_VERSION").as_bytes());
    endpoint.bytes(5, std::env::consts::OS.as_bytes());
    encode_bplist00(&BplistValue::Dict(vec![
        (BLOB.into(), BplistValue::Data(compressed)),
        (MODE.into(), BplistValue::Int(mode)),
        (
            "avcMediaStreamOptionCallID".into(),
            BplistValue::AsciiString(call_id.to_string().to_ascii_uppercase()),
        ),
        (
            "avcMediaStreamOptionRemoteEndpointInfo".into(),
            BplistValue::Data(endpoint.0),
        ),
    ]))
}

fn ntp_timestamp() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    ((now.as_secs() + 2_208_988_800) << 32)
        | ((u64::from(now.subsec_nanos()) << 32) / 1_000_000_000)
}

fn media_blob(mode: i64, ssrc: u32, timestamp: u64) -> Proto {
    let mut blob = Proto::from_varints(&[(1, 1), (2, 1)]);
    if mode == SCREEN_MODE {
        let mut screen = Proto::from_varints(&[(1, u64::from(ssrc)), (2, 0)]);
        for (payload_type, rule_pairs, capabilities, format) in [
            (
                PRIMARY_PAYLOAD_TYPE,
                2,
                "FLS;MS:-1;LF:-1;LTR;CABAC;POS:0;EOD:1;HTS:2;RR:3;AR:16/9,5/8;XR:16/9,5/8;",
                1,
            ),
            (
                HEVC_PAYLOAD_TYPE,
                1,
                "FLS;LF:-1;POS:5;EOD:1;HTS:2;RR:3;POSE:4;AR:16/9,5/8;XR:16/9,5/8;",
                14,
            ),
        ] {
            let mut payload = Proto::from_varints(&[(1, u64::from(payload_type))]);
            for _ in 0..rule_pairs {
                for operation in [1, 2] {
                    let rule = Proto::from_varints(&[(1, 1), (2, operation), (3, 50_115), (4, 0)]);
                    payload.bytes(2, &rule.0);
                }
            }
            payload.bytes(3, capabilities.as_bytes());
            payload.varint(4, format);
            screen.bytes(3, &payload.0);
        }
        screen
            .0
            .extend(Proto::from_varints(&[(6, 1), (7, 1), (8, 63), (9, 1), (12, 1)]).0);
        blob.bytes(5, &screen.0);
    } else {
        let audio = Proto::from_varints(&[
            (1, u64::from(ssrc)),
            (2, 0),
            (3, 0),
            (4, 24_191),
            (5, 0),
            (6, 0),
        ]);
        blob.bytes(3, &audio.0);
    }
    blob.bytes(6, b"Viceroy 1.7.0");
    blob.varint(8, 0);
    for (legacy_mode, maximum, extended_mode) in [
        (4_074, 0, 16_384),
        (4, 6_500, 0),
        (0, 40_000_000, 12_288),
        (0, 60_000_000, 262_144),
        (0, 20_000_000, 98_304),
        (0, 100_000_000, 1_048_576),
        (0, 6_000_000, 131_072),
        (0, 75_000_000, 524_288),
        (16, 4_100, 0),
        (1, 299, 0),
    ] {
        let mut bandwidth = Proto::from_varints(&[(1, legacy_mode), (2, maximum)]);
        if extended_mode != 0 {
            bandwidth.varint(3, extended_mode);
        }
        blob.bytes(9, &bandwidth.0);
    }
    blob.0
        .extend(Proto::from_varints(&[(13, timestamp), (14, 2), (16, 0), (18, 1)]).0);
    blob
}

struct Proto(Vec<u8>);

impl Proto {
    fn from_varints(fields: &[(u64, u64)]) -> Self {
        let mut proto = Self(Vec::new());
        for &(field, value) in fields {
            proto.varint(field, value);
        }
        proto
    }

    fn varint(&mut self, field: u64, value: u64) {
        self.push_varint(field << 3);
        self.push_varint(value);
    }

    fn bytes(&mut self, field: u64, bytes: &[u8]) {
        self.push_varint((field << 3) | 2);
        self.push_varint(bytes.len() as u64);
        self.0.extend_from_slice(bytes);
    }

    fn push_varint(&mut self, mut value: u64) {
        while value >= 0x80 {
            self.0.push((value as u8 & 0x7f) | 0x80);
            value >>= 7;
        }
        self.0.push(value as u8);
    }
}

enum Field<'a> {
    Int(u64),
    Bytes(&'a [u8]),
    Ignored,
}

fn read_varint(bytes: &mut &[u8]) -> Result<u64, VncClientError> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = bytes.split_first().ok_or_else(invalid)?;
        *bytes = rest;
        if shift == 63 && byte > 1 {
            break;
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(invalid())
}

fn read_field<'a>(bytes: &mut &'a [u8]) -> Result<(u64, Field<'a>), VncClientError> {
    let key = read_varint(bytes)?;
    let field = key >> 3;
    if !(1..1 << 29).contains(&field) {
        return Err(invalid());
    }
    let value = match key & 7 {
        0 => Field::Int(read_varint(bytes)?),
        2 => {
            let len = usize::try_from(read_varint(bytes)?).map_err(|_| invalid())?;
            let (value, rest) = bytes.split_at_checked(len).ok_or_else(invalid)?;
            *bytes = rest;
            Field::Bytes(value)
        }
        wire @ (1 | 5) => {
            *bytes = bytes
                .get(if wire == 1 { 8.. } else { 4.. })
                .ok_or_else(invalid)?;
            Field::Ignored
        }
        _ => return Err(invalid()),
    };
    Ok((field, value))
}

fn decode_blob(wire: &[u8]) -> Result<Vec<u8>, VncClientError> {
    let BplistValue::Dict(properties) = decode_bplist00(wire)? else {
        return Err(invalid());
    };
    let (mut mode, mut compressed) = (None, None);
    for (key, value) in properties {
        match (key.as_str(), value) {
            (MODE, BplistValue::Int(value)) if mode.is_none() => mode = Some(value),
            (MODE, BplistValue::Uint(value)) if mode.is_none() => mode = i64::try_from(value).ok(),
            (BLOB, BplistValue::Data(value)) if compressed.is_none() => compressed = Some(value),
            (MODE | BLOB, _) => return Err(invalid()),
            _ => {}
        }
    }
    tracing::debug!(?mode, "Apple VNC media Answer negotiator mode");
    let compressed = compressed.ok_or_else(invalid)?;
    let mut blob = Vec::with_capacity(MAX_PROTOBUF);
    let mut zlib = Decompress::new(true);
    if zlib
        .decompress_vec(&compressed, &mut blob, FlushDecompress::Finish)
        .map_err(|_| invalid())?
        != Status::StreamEnd
        || zlib.total_in() != compressed.len() as u64
    {
        return Err(invalid());
    }
    Ok(blob)
}

pub(super) struct Answer {
    pub(super) video_ssrc: Option<u32>,
    pub(super) audio: Option<AudioAnswer>,
}

pub(super) struct AudioAnswer {
    pub(super) ssrc: Option<u32>,
    pub(super) packetization: AudioPacketization,
}

pub(super) fn parse_answer(body: &[u8]) -> Result<Answer, VncClientError> {
    let header_len = match body {
        [0, 1, 0, 2, ..] => 20,
        [0, 2, 0, 2, ..] => 18,
        _ => return Err(invalid()),
    };
    let (header, streams) = body.split_at_checked(header_len).ok_or_else(invalid)?;
    let audio_len = usize::from(u16::from_be_bytes([header[8], header[9]]));
    let video_len = usize::from(u16::from_be_bytes([header[10], header[11]]));
    tracing::debug!(audio_len, video_len, "Apple VNC media Answer lengths");
    if header[12..14] != [0, 0] {
        return Err(VncClientError::Unsupported(
            "Apple media answer contains a second video stream".into(),
        ));
    }
    if streams.len() != audio_len + video_len || video_len == 0 {
        return Err(invalid());
    }

    let (audio, video) = streams.split_at(audio_len);
    let video_blob = decode_blob(video)?;
    let video_ssrc = parse_stream_fields(stream_message(&mut video_blob.as_slice(), 5)?, true)?;
    let audio = match parse_audio_answer(audio) {
        Ok(audio) => Some(audio),
        Err(error) => {
            tracing::warn!(%error, "Apple media audio answer rejected");
            None
        }
    };
    Ok(Answer { video_ssrc, audio })
}

fn parse_audio_answer(body: &[u8]) -> Result<AudioAnswer, VncClientError> {
    let ssrc = if body.is_empty() {
        None
    } else {
        let blob = decode_blob(body)?;
        parse_stream_fields(stream_message(&mut blob.as_slice(), 3)?, false)?
    };
    Ok(AudioAnswer {
        ssrc,
        packetization: AudioPacketization::from_external_bundling(false),
    })
}

fn stream_message<'a>(bytes: &mut &'a [u8], expected: u64) -> Result<&'a [u8], VncClientError> {
    let mut stream = None;
    while !bytes.is_empty() {
        let (number, value) = read_field(bytes)?;
        if number == expected {
            let Field::Bytes(value) = value else {
                return Err(invalid());
            };
            if stream.replace(value).is_some() {
                return Err(VncClientError::Unsupported(
                    "Apple media answer contains multiple sources".into(),
                ));
            }
        }
    }
    stream.ok_or_else(invalid)
}

fn parse_stream_fields(mut stream: &[u8], video: bool) -> Result<Option<u32>, VncClientError> {
    let (mut ssrc, mut tiles, mut hdr_modes, mut hevc) = (None, None, None, false);
    while !stream.is_empty() {
        match read_field(&mut stream)? {
            (1, Field::Int(value)) if ssrc.is_none() => {
                ssrc = Some(u32::try_from(value).map_err(|_| invalid())?);
            }
            (3, Field::Bytes(mut payload)) if video => {
                while !payload.is_empty() {
                    let (number, value) = read_field(&mut payload)?;
                    if number == 1
                        && matches!(value, Field::Int(value) if value == u64::from(HEVC_PAYLOAD_TYPE))
                    {
                        hevc = true;
                    }
                }
            }
            (6, Field::Int(value)) if video && tiles.is_none() => tiles = Some(value),
            (6, Field::Int(value)) if !video => {
                tracing::debug!(sbr = value != 0, "Apple VNC negotiated audio capabilities");
            }
            (9, Field::Int(value)) if video && hdr_modes.is_none() => hdr_modes = Some(value),
            (1, _) => return Err(invalid()),
            (6 | 9, _) if video => return Err(invalid()),
            _ => {}
        }
    }
    if video {
        tracing::debug!(
            ?tiles,
            hevc,
            ?hdr_modes,
            "Apple VNC negotiated video capabilities"
        );
        if tiles.is_some_and(|count| count != 1)
            || !hevc
            || hdr_modes.is_some_and(|modes| modes & 1 == 0)
        {
            return Err(VncClientError::Unsupported(
                "Apple media answer is not single-source SDR HEVC".into(),
            ));
        }
    }
    Ok(ssrc.filter(|&ssrc| ssrc != 0))
}

fn invalid() -> VncClientError {
    protocol_error("Invalid Apple media negotiation payload")
}

#[cfg(test)]
mod tests {
    use super::{
        AUDIO_MODE, BplistValue, HEVC_PAYLOAD_TYPE, MODE, SCREEN_MODE, decode_blob,
        decode_bplist00, encode_bplist00, make_offer, media_blob, parse_answer,
        parse_stream_fields, stream_message,
    };
    use uuid::Uuid;

    #[test]
    fn single_source_codec_capabilities_match_apple() {
        let expected = hex::decode(concat!(
            "080010001a7f087b120a0801100118c387032000120a0801100218c387032000",
            "120a0801100118c387032000120a0801100218c3870320001a49464c533b",
            "4d533a2d313b4c463a2d313b4c54523b43414241433b504f533a303b45",
            "4f443a313b4854533a323b52523a333b41523a31362f392c352f383b58",
            "523a31362f392c352f383b20011a5e0864120a0801100118c387032000",
            "120a0801100218c3870320001a40464c533b4c463a2d313b504f533a35",
            "3b454f443a313b4854533a323b52523a333b504f53453a343b41523a31",
            "362f392c352f383b58523a31362f392c352f383b200e30013801403f48016001"
        ))
        .unwrap();
        let actual = media_blob(SCREEN_MODE, 0, 1).0;
        assert_eq!(stream_message(&mut actual.as_slice(), 5).unwrap(), expected);
        assert_eq!(HEVC_PAYLOAD_TYPE, 100);
    }

    #[test]
    fn negotiation_round_trip_and_answer_validation() {
        let uuid = Uuid::nil();
        let audio = make_offer(AUDIO_MODE, 9, uuid, 8).unwrap();
        let video = make_offer(SCREEN_MODE, 7, uuid, 8).unwrap();
        let blob = decode_blob(&video).unwrap();
        assert_eq!(blob, media_blob(SCREEN_MODE, 7, 8).0);

        let mut body = vec![0; 20];
        body[..4].copy_from_slice(&[0, 1, 0, 2]);
        body[8..10].copy_from_slice(&(audio.len() as u16).to_be_bytes());
        body[10..12].copy_from_slice(&(video.len() as u16).to_be_bytes());
        body.extend_from_slice(&audio);
        body.extend_from_slice(&video);
        let BplistValue::Dict(mut properties) = decode_bplist00(&video).unwrap() else {
            panic!("expected video settings dictionary");
        };
        properties.retain(|(key, _)| key != MODE);
        let video_answer = encode_bplist00(&BplistValue::Dict(properties)).unwrap();
        let mut short_header = body[..18].to_vec();
        short_header[1] = 2;
        short_header[10..12].copy_from_slice(&(video_answer.len() as u16).to_be_bytes());
        short_header.extend(audio);
        short_header.extend(video_answer);
        for wire in [&body, &short_header] {
            let answer = parse_answer(wire).unwrap();
            assert_eq!(answer.video_ssrc, Some(7));
            assert_eq!(answer.audio.unwrap().ssrc, Some(9));
        }
        let mut video_only = body[..20].to_vec();
        video_only[8..10].fill(0);
        let audio_len = usize::from(u16::from_be_bytes([body[8], body[9]]));
        video_only.extend_from_slice(&body[20 + audio_len..]);
        assert_eq!(parse_answer(&video_only).unwrap().audio.unwrap().ssrc, None);
        body[20] = 0;
        let answer = parse_answer(&body).unwrap();
        assert_eq!(answer.video_ssrc, Some(7));
        assert!(answer.audio.is_none());
        body[13] = 1;
        assert!(parse_answer(&body).is_err());
    }

    #[test]
    fn answer_may_omit_tiles_but_cannot_select_multiple_tiles() {
        let mut stream = vec![8, 7, 26, 2, 8, HEVC_PAYLOAD_TYPE, 72, 1];
        assert_eq!(parse_stream_fields(&stream, true).unwrap(), Some(7));
        stream.extend([48, 4]);
        assert!(parse_stream_fields(&stream, true).is_err());
    }
}
