use std::io::{ErrorKind, Read, Write};

use flate2::{Compression, bufread::ZlibDecoder, write::ZlibEncoder};

use super::super::{VncClientError, VncRect, VncScrollPhase};
use super::rect::FramebufferSpec;

pub(crate) const AUTO_UPDATE: u8 = 9;
pub(crate) const SELECT_DISPLAY: u8 = 0x0d;
pub(crate) const ENCRYPTED_INPUT: u8 = 0x10;
pub(crate) const SET_ENCRYPTION: u8 = 0x12;
pub(crate) const CLIPBOARD_NOTICE: u8 = 0x14;
pub(crate) const CLIPBOARD_ENABLE: u8 = 21;
const PRECISE_SCROLL: u8 = 23;
pub(crate) const VIRTUAL_DISPLAY: u8 = 29;
pub(crate) const PACKED_CLIPBOARD: u8 = 31;
pub(crate) const VIEWER_INFO: u8 = 0x21;
pub(crate) const MEDIA_CONTROL: i32 = 1010;
pub(crate) const ADAPTIVE_DCT: i32 = 1011;
pub(crate) const DISPLAY_INFO: i32 = -300;
pub(crate) const STREAM_OFFER: i32 = 1103;
pub(crate) const STREAM_ANSWER: i32 = -302;
pub(crate) const DISPLAY_INFO_2: i32 = 1105;
pub(crate) const MAX_CLIPBOARD_BYTES: usize = 100 * 1024 * 1024;

const EXTENDED_CLIPBOARD: i32 = -1_063_131_698;
const CLIPBOARD_TEXT: u32 = 1;
const CLIPBOARD_CAPS: u32 = 1 << 24;
const CLIPBOARD_REQUEST: u32 = 1 << 25;
const CLIPBOARD_NOTIFY: u32 = 1 << 27;
const CLIPBOARD_PROVIDE: u32 = 1 << 28;
const PLAIN_TEXT_UTI: &[u8] = b"public.utf8-plain-text";

pub(crate) struct AppleServerCapabilities {
    pub(crate) flags: u32,
    pub(crate) bitmap: [u8; 16],
    pub(crate) display_name: String,
}

impl AppleServerCapabilities {
    pub(crate) fn supports_server_command(&self, command: u8) -> bool {
        self.bitmap
            .get(usize::from(command >> 3))
            .is_some_and(|byte| byte & (0x80 >> (command & 7)) != 0)
    }

    pub(crate) fn announces_session_selection(&self) -> bool {
        self.flags & 0x04 != 0
    }

    pub(crate) fn observe_only(&self) -> bool {
        self.flags & 0x01 != 0
    }
}

pub(crate) fn parse_server_init_name(raw_name: &[u8]) -> AppleServerCapabilities {
    let (flags, bitmap, name) = match raw_name {
        [0, 0, a, b, c, d, bitmap @ ..] if bitmap.len() >= 16 => {
            let (bitmap, name) = bitmap.split_at(16);
            let mut commands = [0; 16];
            commands.copy_from_slice(bitmap);
            (u32::from_be_bytes([*a, *b, *c, *d]), commands, name)
        }
        _ => (0, [0; 16], raw_name),
    };
    AppleServerCapabilities {
        flags,
        bitmap,
        display_name: String::from_utf8_lossy(name).into_owned(),
    }
}

pub(crate) struct AppleDisplayInfo {
    pub(crate) id: u32,
    pub(crate) x: i32,
    pub(crate) y: i32,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) flags: u32,
}

pub(crate) fn parse_display_info(payload: &[u8; 24]) -> AppleDisplayInfo {
    let [id, x, y, width, height, flags] =
        std::array::from_fn(|field| std::array::from_fn(|byte| payload[4 * field + byte]));
    AppleDisplayInfo {
        id: u32::from_be_bytes(id),
        x: i32::from_be_bytes(x),
        y: i32::from_be_bytes(y),
        width: u32::from_be_bytes(width),
        height: u32::from_be_bytes(height),
        flags: u32::from_be_bytes(flags),
    }
}

pub(crate) fn encode_viewer_info(accepted_server_messages: &[u8]) -> Vec<u8> {
    let mut message = vec![0; 66];
    message[..6].copy_from_slice(&[VIEWER_INFO, 0, 0, 62, 0, 1]);
    for (bytes, value) in message[6..34]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([2u32, 6, 2, 0, 26, 3, 1])
    {
        bytes.copy_from_slice(&value.to_be_bytes());
    }
    for &kind in accepted_server_messages {
        message[34 + usize::from(kind >> 3)] |= 0x80 >> (kind & 7);
    }
    message
}

pub(crate) fn encode_select_display(display_id: Option<u32>) -> Vec<u8> {
    let mut message = vec![SELECT_DISPLAY, u8::from(display_id.is_none()), 0, 0];
    message.extend(display_id.unwrap_or(u32::MAX).to_be_bytes());
    message
}

pub(crate) fn encode_auto_update(interval_ms: i32, rect: VncRect) -> Vec<u8> {
    let mut message = vec![AUTO_UPDATE, 0, 0, 1];
    message.extend(interval_ms.to_be_bytes());
    append_rect(&mut message, rect);
    message
}

#[derive(Default)]
pub(super) struct AppleScrollAccumulator {
    point_remainder: [f64; 2],
    coarse_remainder: [i32; 2],
}

impl AppleScrollAccumulator {
    pub(super) fn encode(
        &mut self,
        x: u16,
        y: u16,
        delta: [f64; 2],
        phase: VncScrollPhase,
        is_continuous: bool,
    ) -> Vec<u8> {
        const POINTS_PER_STEP: i32 = 10;
        if phase == VncScrollPhase::Began {
            *self = Self::default();
        }
        let axes = std::array::from_fn(|axis| {
            if is_continuous {
                let points = delta[axis] + self.point_remainder[axis];
                let point = points as i32;
                self.point_remainder[axis] = points.fract();
                let accumulated = i64::from(self.coarse_remainder[axis]) + i64::from(point);
                let step = accumulated / i64::from(POINTS_PER_STEP);
                let encoded = ScrollAxis::new(step, point);
                self.coarse_remainder[axis] = if i64::from(encoded.coarse) == step {
                    (accumulated % i64::from(POINTS_PER_STEP)) as i32
                } else {
                    0
                };
                encoded
            } else {
                let steps = delta[axis].round() as i32;
                ScrollAxis::new(i64::from(steps), steps.saturating_mul(POINTS_PER_STEP))
            }
        });
        let wire_phase = match phase {
            VncScrollPhase::None => 0,
            VncScrollPhase::Began => 1,
            VncScrollPhase::Changed => 2,
            VncScrollPhase::Ended => 4,
        };
        if phase == VncScrollPhase::Ended {
            *self = Self::default();
        }
        let flags = if is_continuous { 6 } else { 2 };
        let gesture = is_continuous && wire_phase != 0;
        let mut wire = Vec::with_capacity(if gesture { 58 + 36 } else { 58 });
        wire.extend(encode_precise_scroll(axes, wire_phase, 0, flags, x, y));
        if gesture {
            let [horizontal, vertical] = axes;
            wire.extend(encode_gesture_scroll(
                [horizontal.point as f32, vertical.point as f32, 0.0],
                wire_phase,
                x,
                y,
            ));
        }
        wire
    }
}

#[derive(Clone, Copy)]
struct ScrollAxis {
    coarse: i16,
    fixed: i32,
    point: i32,
}

impl ScrollAxis {
    fn new(coarse: i64, point: i32) -> Self {
        Self {
            coarse: coarse.clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16,
            fixed: (i64::from(point).saturating_mul(65_536) / 10)
                .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
            point,
        }
    }
}

fn encode_precise_scroll(
    axes: [ScrollAxis; 2],
    phase: u32,
    momentum: u32,
    flags: u32,
    x: u16,
    y: u16,
) -> [u8; 58] {
    let mut message = [0; 58];
    message[..8].copy_from_slice(&[PRECISE_SCROLL, 0, 0, 54, 0, 1, 0, 11]);
    for (axis, delta) in axes.into_iter().enumerate() {
        message[8 + axis * 2..10 + axis * 2].copy_from_slice(&delta.coarse.to_be_bytes());
        message[14 + axis * 4..18 + axis * 4].copy_from_slice(&delta.fixed.to_be_bytes());
        message[26 + axis * 4..30 + axis * 4].copy_from_slice(&delta.point.to_be_bytes());
    }
    message[38..42].copy_from_slice(&phase.to_be_bytes());
    message[42..46].copy_from_slice(&momentum.to_be_bytes());
    message[49] = 1;
    message[50..54].copy_from_slice(&flags.to_be_bytes());
    message[54..56].copy_from_slice(&x.to_be_bytes());
    message[56..58].copy_from_slice(&y.to_be_bytes());
    message
}

fn encode_gesture_scroll(points: [f32; 3], phase: u32, x: u16, y: u16) -> [u8; 36] {
    let mut message = [0; 36];
    message[..8].copy_from_slice(&[PRECISE_SCROLL, 0, 0, 32, 0, 1, 0, 8]);
    for (bytes, point) in message[8..20].as_chunks_mut::<4>().0.iter_mut().zip(points) {
        *bytes = point.to_be_bytes();
    }
    message[20..24].copy_from_slice(&1u32.to_be_bytes());
    message[24..28].copy_from_slice(&phase.to_be_bytes());
    message[28..32].copy_from_slice(&0xe01c_0000u32.to_be_bytes());
    message[32..34].copy_from_slice(&x.to_be_bytes());
    message[34..36].copy_from_slice(&y.to_be_bytes());
    message
}
pub(crate) fn encode_virtual_display(pixel_width: u16, pixel_height: u16) -> Vec<u8> {
    let mut message = vec![VIRTUAL_DISPLAY, 0, 0, 192, 0, 1, 0, 1, 0, 0, 0, 0];
    let mut display = [0; 184];
    display[..2].copy_from_slice(&184u16.to_be_bytes());
    let name = b"RustConn Virtual Display";
    display[2..2 + name.len()].copy_from_slice(name);
    let point_width = pixel_width.div_ceil(2);
    let point_height = pixel_height.div_ceil(2);
    for (offset, value) in [
        (122, 1u32),
        (130, (f32::from(point_width) * (25.4 / 110.0)).to_bits()),
        (134, (f32::from(point_height) * (25.4 / 110.0)).to_bits()),
        (138, 8192),
        (142, 8192),
        (150, 7),
        (156, u32::from(pixel_width)),
        (160, u32::from(pixel_height)),
        (164, u32::from(point_width)),
        (168, u32::from(point_height)),
    ] {
        display[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }
    display[155] = 1;
    display[172..180].copy_from_slice(&60f64.to_be_bytes());
    message.extend(display);
    message
}

pub(crate) fn encode_curtain_mode(enabled: bool) -> Vec<u8> {
    vec![12, 0, 0, u8::from(!enabled), 0, 0]
}

pub(crate) fn encode_apple_clipboard_enable(enabled: bool) -> Vec<u8> {
    vec![
        CLIPBOARD_ENABLE,
        0,
        0,
        if enabled { 1 } else { 2 },
        0,
        0,
        0,
        0,
    ]
}

pub(crate) fn encode_apple_clipboard_request(request_id: u32) -> Vec<u8> {
    let mut message = vec![11, 0, 0, 0];
    message.extend(request_id.to_be_bytes());
    message
}

pub(crate) fn encode_apple_clipboard_text(text: &str) -> Result<Vec<u8>, VncClientError> {
    let scrap_len = text.len().saturating_add(20 + PLAIN_TEXT_UTI.len());
    if scrap_len > MAX_CLIPBOARD_BYTES {
        return Err(clipboard_error());
    }
    let mut compressor = ZlibEncoder::new(Vec::new(), Compression::default());
    compressor.write_all(&1u32.to_be_bytes())?;
    compressor.write_all(&(PLAIN_TEXT_UTI.len() as u32).to_be_bytes())?;
    compressor.write_all(PLAIN_TEXT_UTI)?;
    compressor.write_all(&[0; 8])?;
    compressor.write_all(&(text.len() as u32).to_be_bytes())?;
    compressor.write_all(text.as_bytes())?;
    compressor.flush()?;
    let compressed = compressor.get_ref();
    if compressed.len() > 7 * 1024 * 1024 {
        return Err(clipboard_error());
    }

    let mut message = Vec::with_capacity(16 + compressed.len());
    message.extend([PACKED_CLIPBOARD, 0, 0, 0, 0, 0, 0, 0]);
    message.extend((scrap_len as u32).to_be_bytes());
    message.extend((compressed.len() as u32).to_be_bytes());
    message.extend_from_slice(compressed);
    Ok(message)
}

pub(crate) fn parse_apple_clipboard_text(
    compressed: &[u8],
    uncompressed_len: usize,
) -> Result<Option<String>, VncClientError> {
    if uncompressed_len == 0 && compressed.is_empty() {
        return Ok(None);
    }
    if uncompressed_len > MAX_CLIPBOARD_BYTES || compressed.len() > MAX_CLIPBOARD_BYTES {
        return Err(clipboard_error());
    }
    let scrap = inflate_clipboard(compressed, Some(uncompressed_len))?;
    let mut cursor = scrap.as_slice();
    while !cursor.is_empty() {
        let count = take_clipboard_u32(&mut cursor)?;
        if count > 4096 {
            return Err(clipboard_error());
        }
        for _ in 0..count {
            let mut format = text_format(take_clipboard_bytes(&mut cursor)?);
            let _flags = take_clipboard_u32(&mut cursor)?;
            let tags = take_clipboard_u32(&mut cursor)?;
            if tags > 4096 {
                return Err(clipboard_error());
            }
            for _ in 0..tags {
                let _kind = take_clipboard_bytes(&mut cursor)?;
                let name = take_clipboard_bytes(&mut cursor)?;
                format = format.or_else(|| text_format(name));
            }
            let data = take_clipboard_bytes(&mut cursor)?;
            match format {
                Some(TextFormat::Utf8) => return Ok(Some(decode_cut_text(data))),
                Some(TextFormat::Utf16) if data.len().is_multiple_of(2) => {
                    let (little_endian, data) = data.strip_prefix(&[0xff, 0xfe]).map_or_else(
                        || (false, data.strip_prefix(&[0xfe, 0xff]).unwrap_or(data)),
                        |data| (true, data),
                    );
                    let from_bytes = if little_endian {
                        u16::from_le_bytes
                    } else {
                        u16::from_be_bytes
                    };
                    let units: Vec<_> = data
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|&unit| from_bytes(unit))
                        .collect();
                    if let Ok(text) = String::from_utf16(&units) {
                        return Ok(Some(text));
                    }
                }
                _ => {}
            }
        }
    }
    Ok(None)
}

pub(crate) fn parse_extended_clipboard_text(
    payload: &[u8],
) -> Result<Option<String>, VncClientError> {
    let Some((flags, compressed)) = payload.split_first_chunk::<4>() else {
        return Err(clipboard_error());
    };
    let flags = u32::from_be_bytes(*flags);
    if flags & CLIPBOARD_CAPS != 0
        || flags & (CLIPBOARD_PROVIDE | CLIPBOARD_TEXT) != CLIPBOARD_PROVIDE | CLIPBOARD_TEXT
    {
        return Ok(None);
    }
    let stream = inflate_clipboard(compressed, None)?;
    let text = take_clipboard_bytes(&mut stream.as_slice())?;
    Ok(Some(
        String::from_utf8_lossy(text)
            .trim_end_matches('\0')
            .replace("\r\n", "\n"),
    ))
}

pub(crate) fn extended_clipboard_reply(payload: &[u8]) -> Option<Vec<u8>> {
    let (flags, body) = payload.split_first_chunk::<4>()?;
    let flags = u32::from_be_bytes(*flags);
    if flags & CLIPBOARD_CAPS != 0 {
        if body.len() != (flags & 0xffff).count_ones() as usize * 4 {
            return None;
        }
        let mut reply = vec![6, 0, 0, 0];
        reply.extend((-8i32).to_be_bytes());
        reply.extend(
            (CLIPBOARD_CAPS | CLIPBOARD_REQUEST | CLIPBOARD_PROVIDE | CLIPBOARD_TEXT).to_be_bytes(),
        );
        reply.extend([0; 4]);
        Some(reply)
    } else if flags & (CLIPBOARD_NOTIFY | CLIPBOARD_TEXT) == CLIPBOARD_NOTIFY | CLIPBOARD_TEXT {
        let mut reply = vec![6, 0, 0, 0];
        reply.extend((-4i32).to_be_bytes());
        reply.extend((CLIPBOARD_REQUEST | CLIPBOARD_TEXT).to_be_bytes());
        Some(reply)
    } else {
        None
    }
}

pub(crate) fn decode_cut_text(bytes: &[u8]) -> String {
    std::str::from_utf8(bytes).map_or_else(
        |_| bytes.iter().map(|&byte| char::from(byte)).collect(),
        str::to_owned,
    )
}

pub(crate) fn bgra_framebuffer(width: u16, height: u16) -> FramebufferSpec {
    FramebufferSpec {
        width,
        height,
        bpp: 32,
        depth: 24,
        big_endian: false,
        true_color: true,
        red_max: 255,
        green_max: 255,
        blue_max: 255,
        red_shift: 16,
        green_shift: 8,
        blue_shift: 0,
    }
}

pub(crate) fn encode_set_pixel_format(fb: &FramebufferSpec) -> [u8; 20] {
    let mut message = [0; 20];
    message[4..8].copy_from_slice(&[
        fb.bpp,
        fb.depth,
        u8::from(fb.big_endian),
        u8::from(fb.true_color),
    ]);
    message[8..10].copy_from_slice(&fb.red_max.to_be_bytes());
    message[10..12].copy_from_slice(&fb.green_max.to_be_bytes());
    message[12..14].copy_from_slice(&fb.blue_max.to_be_bytes());
    message[14..17].copy_from_slice(&[fb.red_shift, fb.green_shift, fb.blue_shift]);
    message
}

pub(crate) fn encode_set_encodings(
    hp_enabled: bool,
    stream_encryption: bool,
    clipboard_enabled: bool,
) -> Vec<u8> {
    let mut encodings = vec![
        ADAPTIVE_DCT,
        16,
        6,
        1,
        0,
        -239,
        -240,
        -224,
        -223,
        -308,
        DISPLAY_INFO,
        DISPLAY_INFO_2,
        -267,
    ];
    if hp_enabled {
        encodings.insert(0, MEDIA_CONTROL);
        encodings.extend([STREAM_ANSWER, STREAM_OFFER]);
    } else if stream_encryption {
        encodings.push(STREAM_OFFER);
    }
    if clipboard_enabled {
        encodings.push(EXTENDED_CLIPBOARD);
    }
    let mut message = vec![2, 0];
    message.extend((encodings.len() as u16).to_be_bytes());
    for encoding in encodings {
        message.extend(encoding.to_be_bytes());
    }
    message
}

pub(crate) fn encode_framebuffer_update_request(incremental: bool, rect: VncRect) -> Vec<u8> {
    let mut message = vec![3, u8::from(incremental)];
    append_rect(&mut message, rect);
    message
}

pub(crate) fn encode_key_event(keysym: u32, pressed: bool) -> [u8; 8] {
    let mut message = [4, u8::from(pressed), 0, 0, 0, 0, 0, 0];
    message[4..].copy_from_slice(&keysym.to_be_bytes());
    message
}

pub(crate) fn encode_pointer_event(x: u16, y: u16, buttons: u8) -> [u8; 6] {
    let mut message = [5, buttons, 0, 0, 0, 0];
    message[2..4].copy_from_slice(&x.to_be_bytes());
    message[4..].copy_from_slice(&y.to_be_bytes());
    message
}

pub(crate) fn encode_client_cut_text(text: &str) -> Result<Vec<u8>, VncClientError> {
    if text.len() > MAX_CLIPBOARD_BYTES {
        return Err(clipboard_error());
    }
    let mut message = vec![6, 0, 0, 0];
    message.extend((text.len() as u32).to_be_bytes());
    message.extend_from_slice(text.as_bytes());
    Ok(message)
}

pub(crate) fn encode_set_encryption() -> [u8; 12] {
    [SET_ENCRYPTION, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 1]
}

fn append_rect(message: &mut Vec<u8>, rect: VncRect) {
    for field in [rect.x, rect.y, rect.width, rect.height] {
        message.extend(field.to_be_bytes());
    }
}

fn clipboard_error() -> VncClientError {
    VncClientError::ProtocolError("Invalid VNC clipboard payload".into())
}

fn inflate_clipboard(
    compressed: &[u8],
    expected_len: Option<usize>,
) -> Result<Vec<u8>, VncClientError> {
    let limit = expected_len.unwrap_or(MAX_CLIPBOARD_BYTES);
    let mut output = Vec::new();
    let result = ZlibDecoder::new(compressed)
        .take((limit + 1) as u64)
        .read_to_end(&mut output);
    if let Err(error) = result
        && !(error.kind() == ErrorKind::UnexpectedEof
            && expected_len == Some(output.len())
            && compressed.ends_with(&[0, 0, 0xff, 0xff]))
    {
        return Err(clipboard_error());
    }
    if output.len() > limit || expected_len.is_some_and(|size| size != output.len()) {
        return Err(clipboard_error());
    }
    Ok(output)
}

fn take_clipboard_u32(cursor: &mut &[u8]) -> Result<u32, VncClientError> {
    let (bytes, rest) = cursor
        .split_first_chunk::<4>()
        .ok_or_else(clipboard_error)?;
    *cursor = rest;
    Ok(u32::from_be_bytes(*bytes))
}

fn take_clipboard_bytes<'a>(cursor: &mut &'a [u8]) -> Result<&'a [u8], VncClientError> {
    let length = take_clipboard_u32(cursor)? as usize;
    let (bytes, rest) = cursor
        .split_at_checked(length)
        .ok_or_else(clipboard_error)?;
    *cursor = rest;
    Ok(bytes)
}

enum TextFormat {
    Utf8,
    Utf16,
}

fn text_format(name: &[u8]) -> Option<TextFormat> {
    match name {
        PLAIN_TEXT_UTI
        | b"public.plain-text"
        | b"NSStringPboardType"
        | b"text/plain"
        | b"text/plain;charset=utf-8" => Some(TextFormat::Utf8),
        b"public.utf16-plain-text" => Some(TextFormat::Utf16),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_init_name_prefix_is_conditional() {
        let mut data = vec![0, 0, 0, 0, 0, 5];
        let mut bitmap = [0; 16];
        bitmap[usize::from(PRECISE_SCROLL / 8)] = 1;
        data.extend(bitmap);
        data.extend(b"Desktop");
        let capabilities = parse_server_init_name(&data);
        assert_eq!(capabilities.flags, 5);
        assert_eq!(capabilities.bitmap, bitmap);
        assert_eq!(capabilities.display_name, "Desktop");
        assert!(capabilities.announces_session_selection());
        assert!(capabilities.observe_only());
        assert!(capabilities.supports_server_command(PRECISE_SCROLL));
        assert!(!capabilities.supports_server_command(128));

        for raw in [
            &b"Desktop"[..],
            b"\0\0short",
            b"Long plain desktop name without a prefix",
        ] {
            let capabilities = parse_server_init_name(raw);
            assert_eq!(capabilities.flags, 0);
            assert_eq!(capabilities.bitmap, [0; 16]);
            assert_eq!(capabilities.display_name.as_bytes(), raw);
        }
    }

    #[test]
    fn viewer_info_has_native_header_and_msb_bitmap() {
        let data = encode_viewer_info(&[0, 7, 8, 20, 31, 255]);
        let mut expected = vec![0x21, 0, 0, 62, 0, 1];
        for value in [2u32, 6, 2, 0, 26, 3, 1] {
            expected.extend(value.to_be_bytes());
        }
        let mut bitmap = [0; 32];
        bitmap[..4].copy_from_slice(&[0x81, 0x80, 0x08, 0x01]);
        bitmap[31] = 0x01;
        expected.extend(bitmap);
        assert_eq!(data.len(), 66);
        assert_eq!(data, expected);
    }

    #[test]
    fn display_selection_and_metadata_use_network_order() {
        assert_eq!(
            encode_select_display(Some(0x1234_5678)),
            [0x0d, 0, 0, 0, 0x12, 0x34, 0x56, 0x78]
        );
        assert_eq!(
            encode_select_display(None),
            [0x0d, 1, 0, 0, 0xff, 0xff, 0xff, 0xff]
        );
        let mut payload = [0; 24];
        for (field, value) in payload
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip([4i32, -256, 17, 1920, 1080, 3])
        {
            field.copy_from_slice(&value.to_be_bytes());
        }
        let display = parse_display_info(&payload);
        assert_eq!(
            (
                display.id,
                display.x,
                display.y,
                display.width,
                display.height,
                display.flags
            ),
            (4, -256, 17, 1920, 1080, 3)
        );
    }

    #[test]
    fn curtain_and_precise_scroll_layout() {
        assert_eq!(encode_curtain_mode(true), [12, 0, 0, 0, 0, 0]);
        assert_eq!(encode_curtain_mode(false), [12, 0, 0, 1, 0, 0]);
        let mut scroll = AppleScrollAccumulator::default();
        assert_eq!(
            scroll.encode(0x1234, 0x5678, [5.0, -7.0], VncScrollPhase::None, false),
            [
                0x17, 0, 0, 54, 0, 1, 0, 11, 0, 5, 0xff, 0xf9, 0, 0, 0, 5, 0, 0, 0xff, 0xf9, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 50, 0xff, 0xff, 0xff, 0xba, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 1, 0, 0, 0, 2, 0x12, 0x34, 0x56, 0x78,
            ]
        );
        assert_eq!(
            scroll.encode(0, 0, [6.75, -6.75], VncScrollPhase::Changed, true)[8..12],
            [0; 4]
        );
        let data = scroll.encode(0x1234, 0x5678, [3.5, -3.5], VncScrollPhase::Changed, true);
        assert_eq!(
            data[..58],
            [
                0x17, 0, 0, 54, 0, 1, 0, 11, 0, 1, 0xff, 0xff, 0, 0, 0, 0, 0x66, 0x66, 0xff, 0xff,
                0x99, 0x9a, 0, 0, 0, 0, 0, 0, 0, 4, 0xff, 0xff, 0xff, 0xfc, 0, 0, 0, 0, 0, 0, 0, 2,
                0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 6, 0x12, 0x34, 0x56, 0x78,
            ]
        );
        assert_eq!(
            data[58..],
            [
                0x17, 0, 0, 32, 0, 1, 0, 8, 0x40, 0x80, 0, 0, 0xc0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 2, 0xe0, 0x1c, 0, 0, 0x12, 0x34, 0x56, 0x78,
            ]
        );
        for (phase, wire_phase) in [(VncScrollPhase::Began, 1), (VncScrollPhase::Ended, 4)] {
            let mut scroll = AppleScrollAccumulator::default();
            scroll.encode(0, 0, [9.75, -9.75], VncScrollPhase::Changed, true);
            let boundary = scroll.encode(0, 0, [0.0; 2], phase, true);
            assert_eq!(boundary.len(), 94);
            assert_eq!(boundary[8..38], [0; 30]);
            assert_eq!(boundary[38..42], [0, 0, 0, wire_phase]);
            assert_eq!(boundary[82..86], [0, 0, 0, wire_phase]);
            let next = scroll.encode(0, 0, [1.25, -1.25], VncScrollPhase::Changed, true);
            assert_eq!(next[8..12], [0; 4]);
            assert_eq!(next[14..18], 6553_i32.to_be_bytes());
            assert_eq!(next[18..22], (-6553_i32).to_be_bytes());
            assert_eq!(next[26..34], [0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff]);
        }
        let mut scroll = AppleScrollAccumulator::default();
        let clamped = scroll.encode(0, 0, [327_689.0, -327_699.0], VncScrollPhase::Changed, true);
        assert_eq!(clamped[8..12], [0x7f, 0xff, 0x80, 0]);
        let next = scroll.encode(0, 0, [1.0, -1.0], VncScrollPhase::Changed, true);
        assert_eq!(next[8..12], [0; 4]);
    }

    #[test]
    fn apple_clipboard_text_round_trips_sync_flush() {
        assert_eq!(
            encode_apple_clipboard_enable(true),
            [21, 0, 0, 1, 0, 0, 0, 0]
        );
        assert_eq!(
            encode_apple_clipboard_enable(false),
            [21, 0, 0, 2, 0, 0, 0, 0]
        );
        assert_eq!(
            encode_apple_clipboard_request(0x1234_5678),
            [11, 0, 0, 0, 0x12, 0x34, 0x56, 0x78]
        );
        let text = "Вітаю";
        let message = encode_apple_clipboard_text(text).unwrap();
        assert_eq!(&message[..8], &[31, 0, 0, 0, 0, 0, 0, 0]);
        let size = u32::from_be_bytes(message[8..12].try_into().unwrap()) as usize;
        let compressed = &message[16..];
        assert_eq!(
            u32::from_be_bytes(message[12..16].try_into().unwrap()) as usize,
            compressed.len()
        );
        assert_eq!(
            parse_apple_clipboard_text(compressed, size)
                .unwrap()
                .as_deref(),
            Some(text)
        );
        assert!(parse_apple_clipboard_text(compressed, size - 1).is_err());
    }

    #[test]
    fn extended_clipboard_extracts_text_and_requests_notified_text() {
        let mut compressor = ZlibEncoder::new(Vec::new(), Compression::default());
        compressor.write_all(b"\0\0\0\x05a\r\nb\0").unwrap();
        let mut payload = (CLIPBOARD_PROVIDE | CLIPBOARD_TEXT).to_be_bytes().to_vec();
        payload.extend(compressor.finish().unwrap());
        assert_eq!(
            parse_extended_clipboard_text(&payload).unwrap().as_deref(),
            Some("a\nb")
        );
        let notify = (CLIPBOARD_NOTIFY | CLIPBOARD_TEXT).to_be_bytes();
        assert_eq!(parse_extended_clipboard_text(&notify).unwrap(), None);
        assert_eq!(
            extended_clipboard_reply(&notify).unwrap(),
            [6, 0, 0, 0, 0xff, 0xff, 0xff, 0xfc, 2, 0, 0, 1]
        );
    }
}
