use flate2::{Decompress, FlushDecompress, Status};

use super::super::{VncClientError, VncClientEvent, VncRect};
use super::{adaptive_dct::AppleAdaptiveDctDecoder, record::AppleStream};

const MAX_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;
const MAX_FRAME_BYTES: usize = 128 * 1024 * 1024;
const MAX_INFLATED_BYTES: usize = 192 * 1024 * 1024;
const ZRLE_TILE: usize = 64;

pub(crate) struct FramebufferSpec {
    pub(crate) width: u16,
    pub(crate) height: u16,
    pub(crate) bpp: u8,
    pub(crate) depth: u8,
    pub(crate) big_endian: bool,
    pub(crate) true_color: bool,
    pub(crate) red_max: u16,
    pub(crate) green_max: u16,
    pub(crate) blue_max: u16,
    pub(crate) red_shift: u8,
    pub(crate) green_shift: u8,
    pub(crate) blue_shift: u8,
}

pub(crate) enum RectOutput {
    Event(VncClientEvent),
    None,
}

pub(crate) struct RectDecoder {
    zlib: Decompress,
    zrle: Decompress,
    dct: AppleAdaptiveDctDecoder,
}

impl RectDecoder {
    pub(crate) fn new() -> Self {
        Self {
            zlib: Decompress::new(true),
            zrle: Decompress::new(true),
            dct: AppleAdaptiveDctDecoder::new(),
        }
    }

    pub(crate) fn reset_for_size(&mut self, width: u16, height: u16) {
        self.dct.reset(width, height);
    }

    pub(crate) async fn read_and_decode(
        &mut self,
        stream: &mut AppleStream,
        encoding: i32,
        rect: VncRect,
        fb: &FramebufferSpec,
    ) -> Result<RectOutput, VncClientError> {
        match encoding {
            -223 => {
                frame_bytes(rect.width, rect.height)?;
                self.reset_for_size(rect.width, rect.height);
                return Ok(RectOutput::Event(VncClientEvent::ResolutionChanged {
                    width: u32::from(rect.width),
                    height: u32::from(rect.height),
                }));
            }
            -239 | -240 => {
                let data = read_cursor(stream, rect, fb, encoding == -240).await?;
                return Ok(RectOutput::Event(VncClientEvent::CursorUpdate {
                    rect,
                    data,
                }));
            }
            0 | 1 | 6 | 16 | 1011 => {}
            _ => {
                return Err(protocol_error(format!(
                    "Unsupported RFB rectangle encoding {encoding}"
                )));
            }
        }

        frame_bytes(fb.width, fb.height)?;
        self.dct.reset(fb.width, fb.height);
        let pixels = frame_bytes(rect.width, rect.height)? / 4;
        let data = match encoding {
            1 => {
                let src = VncRect::new(
                    stream.read_u16_be().await?,
                    stream.read_u16_be().await?,
                    rect.width,
                    rect.height,
                );
                self.dct.copy_rect(src, rect)?;
                return Ok(RectOutput::Event(VncClientEvent::CopyRect {
                    dst: rect,
                    src,
                }));
            }
            1011 => {
                let payload = read_payload(stream).await?;
                return Ok(match self.dct.decode_rect(rect, &payload)? {
                    Some(data) => RectOutput::Event(VncClientEvent::FrameUpdate { rect, data }),
                    None => RectOutput::None,
                });
            }
            _ => {
                let format = PixelFormat::try_from(fb)?;
                match encoding {
                    0 => {
                        let bytes = read_bytes(stream, pixels * format.bytes).await?;
                        format.to_bgra(&bytes)
                    }
                    6 => {
                        let compressed = read_payload(stream).await?;
                        let expected = pixels * format.bytes;
                        let bytes = inflate(&mut self.zlib, &compressed, expected)?;
                        if bytes.len() != expected {
                            return Err(protocol_error(
                                "Zlib rectangle has the wrong decoded length",
                            ));
                        }
                        format.to_bgra(&bytes)
                    }
                    _ => {
                        let compressed = read_payload(stream).await?;
                        let tile_count = usize::from(rect.width).div_ceil(ZRLE_TILE)
                            * usize::from(rect.height).div_ceil(ZRLE_TILE);
                        let cpixel = format.cpixel_bytes();
                        let limit = pixels * (cpixel + 1) + tile_count * (1 + 127 * cpixel);
                        let bytes = inflate(&mut self.zrle, &compressed, limit)?;
                        format.decode_zrle(&bytes, rect, pixels * 4)?
                    }
                }
            }
        };
        self.dct.update_rect(rect, &data)?;
        Ok(RectOutput::Event(VncClientEvent::FrameUpdate {
            rect,
            data,
        }))
    }
}

pub(super) fn protocol_error(detail: impl Into<String>) -> VncClientError {
    VncClientError::ProtocolError(detail.into())
}

pub(super) fn frame_bytes(width: u16, height: u16) -> Result<usize, VncClientError> {
    usize::from(width)
        .checked_mul(usize::from(height))
        .and_then(|pixels| pixels.checked_mul(4))
        .filter(|&bytes| bytes <= MAX_FRAME_BYTES)
        .ok_or_else(|| protocol_error("RFB framebuffer exceeds the size limit"))
}

async fn read_bytes(stream: &mut AppleStream, len: usize) -> Result<Vec<u8>, VncClientError> {
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn read_payload(stream: &mut AppleStream) -> Result<Vec<u8>, VncClientError> {
    let len = stream.read_u32_be().await? as usize;
    if len > MAX_PAYLOAD_BYTES {
        return Err(protocol_error(
            "RFB rectangle payload exceeds the size limit",
        ));
    }
    read_bytes(stream, len).await
}

fn inflate(stream: &mut Decompress, input: &[u8], limit: usize) -> Result<Vec<u8>, VncClientError> {
    if input.is_empty() {
        return Err(protocol_error("Empty zlib rectangle payload"));
    }
    if limit > MAX_INFLATED_BYTES {
        return Err(protocol_error(
            "Zlib rectangle exceeds the decoded size limit",
        ));
    }
    let mut output = vec![0; limit + 1];
    let (start_in, start_out) = (stream.total_in(), stream.total_out());
    let (mut consumed, mut produced) = (0, 0);
    loop {
        let status = stream
            .decompress(
                &input[consumed..],
                &mut output[produced..],
                FlushDecompress::Sync,
            )
            .map_err(|err| protocol_error(format!("Invalid zlib rectangle: {err}")))?;
        let next_in = (stream.total_in() - start_in) as usize;
        let next_out = (stream.total_out() - start_out) as usize;
        if next_out > limit {
            return Err(protocol_error(
                "Zlib rectangle exceeds its decoded size limit",
            ));
        }
        if status == Status::StreamEnd {
            if next_in != input.len() {
                return Err(protocol_error("Trailing bytes after the zlib stream"));
            }
            stream.reset(true);
        }
        if next_in == input.len() {
            output.truncate(next_out);
            return Ok(output);
        }
        if (next_in, next_out) == (consumed, produced) {
            return Err(protocol_error("Zlib rectangle inflater stalled"));
        }
        (consumed, produced) = (next_in, next_out);
    }
}

struct PixelFormat {
    bytes: usize,
    big_endian: bool,
    channels: [(u32, u8); 3],
    compact_start: Option<usize>,
}

impl TryFrom<&FramebufferSpec> for PixelFormat {
    type Error = VncClientError;

    fn try_from(fb: &FramebufferSpec) -> Result<Self, Self::Error> {
        if !fb.true_color || !matches!(fb.bpp, 8 | 16 | 32) || fb.depth == 0 || fb.depth > fb.bpp {
            return Err(protocol_error("Unsupported RFB pixel format"));
        }
        let channels = [
            (u32::from(fb.blue_max), fb.blue_shift),
            (u32::from(fb.green_max), fb.green_shift),
            (u32::from(fb.red_max), fb.red_shift),
        ];
        let mut used = 0;
        for (max, shift) in channels {
            if max == 0 || !(max + 1).is_power_of_two() || shift >= fb.bpp {
                return Err(protocol_error("Invalid RFB color channel"));
            }
            let mask = u64::from(max) << shift;
            if mask >= (1_u64 << fb.bpp) || used & mask != 0 {
                return Err(protocol_error(
                    "RFB color channel overlaps or exceeds pixel width",
                ));
            }
            used |= mask;
        }
        let compact_start = if fb.bpp == 32 && fb.depth <= 24 {
            if used <= 0x00ff_ffff {
                Some(usize::from(fb.big_endian))
            } else if used.trailing_zeros() >= 8 {
                Some(usize::from(!fb.big_endian))
            } else {
                None
            }
        } else {
            None
        };
        Ok(Self {
            bytes: usize::from(fb.bpp / 8),
            big_endian: fb.big_endian,
            channels,
            compact_start,
        })
    }
}

impl PixelFormat {
    fn cpixel_bytes(&self) -> usize {
        if self.compact_start.is_some() {
            3
        } else {
            self.bytes
        }
    }

    fn pixel(&self, bytes: &[u8]) -> [u8; 4] {
        let mut packed = [0; 4];
        let start = if bytes.len() == 3 {
            self.compact_start.unwrap_or_default()
        } else if self.big_endian {
            4 - bytes.len()
        } else {
            0
        };
        packed[start..start + bytes.len()].copy_from_slice(bytes);
        let value = if self.big_endian {
            u32::from_be_bytes(packed)
        } else {
            u32::from_le_bytes(packed)
        };
        let mut bgra = [255; 4];
        for (output, (max, shift)) in bgra.iter_mut().zip(self.channels) {
            *output = ((((value >> shift) & max) * 255 + max / 2) / max) as u8;
        }
        bgra
    }

    fn to_bgra(&self, bytes: &[u8]) -> Vec<u8> {
        bytes
            .chunks_exact(self.bytes)
            .flat_map(|pixel| self.pixel(pixel))
            .collect()
    }

    fn read_cpixel(&self, input: &mut &[u8]) -> Result<[u8; 4], VncClientError> {
        Ok(self.pixel(take(input, self.cpixel_bytes())?))
    }

    fn decode_zrle(
        &self,
        mut input: &[u8],
        rect: VncRect,
        output_len: usize,
    ) -> Result<Vec<u8>, VncClientError> {
        let (width, height) = (usize::from(rect.width), usize::from(rect.height));
        let mut out = vec![0; output_len];
        let mut tile = [[0; 4]; ZRLE_TILE * ZRLE_TILE];
        for y in (0..height).step_by(ZRLE_TILE) {
            for x in (0..width).step_by(ZRLE_TILE) {
                let w = (width - x).min(ZRLE_TILE);
                let h = (height - y).min(ZRLE_TILE);
                self.decode_zrle_tile(&mut input, &mut tile[..w * h], w)?;
                for (row, pixels) in tile[..w * h].chunks_exact(w).enumerate() {
                    let offset = ((y + row) * width + x) * 4;
                    out[offset..offset + w * 4].copy_from_slice(pixels.as_flattened());
                }
            }
        }
        if !input.is_empty() {
            return Err(protocol_error("Trailing bytes in ZRLE rectangle"));
        }
        Ok(out)
    }

    fn decode_zrle_tile(
        &self,
        input: &mut &[u8],
        tile: &mut [[u8; 4]],
        width: usize,
    ) -> Result<(), VncClientError> {
        let encoding = take(input, 1)?[0];
        let count = match encoding {
            0 | 128 => 0,
            1..=16 => usize::from(encoding),
            130..=255 => usize::from(encoding - 128),
            _ => return Err(protocol_error("Invalid ZRLE tile subencoding")),
        };
        let mut colors = [[0; 4]; 127];
        let palette = &mut colors[..count];
        for color in &mut *palette {
            *color = self.read_cpixel(input)?;
        }
        match encoding {
            0 => {
                for pixel in tile {
                    *pixel = self.read_cpixel(input)?;
                }
            }
            1 => tile.fill(palette[0]),
            2..=16 => {
                let bits = if count == 2 {
                    1
                } else if count <= 4 {
                    2
                } else {
                    4
                };
                let index_mask = (1 << bits) - 1;
                let indices_per_byte = 8 / bits;
                for row in tile.chunks_exact_mut(width) {
                    for chunk in row.chunks_mut(indices_per_byte) {
                        let packed = take(input, 1)?[0];
                        for (column, pixel) in chunk.iter_mut().enumerate() {
                            let index = (packed >> (8 - (column + 1) * bits)) & index_mask;
                            *pixel = palette_color(palette, index)?;
                        }
                    }
                }
            }
            _ => {
                let mut offset = 0;
                while offset < tile.len() {
                    let (color, has_run) = if encoding == 128 {
                        (self.read_cpixel(input)?, true)
                    } else {
                        let index = take(input, 1)?[0];
                        (palette_color(palette, index & 0x7f)?, index & 0x80 != 0)
                    };
                    let mut end = offset + 1;
                    if has_run {
                        loop {
                            let extension = take(input, 1)?[0];
                            end += usize::from(extension);
                            if end > tile.len() {
                                return Err(protocol_error("ZRLE run exceeds the tile area"));
                            }
                            if extension != 255 {
                                break;
                            }
                        }
                    }
                    tile[offset..end].fill(color);
                    offset = end;
                }
            }
        }
        Ok(())
    }
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8], VncClientError> {
    let (bytes, rest) = input
        .split_at_checked(len)
        .ok_or_else(|| protocol_error("Truncated ZRLE rectangle"))?;
    *input = rest;
    Ok(bytes)
}

fn palette_color(palette: &[[u8; 4]], index: u8) -> Result<[u8; 4], VncClientError> {
    palette
        .get(usize::from(index))
        .copied()
        .ok_or_else(|| protocol_error("ZRLE palette index is out of range"))
}

async fn read_cursor(
    stream: &mut AppleStream,
    rect: VncRect,
    fb: &FramebufferSpec,
    xcursor: bool,
) -> Result<Vec<u8>, VncClientError> {
    let bytes = frame_bytes(rect.width, rect.height)?;
    if bytes == 0 {
        return Ok(Vec::new());
    }
    let width = usize::from(rect.width);
    let mask_stride = width.div_ceil(8);
    let mask_bytes = mask_stride * usize::from(rect.height);
    let mut data = if xcursor {
        let mut rgb = [0; 6];
        stream.read_exact(&mut rgb).await?;
        let bitmap = read_bytes(stream, mask_bytes).await?;
        let foreground = [rgb[2], rgb[1], rgb[0], 255];
        let background = [rgb[5], rgb[4], rgb[3], 255];
        let mut bgra = Vec::with_capacity(bytes);
        for row in bitmap.chunks_exact(mask_stride) {
            for x in 0..width {
                bgra.extend_from_slice(if row[x / 8] & (0x80 >> (x % 8)) != 0 {
                    &foreground
                } else {
                    &background
                });
            }
        }
        bgra
    } else {
        let format = PixelFormat::try_from(fb)?;
        let pixels = read_bytes(stream, bytes / 4 * format.bytes).await?;
        format.to_bgra(&pixels)
    };

    let mask = read_bytes(stream, mask_bytes).await?;
    for (row, mask_row) in data
        .chunks_exact_mut(width * 4)
        .zip(mask.chunks_exact(mask_stride))
    {
        for (x, pixel) in row.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            pixel[3] = if mask_row[x / 8] & (0x80 >> (x % 8)) != 0 {
                255
            } else {
                0
            };
        }
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use flate2::{Compress, Compression, FlushCompress};
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    use super::{AppleStream, FramebufferSpec, RectDecoder, RectOutput, VncClientEvent, VncRect};

    fn format() -> FramebufferSpec {
        FramebufferSpec {
            width: 96,
            height: 96,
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

    async fn decode(
        decoder: &mut RectDecoder,
        encoding: i32,
        rect: VncRect,
        format: &FramebufferSpec,
        bytes: &[u8],
    ) -> VncClientEvent {
        let server = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let socket = TcpStream::connect(server.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        peer.write_all(bytes).await.unwrap();
        peer.shutdown().await.unwrap();
        match decoder
            .read_and_decode(&mut AppleStream::new(socket), encoding, rect, format)
            .await
            .unwrap()
        {
            RectOutput::Event(event) => event,
            RectOutput::None => panic!("expected an RFB event"),
        }
    }

    fn deflate(stream: &mut Compress, bytes: &[u8]) -> Vec<u8> {
        let mut compressed = Vec::with_capacity(bytes.len() + 128);
        let total = stream.total_in();
        stream
            .compress_vec(bytes, &mut compressed, FlushCompress::Sync)
            .unwrap();
        assert_eq!(stream.total_in() - total, bytes.len() as u64);
        let len = compressed.len() as u32;
        [len.to_be_bytes().as_slice(), &compressed].concat()
    }

    #[tokio::test]
    async fn raw_converts_negotiated_formats() {
        let rect = VncRect::new(2, 3, 1, 1);
        let mut decoder = RectDecoder::new();
        let formats = [
            (format(), vec![1, 2, 3, 0], [1, 2, 3, 255]),
            (
                FramebufferSpec {
                    red_shift: 0,
                    blue_shift: 16,
                    ..format()
                },
                vec![3, 2, 1, 99],
                [1, 2, 3, 255],
            ),
            (
                FramebufferSpec {
                    big_endian: true,
                    red_shift: 24,
                    green_shift: 12,
                    blue_shift: 2,
                    ..format()
                },
                vec![3, 0, 0x20, 4],
                [1, 2, 3, 255],
            ),
            (
                FramebufferSpec {
                    big_endian: true,
                    bpp: 16,
                    depth: 16,
                    red_max: 31,
                    green_max: 63,
                    blue_max: 31,
                    red_shift: 11,
                    green_shift: 5,
                    ..format()
                },
                vec![0xf8, 0x1f],
                [255, 0, 255, 255],
            ),
            (
                FramebufferSpec {
                    bpp: 8,
                    depth: 8,
                    red_max: 7,
                    green_max: 7,
                    blue_max: 3,
                    red_shift: 5,
                    green_shift: 2,
                    ..format()
                },
                vec![0x1f],
                [255, 255, 0, 255],
            ),
        ];
        for (format, wire, expected) in formats {
            assert!(matches!(
                decode(&mut decoder, 0, rect, &format, &wire).await,
                VncClientEvent::FrameUpdate { rect: actual, data }
                    if actual == rect && data == expected
            ));
        }
    }

    #[tokio::test]
    async fn copy_rect_and_desktop_size_emit_the_actual_geometry() {
        let mut decoder = RectDecoder::new();
        let dst = VncRect::new(4, 8, 6, 7);
        let src = VncRect::new(1, 2, 6, 7);
        assert!(matches!(
            decode(&mut decoder, 1, dst, &format(), &[0, 1, 0, 2]).await,
            VncClientEvent::CopyRect { dst: to, src: from } if from == src && to == dst
        ));
        assert!(matches!(
            decode(
                &mut decoder,
                -223,
                VncRect::new(0, 0, 120, 128),
                &format(),
                &[]
            )
            .await,
            VncClientEvent::ResolutionChanged {
                width: 120,
                height: 128
            }
        ));
    }

    #[tokio::test]
    async fn zlib_dictionary_persists_across_rectangles() {
        let mut decoder = RectDecoder::new();
        let mut stream = Compress::new(Compression::default(), true);
        let rect = VncRect::new(0, 0, 32, 2);
        let raw: Vec<_> = (0..64).flat_map(|i| [i, 255 - i, i * 3, 0]).collect();
        let expected: Vec<_> = (0..64).flat_map(|i| [i, 255 - i, i * 3, 255]).collect();
        for _ in 0..2 {
            let compressed = deflate(&mut stream, &raw);
            assert!(matches!(
                decode(&mut decoder, 6, rect, &format(), &compressed).await,
                VncClientEvent::FrameUpdate { data, .. } if data == expected
            ));
        }
    }

    #[tokio::test]
    async fn zrle_decodes_all_tile_modes_on_a_persistent_stream() {
        let mut decoder = RectDecoder::new();
        let mut stream = Compress::new(Compression::default(), true);
        let rect = VncRect::new(0, 0, 3, 2);
        let a = [1, 2, 3, 255];
        let b = [10, 20, 30, 255];
        for (wire, expected) in [
            (vec![1, 1, 2, 3], [a; 6]),
            (
                vec![
                    0, 1, 2, 3, 10, 20, 30, 1, 2, 3, 10, 20, 30, 1, 2, 3, 10, 20, 30,
                ],
                [a, b, a, b, a, b],
            ),
            (
                vec![2, 1, 2, 3, 10, 20, 30, 0b0101_1111, 0b1010_0000],
                [a, b, a, b, a, b],
            ),
            (vec![128, 1, 2, 3, 3, 10, 20, 30, 1], [a, a, a, a, b, b]),
            (
                vec![130, 1, 2, 3, 10, 20, 30, 0x80, 2, 1, 0x81, 1],
                [a, a, a, b, b, b],
            ),
        ] {
            let compressed = deflate(&mut stream, &wire);
            assert!(matches!(
                decode(&mut decoder, 16, rect, &format(), &compressed).await,
                VncClientEvent::FrameUpdate { data, .. } if data == expected.as_flattened()
            ));
        }

        let spanning_tiles = VncRect::new(0, 0, 65, 1);
        let wire = [1, 3, 2, 1, 1, 30, 20, 10];
        let be = FramebufferSpec {
            big_endian: true,
            red_shift: 24,
            green_shift: 16,
            blue_shift: 8,
            ..format()
        };
        let mut expected = a.repeat(64);
        expected.extend(b);
        assert!(matches!(
            decode(&mut decoder, 16, spanning_tiles, &be, &deflate(&mut stream, &wire)).await,
            VncClientEvent::FrameUpdate { data, .. } if data == expected
        ));
        let full = FramebufferSpec {
            red_shift: 24,
            ..format()
        };
        assert!(matches!(
            decode(&mut decoder, 16, VncRect::new(0, 0, 1, 1), &full, &deflate(&mut stream, &[1, 1, 2, 0, 3])).await,
            VncClientEvent::FrameUpdate { data, .. } if data == a
        ));
    }

    #[tokio::test]
    async fn cursor_preserves_hotspot_and_mask_alpha() {
        let mut decoder = RectDecoder::new();
        let rect = VncRect::new(1, 0, 3, 1);
        for (encoding, wire, expected) in [
            (
                -239,
                vec![1, 2, 3, 99, 4, 5, 6, 99, 7, 8, 9, 99, 0xa0],
                vec![1, 2, 3, 255, 4, 5, 6, 0, 7, 8, 9, 255],
            ),
            (
                -240,
                vec![3, 2, 1, 6, 5, 4, 0xc0, 0xa0],
                vec![1, 2, 3, 255, 1, 2, 3, 0, 4, 5, 6, 255],
            ),
        ] {
            assert!(matches!(
                decode(&mut decoder, encoding, rect, &format(), &wire).await,
                VncClientEvent::CursorUpdate { rect: actual, data } if actual == rect && data == expected
            ));
        }
        assert!(matches!(
            decode(&mut decoder, -240, VncRect::new(0, 0, 0, 0), &format(), &[]).await,
            VncClientEvent::CursorUpdate { data, .. } if data.is_empty()
        ));
    }
}
