/*
Portions derived from rootshell-vnc.
Copyright (c) 2026 Rootshell LLC, Kit Knox

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

use super::super::{VncClientError, VncRect};
use super::rect::{frame_bytes, protocol_error};

const TILE: u16 = 8;
const PLANE: usize = 64;
const CB: usize = 64;
const CR: usize = 84;
const CACHE_LAST_KEY: usize = 64_999;
const CACHE_PAGE_SIZE: usize = 256;
const CACHE_PAGES: usize = CACHE_LAST_KEY / CACHE_PAGE_SIZE + 1;
const APPLE_ARM_IDCT: bool = cfg!(target_arch = "aarch64");

type Pixel = [u8; 4];
type Pixels = [Pixel; PLANE];
type Coefficients = [i16; 3 * PLANE];
type CoefficientMap = [i8; 99];

pub(crate) struct AppleAdaptiveDctDecoder {
    size: Option<(u16, u16)>,
    frame: Frame,
    tiles: Vec<TileState>,
    generation: u64,
    luma_quant: [u8; PLANE],
    chroma_quant: [u8; PLANE],
    cache: [Option<Box<[Coefficients]>>; CACHE_PAGES],
    cache_read: usize,
    cache_write: usize,
    solid: Option<Pixel>,
    palette: Option<[Pixel; 2]>,
}

impl AppleAdaptiveDctDecoder {
    pub(crate) fn new() -> Self {
        Self {
            size: None,
            frame: Frame::default(),
            tiles: Vec::new(),
            generation: 0,
            luma_quant: DEFAULT_LUMA,
            chroma_quant: DEFAULT_CHROMA,
            cache: std::array::from_fn(|_| None),
            cache_read: 0,
            cache_write: 0,
            solid: None,
            palette: None,
        }
    }

    pub(crate) fn reset(&mut self, width: u16, height: u16) {
        if self.size != Some((width, height)) {
            self.size = Some((width, height));
            self.tiles = Vec::new();
            self.generation = 0;
            if !self.frame.data.is_empty() {
                if let Ok(bytes) = frame_bytes(width, height) {
                    self.frame.resize(width, height, bytes);
                } else {
                    self.frame = Frame::default();
                }
            }
        }
    }

    pub(super) fn update_rect(&mut self, rect: VncRect, data: &[u8]) -> Result<(), VncClientError> {
        self.ensure_frame(rect)?;
        for (y, row) in
            (rect.y..rect.y + rect.height).zip(data.chunks(usize::from(rect.width).max(1) * 4))
        {
            self.frame
                .row_mut(rect.x, y, rect.width)
                .copy_from_slice(row);
        }
        Ok(())
    }

    pub(super) fn copy_rect(&mut self, src: VncRect, dst: VncRect) -> Result<(), VncClientError> {
        self.ensure_frame(dst)?;
        if !self.frame.contains(src) {
            return Err(protocol_error(
                "CopyRect source lies outside the framebuffer",
            ));
        }
        self.frame.copy(src.x, src.y, dst);
        Ok(())
    }

    pub(crate) fn decode_rect(
        &mut self,
        rect: VncRect,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, VncClientError> {
        match payload {
            [2, quant @ ..] if quant.len() == 2 * PLANE => {
                self.luma_quant.copy_from_slice(&quant[..PLANE]);
                self.chroma_quant.copy_from_slice(&quant[PLANE..]);
                return Ok(None);
            }
            [2, ..] => {
                return Err(protocol_error(
                    "Invalid Apple DCT quantization table length",
                ));
            }
            [0 | 1, ..] => {}
            [kind, ..] => {
                return Err(protocol_error(format!(
                    "Unsupported Apple DCT message type {kind}"
                )));
            }
            [] => return Err(protocol_error("Empty Apple DCT payload")),
        }

        self.ensure_frame(rect)?;
        let length = frame_bytes(rect.width, rect.height)?;
        let tile_count = usize::from(self.frame.width.div_ceil(TILE))
            .checked_mul(usize::from(self.frame.height.div_ceil(TILE)))
            .filter(|&count| count <= (128 * 1024 * 1024) / size_of::<TileState>())
            .ok_or_else(|| protocol_error("Apple DCT tile map exceeds the size limit"))?;
        self.tiles.resize(tile_count, TileState::default());
        let changed = if payload[0] == 0 {
            self.decode_base(rect, payload)?;
            length != 0
        } else {
            self.decode_refinement(rect, payload)?
        };
        Ok(changed.then(|| {
            let mut data = Vec::with_capacity(length);
            for y in rect.y..rect.y + rect.height {
                data.extend_from_slice(self.frame.row(rect.x, y, rect.width));
            }
            data
        }))
    }

    fn ensure_frame(&mut self, rect: VncRect) -> Result<(), VncClientError> {
        let (width, height) = match self.size {
            Some(size) => size,
            None => (
                rect.x
                    .checked_add(rect.width)
                    .ok_or_else(|| protocol_error("RFB rectangle width overflows"))?,
                rect.y
                    .checked_add(rect.height)
                    .ok_or_else(|| protocol_error("RFB rectangle height overflows"))?,
            ),
        };
        if !contains(width, height, rect) {
            return Err(protocol_error("RFB rectangle lies outside the framebuffer"));
        }
        if (self.frame.width, self.frame.height) != (width, height) {
            self.frame
                .resize(width, height, frame_bytes(width, height)?);
        }
        self.size = Some((width, height));
        Ok(())
    }

    fn tile_index(&self, x: u16, y: u16) -> usize {
        usize::from(y / TILE) * usize::from(self.frame.width.div_ceil(TILE)) + usize::from(x / TILE)
    }

    fn decode_base(&mut self, rect: VncRect, payload: &[u8]) -> Result<(), VncClientError> {
        let [0, low, high, offset_hi, offset_mid, offset_lo, ..] = *payload else {
            return Err(protocol_error("Truncated Apple DCT image header"));
        };
        let offset = u32::from_be_bytes([0, offset_hi, offset_mid, offset_lo]) as usize;
        if !(6..payload.len()).contains(&offset) {
            return Err(protocol_error("Invalid Apple DCT data stream offset"));
        }
        let mut commands = Bits::new(&payload[6..offset]);
        let mut data = Bits::new(&payload[offset..]);
        commands.read(1)?;
        self.generation = self.generation.wrapping_add(1);
        let mut predictor = Predictor::new([low, high]);
        let mut previous = None;
        let mut command = 0;
        let mut run = 0;
        for tile in tile_rects(rect) {
            if run == 0 {
                command = commands.read(3)?;
                run = commands.command_run()?;
            }
            run -= 1;
            let index = self.tile_index(tile.x, tile.y);
            self.tiles[index].generation = self.generation;
            self.tiles[index].source = None;
            match command {
                0 => self.frame.put(tile, &[[255; 4]; PLANE]),
                1 | 2 => {
                    let (x, y) = if command == 1 {
                        previous
                            .ok_or_else(|| protocol_error("Apple DCT previous tile is missing"))?
                    } else {
                        let y = tile.y.checked_sub(TILE).ok_or_else(|| {
                            protocol_error("Apple DCT tile above the framebuffer")
                        })?;
                        (tile.x, y)
                    };
                    self.tiles[index].source = Some(self.tile_index(x, y));
                    self.frame.copy(x, y, tile);
                }
                3 => self
                    .frame
                    .put(tile, &two_color(&mut data, [[255; 4], [0; 4]])?),
                4 => {
                    let pixels = self.fill_tile(&mut data)?;
                    self.frame.put(tile, &pixels);
                }
                5 => {
                    if data.read(1)? == 0 {
                        predictor.decode(&mut data)?;
                        predictor.rendered = None;
                    }
                    let pixels = predictor.rendered.get_or_insert_with(|| {
                        render_coefficients(
                            &predictor.coefficients,
                            &self.luma_quant,
                            &self.chroma_quant,
                        )
                    });
                    self.tiles[index].coefficients = Some(TileCoefficients {
                        map: predictor.map,
                        quality: predictor.quality,
                        refinable: true,
                    });
                    self.frame.put(tile, pixels);
                }
                _ => {
                    let key = if command == 6 {
                        data.read(16)? as usize
                    } else {
                        next_key(self.cache_read)
                    };
                    self.draw_cached(tile, key)?;
                }
            }
            previous = Some((tile.x, tile.y));
        }
        Ok(())
    }

    fn fill_tile(&mut self, data: &mut Bits<'_>) -> Result<Pixels, VncClientError> {
        match data.read(2)? {
            0 => {
                let color = data.color()?;
                self.solid = Some(color);
                Ok([color; PLANE])
            }
            1 => self
                .solid
                .map(|color| [color; PLANE])
                .ok_or_else(|| protocol_error("Apple DCT reused an undefined solid color")),
            2 => {
                let palette = [data.color()?, data.color()?];
                self.palette = Some(palette);
                two_color(data, palette)
            }
            _ => {
                let palette = self
                    .palette
                    .ok_or_else(|| protocol_error("Apple DCT reused an undefined palette"))?;
                two_color(data, palette)
            }
        }
    }

    fn decode_refinement(&mut self, rect: VncRect, payload: &[u8]) -> Result<bool, VncClientError> {
        let [1, cr, cb, bytes @ ..] = payload else {
            return Err(protocol_error("Truncated Apple DCT refinement header"));
        };
        if bytes.is_empty() || *cr >= 16 || *cb >= 21 {
            return Err(protocol_error("Invalid Apple DCT refinement header"));
        }
        let mut bits = Bits::new(bytes);
        let mut changed = false;
        for tile in tile_rects(rect) {
            let index = self.tile_index(tile.x, tile.y);
            match bits.read(2)? {
                0 => continue,
                1 => {
                    self.refine_tile(index, tile, &mut bits, [usize::from(*cb), usize::from(*cr)])?;
                }
                2 => {
                    let metadata = &self.tiles[index];
                    let Some(source) = metadata
                        .source
                        .filter(|&i| self.tiles[i].generation == metadata.generation)
                    else {
                        continue;
                    };
                    let width = usize::from(self.frame.width.div_ceil(TILE));
                    self.frame.copy(
                        (source % width) as u16 * TILE,
                        (source / width) as u16 * TILE,
                        tile,
                    );
                }
                _ => {
                    let key = if bits.read(1)? == 0 {
                        bits.read(16)? as usize
                    } else {
                        next_key(self.cache_read)
                    };
                    self.draw_cached(tile, key)?;
                }
            }
            changed = true;
        }
        Ok(changed)
    }

    fn refine_tile(
        &mut self,
        index: usize,
        tile: VncRect,
        bits: &mut Bits<'_>,
        [cb, cr]: [usize; 2],
    ) -> Result<(), VncClientError> {
        let old = self.tiles[index]
            .coefficients
            .as_ref()
            .ok_or_else(|| protocol_error("Apple DCT refinement has no base coefficients"))?;
        if !old.refinable {
            return Err(protocol_error(
                "Apple DCT refinement requires chroma DC predictors",
            ));
        }
        let target = bits.read(6)? as usize;
        let retained = usize::from(old.quality).min(target + 1);
        let high_quality = old.quality > 14;
        let mut map = [0; 99];
        map[0] = old.map[0];
        for (i, dest) in map.iter_mut().enumerate().take(target + 1).skip(1) {
            let value = old.map[i];
            *dest = if high_quality && i < retained {
                bits.adjust_one(value)?
            } else {
                bits.adjust(value, if high_quality || i < retained { 3 } else { 4 })?
            };
        }

        map[CR] = bits.adjust_one(old.map[CR])?;
        let red_ac = bits.huffman_ac(&mut map, CR, cr)?;
        map[CB] = bits.adjust_one(old.map[CB])?;
        let blue_ac = bits.huffman_ac(&mut map, CB, cb)?;

        let mut coefficients = [0; 3 * PLANE];
        for (plane, base, ac) in [
            (0, 0, target),
            (1, CB, if blue_ac { cb.min(19) } else { 0 }),
            (2, CR, if red_ac { cr.min(14) } else { 0 }),
        ] {
            for i in 0..=ac {
                coefficients[plane * PLANE + ZIGZAG[i]] = i16::from(map[base + i]);
            }
        }
        self.cache_write = next_key(self.cache_write);
        let key = self.cache_write;
        let page = self.cache[key / CACHE_PAGE_SIZE]
            .get_or_insert_with(|| vec![[0; 3 * PLANE]; CACHE_PAGE_SIZE].into_boxed_slice());
        page[key % CACHE_PAGE_SIZE] = coefficients;
        self.tiles[index].coefficients = Some(TileCoefficients {
            map,
            quality: (target + 1) as u8,
            refinable: cb == 0 && cr == 0,
        });
        self.frame.put(
            tile,
            &render_coefficients(&coefficients, &self.luma_quant, &self.chroma_quant),
        );
        Ok(())
    }

    fn draw_cached(&mut self, tile: VncRect, key: usize) -> Result<(), VncClientError> {
        if !(1..=CACHE_LAST_KEY).contains(&key) {
            return Err(protocol_error(format!("Invalid Apple DCT cache key {key}")));
        }
        self.cache_read = key;
        let coefficients = self.cache[key / CACHE_PAGE_SIZE]
            .as_ref()
            .map_or(&[0; 3 * PLANE], |page| &page[key % CACHE_PAGE_SIZE]);
        self.frame.put(
            tile,
            &render_coefficients(coefficients, &self.luma_quant, &self.chroma_quant),
        );
        Ok(())
    }
}

#[derive(Default)]
struct Frame {
    width: u16,
    height: u16,
    data: Vec<u8>,
}

impl Frame {
    fn resize(&mut self, width: u16, height: u16, len: usize) {
        let mut frame = Self {
            width,
            height,
            data: vec![0; len],
        };
        let copy_width = width.min(self.width);
        for y in 0..height.min(self.height) {
            frame
                .row_mut(0, y, copy_width)
                .copy_from_slice(self.row(0, y, copy_width));
        }
        *self = frame;
    }

    fn contains(&self, rect: VncRect) -> bool {
        contains(self.width, self.height, rect)
    }

    fn offset(&self, x: u16, y: u16) -> usize {
        (usize::from(y) * usize::from(self.width) + usize::from(x)) * 4
    }

    fn row(&self, x: u16, y: u16, width: u16) -> &[u8] {
        let offset = self.offset(x, y);
        &self.data[offset..offset + usize::from(width) * 4]
    }

    fn row_mut(&mut self, x: u16, y: u16, width: u16) -> &mut [u8] {
        let offset = self.offset(x, y);
        &mut self.data[offset..offset + usize::from(width) * 4]
    }

    fn put(&mut self, rect: VncRect, pixels: &Pixels) {
        for row in 0..rect.height {
            let start = usize::from(row * TILE);
            let data = &pixels[start..start + usize::from(rect.width)];
            self.row_mut(rect.x, rect.y + row, rect.width)
                .copy_from_slice(data.as_flattened());
        }
    }

    fn copy(&mut self, x: u16, y: u16, dst: VncRect) {
        let width = dst.width.min(self.width - x);
        let height = dst.height.min(self.height - y);
        if width == 0 {
            return;
        }
        for i in 0..height {
            let row = if dst.y > y { height - 1 - i } else { i };
            let start = self.offset(x, y + row);
            let end = start + usize::from(width) * 4;
            let target = self.offset(dst.x, dst.y + row);
            self.data.copy_within(start..end, target);
        }
    }
}

fn contains(width: u16, height: u16, rect: VncRect) -> bool {
    u32::from(rect.x) + u32::from(rect.width) <= u32::from(width)
        && u32::from(rect.y) + u32::from(rect.height) <= u32::from(height)
}

fn tile_rects(rect: VncRect) -> impl Iterator<Item = VncRect> {
    (0..rect.height)
        .step_by(usize::from(TILE))
        .flat_map(move |y| {
            (0..rect.width).step_by(usize::from(TILE)).map(move |x| {
                VncRect::new(
                    rect.x + x,
                    rect.y + y,
                    (rect.width - x).min(TILE),
                    (rect.height - y).min(TILE),
                )
            })
        })
}

#[derive(Default, Clone)]
struct TileState {
    generation: u64,
    source: Option<usize>,
    coefficients: Option<TileCoefficients>,
}

#[derive(Clone)]
struct TileCoefficients {
    map: CoefficientMap,
    quality: u8,
    refinable: bool,
}

fn next_key(key: usize) -> usize {
    if key == CACHE_LAST_KEY { 1 } else { key + 1 }
}

struct Predictor {
    cutoffs: [u8; 2],
    coefficients: Coefficients,
    map: CoefficientMap,
    quality: u8,
    rendered: Option<Pixels>,
}

impl Predictor {
    fn new(cutoffs: [u8; 2]) -> Self {
        Self {
            cutoffs,
            coefficients: [0; 3 * PLANE],
            map: [0; 99],
            quality: 0,
            rendered: None,
        }
    }

    fn decode(&mut self, bits: &mut Bits<'_>) -> Result<(), VncClientError> {
        let reuse_chroma = bits.read(1)? != 0;
        self.quality = self.cutoffs[bits.read(1)? as usize];
        if !reuse_chroma {
            for dc in [PLANE, 2 * PLANE] {
                self.coefficients[dc] =
                    clamp_i16((i32::from(self.coefficients[dc]) / 2 - bits.dc_rice()?) * 2);
            }
        }
        let y = clamp_i16(i32::from(self.coefficients[0]) - bits.dc_rice()?);
        self.coefficients[..PLANE].fill(0);
        self.coefficients[0] = y;
        self.map = [0; 99];
        self.map[0] = y as i8;
        self.map[CB] = self.coefficients[PLANE] as i8;
        self.map[CR] = self.coefficients[2 * PLANE] as i8;

        let cutoff = usize::from(self.quality);
        let (low_shift, high_shift) = if cutoff < 15 { (3, 4) } else { (1, 3) };
        let mut i = 1;
        while i < PLANE {
            let shift = if i < cutoff { low_shift } else { high_shift };
            let (next, value) = if bits.read(1)? == 0 {
                bits.small_ac(i, 1 << shift)?
            } else {
                (i + 1, (bits.large_ac(i)? << shift) as i8)
            };
            self.map[i] = value;
            self.coefficients[ZIGZAG[i]] = i16::from(value);
            i = next;
        }
        Ok(())
    }
}

fn two_color(bits: &mut Bits<'_>, [first, second]: [Pixel; 2]) -> Result<Pixels, VncClientError> {
    let uniform_rows = bits.read(8)? as u8;
    let mut pixels = [first; PLANE];
    for (y, row) in pixels.chunks_exact_mut(usize::from(TILE)).enumerate() {
        if uniform_rows & (0x80 >> y) == 0 {
            let mask = bits.read(8)? as u8;
            for (x, pixel) in row.iter_mut().enumerate() {
                if mask & (0x80 >> x) == 0 {
                    *pixel = second;
                }
            }
        }
    }
    Ok(pixels)
}

struct Bits<'a> {
    bytes: &'a [u8],
    reservoir: u64,
    available: usize,
}

impl<'a> Bits<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            reservoir: 0,
            available: 0,
        }
    }

    fn refill(&mut self) {
        let count = (64 - self.available) / 8;
        if let Some(&next) = self.bytes.first_chunk::<8>() {
            let loaded = u64::from_be_bytes(next) & (u64::MAX << (64 - count * 8));
            self.reservoir |= loaded >> self.available;
            self.bytes = &self.bytes[count..];
            self.available += count * 8;
        } else {
            for _ in 0..count {
                let Some((&byte, rest)) = self.bytes.split_first() else {
                    break;
                };
                self.reservoir |= u64::from(byte) << (56 - self.available);
                self.bytes = rest;
                self.available += 8;
            }
        }
    }

    fn read(&mut self, count: usize) -> Result<u32, VncClientError> {
        if count == 0 {
            return Ok(0);
        }
        if count > 32 {
            return Err(protocol_error("Invalid Apple DCT bit count"));
        }
        if self.available < count {
            self.refill();
        }
        if self.available < count {
            return Err(protocol_error("Truncated Apple DCT bitstream"));
        }
        let result = (self.reservoir >> (64 - count)) as u32;
        self.reservoir <<= count;
        self.available -= count;
        Ok(result)
    }

    fn command_run(&mut self) -> Result<usize, VncClientError> {
        if self.read(1)? == 0 {
            return Ok(1);
        }
        let short = self.read(4)? as usize;
        if short < 15 {
            return Ok(short + 2);
        }
        let mut len = 0;
        for shift in [0, 7, 14] {
            let byte = self.read(8)? as usize;
            len |= (byte & 127) << shift;
            if byte & 128 == 0 {
                break;
            }
        }
        Ok(len + 17)
    }

    fn rice_prefix(&mut self, limit: usize) -> Result<i32, VncClientError> {
        if self.available < limit {
            self.refill();
        }
        let count = self.reservoir.leading_ones() as usize;
        if count >= limit {
            return Err(protocol_error("Apple DCT Rice prefix exceeds its limit"));
        }
        if count == self.available {
            return Err(protocol_error("Truncated Apple DCT Rice prefix"));
        }
        self.reservoir <<= count + 1;
        self.available -= count + 1;
        Ok(count as i32)
    }

    fn signed_suffix(&mut self, base: i32, count: usize) -> Result<i32, VncClientError> {
        let suffix = self.read(count)? as i32;
        let magnitude = base + (suffix >> 1);
        Ok(if suffix & 1 == 0 {
            magnitude
        } else {
            -magnitude
        })
    }

    fn dc_rice(&mut self) -> Result<i32, VncClientError> {
        match self.rice_prefix(40)? {
            0 if self.read(1)? == 0 => Ok(0),
            0 => self.signed_suffix(1, 1),
            1 => self.signed_suffix(2, 2),
            2 => self.signed_suffix(4, 3),
            prefix => self.signed_suffix(prefix * 8 - 16, 4),
        }
    }

    fn large_ac(&mut self, i: usize) -> Result<i32, VncClientError> {
        if i < 6 {
            let prefix = self.rice_prefix(34)?;
            if prefix <= 3 {
                self.signed_suffix(prefix * 4 + 2, 3)
            } else {
                self.signed_suffix(prefix * 8 - 14, 4)
            }
        } else {
            match self.rice_prefix(20)? {
                0 => self.signed_suffix(2, 2),
                1 => self.signed_suffix(4, 3),
                prefix => self.signed_suffix(prefix * 8 - 8, 4),
            }
        }
    }

    fn small_ac(&mut self, i: usize, amplitude: i8) -> Result<(usize, i8), VncClientError> {
        match self.read(2)? {
            0 => Ok((i + 1, 0)),
            2 => Ok((i + 1, amplitude)),
            3 => Ok((i + 1, -amplitude)),
            _ if self.read(1)? == 0 => Ok((PLANE, 0)),
            _ => {
                let short = self.read(2)? as usize;
                if short != 3 {
                    return Ok((i + short + 3, 0));
                }
                let mut next = i + 6;
                loop {
                    let group = self.read(3)? as usize;
                    next += group;
                    if next >= PLANE {
                        return Err(protocol_error(
                            "Apple DCT zero run passes the end of the block",
                        ));
                    }
                    if group != 7 {
                        return Ok((next, 0));
                    }
                }
            }
        }
    }

    fn color(&mut self) -> Result<Pixel, VncClientError> {
        let value = self.read(20)?;
        Ok(bgra(
            (value >> 12) as u8,
            ((value >> 4) & 0xfc) as u8,
            ((value & 63) << 2) as u8,
        ))
    }

    fn adjust_one(&mut self, old: i8) -> Result<i8, VncClientError> {
        let step = self.read(1)? as i8;
        Ok(match old {
            0 if step != 0 => {
                if self.read(1)? == 0 {
                    1
                } else {
                    -1
                }
            }
            _ => old.saturating_add(old.signum() * step),
        })
    }

    fn adjust(&mut self, old: i8, count: usize) -> Result<i8, VncClientError> {
        if old == 0 {
            Ok(clamp_i8(self.dc_rice()?))
        } else {
            Ok(old.saturating_add(old.signum() * self.read(count)? as i8))
        }
    }

    fn huffman_symbol(&mut self) -> Result<u8, VncClientError> {
        if self.available < 16 {
            self.refill();
        }
        let entry = HUFFMAN_LOOKUP[(self.reservoir >> 55) as usize];
        let len = usize::from(entry & 255);
        if len > 0 && len <= self.available {
            self.read(len)?;
            return Ok((entry >> 8) as u8);
        }
        let (mut code, mut first, mut index) = (0, 0, 0);
        for count in HUFFMAN_COUNTS {
            code = code * 2 + self.read(1)? as usize;
            if (first..first + count).contains(&code) {
                return Ok(HUFFMAN_VALUES[index + code - first]);
            }
            index += count;
            first = (first + count) * 2;
        }
        Err(protocol_error("Invalid Apple DCT refinement Huffman code"))
    }

    fn huffman_ac(
        &mut self,
        map: &mut CoefficientMap,
        base: usize,
        max: usize,
    ) -> Result<bool, VncClientError> {
        let mut has_ac = false;
        let mut i = 1;
        while i <= max {
            let symbol = self.huffman_symbol()?;
            let run = usize::from(symbol >> 4);
            let width = usize::from(symbol & 15);
            if width == 0 {
                if run != 15 {
                    break;
                }
                i += 16;
                continue;
            }
            i += run;
            let mut amplitude = self.read(width)? as i32;
            if amplitude < 1 << (width - 1) {
                amplitude -= (1 << width) - 1;
            }
            if let Some(value) = map.get_mut(base + i) {
                *value = clamp_i8(amplitude);
                has_ac |= *value != 0;
            }
            i += 1;
        }
        Ok(has_ac)
    }
}

fn clamp_i8(value: i32) -> i8 {
    value.clamp(i32::from(i8::MIN), i32::from(i8::MAX)) as i8
}

fn clamp_i16(value: i32) -> i16 {
    value.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
}

fn clamp_u8(value: i32) -> u8 {
    value.clamp(0, 255) as u8
}

fn bgra(y: u8, cb: u8, cr: u8) -> Pixel {
    let y = (i32::from(y) << 12) + 2048;
    let cb = i32::from(cb) - 128;
    let cr = i32::from(cr) - 128;
    [
        clamp_u8((y + cb * 7258) >> 12),
        clamp_u8((y - cr * 2925 + ((cb * -1410) & !255)) >> 12),
        clamp_u8((y + cr * 5743) >> 12),
        255,
    ]
}

fn render_coefficients(
    coefficients: &Coefficients,
    luma: &[u8; PLANE],
    chroma: &[u8; PLANE],
) -> Pixels {
    let mut planes = [[0; PLANE]; 3];
    for (i, plane) in planes.iter_mut().enumerate() {
        let quant = if i == 0 { luma } else { chroma };
        let values =
            std::array::from_fn(|j| coefficients[i * PLANE + j].wrapping_mul(i16::from(quant[j])));
        *plane = idct(&values);
    }
    std::array::from_fn(|i| bgra(planes[0][i], planes[1][i], planes[2][i]))
}

fn idct(input: &[i16; PLANE]) -> [u8; PLANE] {
    if input[1..].iter().all(|&x| x == 0) {
        let dc = if APPLE_ARM_IDCT {
            (i32::from(input[0].wrapping_add(1024).wrapping_mul(4)) + 16) >> 5
        } else {
            ((i32::from(input[0]) + 4) >> 3) + 128
        };
        return [clamp_u8(dc); PLANE];
    }
    let mut intermediate = [[0; 8]; 8];
    for column in 0..8 {
        let mut values: [i32; 8] = std::array::from_fn(|row| i32::from(input[row * 8 + column]));
        if APPLE_ARM_IDCT && column == 0 {
            values[0] = i32::from((values[0] as i16).wrapping_add(1024));
        }
        if values[1..].iter().all(|&value| value == 0) {
            let dc = if APPLE_ARM_IDCT {
                i32::from((values[0] as i16).wrapping_mul(4))
            } else {
                values[0] * 4
            };
            for row in &mut intermediate {
                row[column] = dc;
            }
            continue;
        }
        for (row, result) in idct_1d(values).into_iter().enumerate() {
            intermediate[row][column] = if APPLE_ARM_IDCT {
                i32::from(((i64::from(result) + 512) >> 10) as i16)
            } else {
                result.wrapping_add(512) >> 10
            };
        }
    }
    let mut output = [0; PLANE];
    for (row, values) in intermediate.into_iter().enumerate() {
        for (col, result) in idct_1d(values).into_iter().enumerate() {
            let value = if APPLE_ARM_IDCT {
                (i32::from((result >> 16) as i16) + 1) >> 1
            } else {
                result.wrapping_add(65_536 + (128 << 17)) >> 17
            };
            output[row * 8 + col] = clamp_u8(value);
        }
    }
    output
}

fn idct_1d(input: [i32; 8]) -> [i32; 8] {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = input.map(i64::from);
    let lane = |x| {
        if APPLE_ARM_IDCT {
            i64::from(x as i16)
        } else {
            x
        }
    };
    let even = lane(s2 + s6) * 2217;
    let even2 = even - s6 * 7567;
    let even3 = even + s2 * 3135;
    let even0 = lane(s0 + s4) * 4096;
    let even1 = lane(s0 - s4) * 4096;
    let x0 = even0 + even3;
    let x1 = even1 + even2;
    let x2 = even1 - even2;
    let x3 = even0 - even3;
    let sum17 = lane(s1 + s7);
    let sum35 = lane(s3 + s5);
    let common = lane(sum17 + sum35) * 4816;
    let odd1 = common - sum17 * 3685;
    let odd2 = common - sum35 * 10497;
    let odd3 = lane(s3 + s7) * -8034;
    let odd4 = lane(s1 + s5) * -1597;
    let t3 = s1 * 6149 + odd1 + odd4;
    let t2 = s3 * 12586 + odd2 + odd3;
    let t1 = s5 * 8410 + odd2 + odd4;
    let t0 = s7 * 1223 + odd1 + odd3;
    [
        x0 + t3,
        x1 + t2,
        x2 + t1,
        x3 + t0,
        x3 - t0,
        x2 - t1,
        x1 - t2,
        x0 - t3,
    ]
    .map(|x| x as i32)
}

const fn huffman_lookup() -> [u16; 512] {
    let mut table = [0; 512];
    let (mut code, mut index, mut len) = (0, 0, 1);
    while len <= 9 {
        let count = HUFFMAN_COUNTS[len - 1];
        let shift = 9 - len;
        let mut i = 0;
        while i < count {
            let entry = ((HUFFMAN_VALUES[index] as u16) << 8) | len as u16;
            let mut offset = 0;
            while offset < (1 << shift) {
                table[(code << shift) + offset] = entry;
                offset += 1;
            }
            code += 1;
            index += 1;
            i += 1;
        }
        code <<= 1;
        len += 1;
    }
    table
}

const HUFFMAN_LOOKUP: [u16; 512] = huffman_lookup();

const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

const HUFFMAN_COUNTS: [usize; 16] = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125];

const HUFFMAN_VALUES: [u8; 162] = [
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
    0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0,
    0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5,
    0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
    0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfa,
];

const DEFAULT_LUMA: [u8; 64] = [
    16, 11, 11, 14, 24, 22, 24, 33, 11, 12, 11, 11, 26, 18, 19, 23, 13, 13, 14, 24, 20, 21, 22, 28,
    13, 17, 14, 21, 23, 25, 34, 34, 17, 22, 18, 25, 31, 32, 34, 44, 24, 20, 17, 27, 35, 40, 44, 54,
    30, 35, 28, 30, 34, 44, 54, 64, 35, 30, 33, 38, 45, 55, 65, 75,
];

const DEFAULT_CHROMA: [u8; 64] = [
    19, 19, 24, 47, 76, 99, 99, 99, 19, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99,
    47, 66, 99, 99, 99, 99, 99, 99, 76, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
];

#[cfg(test)]
mod tests {
    use super::{AppleAdaptiveDctDecoder, Bits, VncRect};

    #[derive(Default)]
    struct BitWriter {
        bytes: Vec<u8>,
        bits: usize,
    }

    impl BitWriter {
        fn put(&mut self, value: u32, count: usize) {
            for shift in (0..count).rev() {
                if self.bits.is_multiple_of(8) {
                    self.bytes.push(0);
                }
                self.bytes[self.bits / 8] |= (((value >> shift) & 1) as u8) << (7 - self.bits % 8);
                self.bits += 1;
            }
        }

        fn command(&mut self, kind: u32, count: u32) {
            self.put(kind, 3);
            self.put(u32::from(count != 1), 1);
            if count > 1 {
                self.put((count - 2).min(15), 4);
            }
            if count >= 17 {
                let mut extended = count - 17;
                loop {
                    let next = extended >> 7;
                    self.put((extended & 127) | if next == 0 { 0 } else { 128 }, 8);
                    if next == 0 {
                        break;
                    }
                    extended = next;
                }
            }
        }
    }

    fn image(commands: BitWriter, mut data: BitWriter) -> Vec<u8> {
        if data.bytes.is_empty() {
            data.put(0, 8);
        }
        let offset = (6 + commands.bytes.len() as u32).to_be_bytes();
        [
            vec![0, 15, 25, offset[1], offset[2], offset[3]],
            commands.bytes,
            data.bytes,
        ]
        .concat()
    }

    fn base(tiles: u32, kind: &str) -> Vec<u8> {
        let (mut commands, mut data) = (BitWriter::default(), BitWriter::default());
        commands.put(0, 1);
        let command = match kind {
            "solid" => 0,
            "palette" => 3,
            _ => 5,
        };
        let count = if kind == "copy" { 1 } else { tiles };
        commands.command(command, count);
        if count < tiles {
            commands.command(1, tiles - count);
        }
        for tile in 0..count {
            if command == 5 {
                if kind == "reuse" && tile > 0 {
                    data.put(1, 1);
                    continue;
                }
                data.put(0b0_1000, 5);
                if kind != "dc" {
                    for coefficient in 1..=8 {
                        data.put(
                            if (tile + coefficient).is_multiple_of(2) {
                                0b010
                            } else {
                                0b011
                            },
                            3,
                        );
                    }
                }
                data.put(0b0010, 4);
            } else if command == 3 {
                data.put(0, 8);
                for row in 0..8 {
                    data.put(
                        if (tile + row).is_multiple_of(2) {
                            0xaa
                        } else {
                            0x55
                        },
                        8,
                    );
                }
            }
        }
        image(commands, data)
    }

    fn refinement(tiles: u32) -> Vec<u8> {
        let mut bits = BitWriter::default();
        for _ in 0..tiles {
            bits.put(1, 2);
            bits.put(7, 6);
            bits.put(0, 9);
        }
        [vec![1, 0, 0], bits.bytes].concat()
    }

    fn cache(keys: &[u16], sequential: bool) -> Vec<u8> {
        let (mut commands, mut data) = (BitWriter::default(), BitWriter::default());
        commands.put(0, 1);
        commands.command(6, keys.len() as u32);
        for &key in keys {
            data.put(u32::from(key), 16);
        }
        if sequential {
            commands.command(7, 1);
        }
        image(commands, data)
    }

    #[test]
    fn deterministic_pixels_and_clipped_edges() {
        let rect = VncRect::new(8, 8, 33, 17);
        for (kind, expected) in [
            ("fresh", 18_280_112_449_598_222_571),
            ("dc", 12_521_420_704_458_275_416),
            ("reuse", 4_715_330_786_532_373_541),
            ("copy", 18_264_730_359_969_776_853),
            ("solid", 14_102_461_243_796_094_609),
            ("palette", 7_407_592_857_414_059_249),
            ("refine", 18_318_370_942_552_003_671),
            ("cache", 18_318_370_942_552_003_671),
        ] {
            let mut decoder = AppleAdaptiveDctDecoder::new();
            decoder.reset(41, 25);
            let initial = decoder.decode_rect(rect, &base(15, kind)).unwrap().unwrap();
            let data = match kind {
                "refine" => decoder.decode_rect(rect, &refinement(15)).unwrap().unwrap(),
                "cache" => {
                    decoder.decode_rect(rect, &refinement(15)).unwrap();
                    decoder
                        .decode_rect(rect, &cache(&(1..=15).collect::<Vec<_>>(), false))
                        .unwrap()
                        .unwrap()
                }
                _ => initial,
            };
            assert_eq!(data.len(), 33 * 17 * 4);
            let mut frame = vec![0; 41 * 25 * 4];
            for (y, row) in data.as_chunks::<{ 33 * 4 }>().0.iter().enumerate() {
                let offset = ((y + 8) * 41 + 8) * 4;
                frame[offset..offset + row.len()].copy_from_slice(row);
            }
            let checksum = frame
                .iter()
                .fold(14_695_981_039_346_656_037_u64, |value, &byte| {
                    (value ^ u64::from(byte)).wrapping_mul(1_099_511_628_211)
                });
            assert_eq!(checksum, expected, "{kind}");
        }
    }

    #[test]
    fn crosses_byte_boundaries_and_rejects_truncation() {
        let bytes: Vec<_> = (0..128).map(|i| (i * 73 + 19) as u8).collect();
        let mut reader = Bits::new(&bytes);
        let mut offset = 0;
        for width in [0, 1, 32, 7, 1, 16, 3, 32, 8, 1, 31, 0] {
            let expected = (offset..offset + width).fold(0, |value, bit| {
                (value << 1) | u32::from((bytes[bit / 8] >> (7 - bit % 8)) & 1)
            });
            assert_eq!(reader.read(width).unwrap(), expected);
            offset += width;
            assert_eq!(
                reader.bytes.len() * 8 + reader.available,
                bytes.len() * 8 - offset
            );
        }
        for _ in offset..bytes.len() * 8 {
            reader.read(1).unwrap();
        }
        assert_eq!(reader.read(0).unwrap(), 0);
        assert!(reader.read(1).is_err());
        assert!(reader.read(33).is_err());

        let rect = VncRect::new(0, 0, 16, 8);
        let image = base(2, "fresh");
        for end in 0..image.len() {
            assert!(
                AppleAdaptiveDctDecoder::new()
                    .decode_rect(rect, &image[..end])
                    .is_err(),
                "image byte {end}"
            );
        }
        let refined = refinement(2);
        for end in 0..refined.len() {
            let mut decoder = AppleAdaptiveDctDecoder::new();
            decoder.decode_rect(rect, &image).unwrap();
            assert!(
                decoder.decode_rect(rect, &refined[..end]).is_err(),
                "refinement byte {end}"
            );
        }
    }

    #[test]
    fn cache_wraps_and_uses_updated_quantization_after_resize() {
        let mut decoder = AppleAdaptiveDctDecoder::new();
        decoder.cache_write = 64_998;
        let rect = VncRect::new(0, 0, 16, 8);
        decoder.decode_rect(rect, &base(2, "fresh")).unwrap();
        let refined = decoder.decode_rect(rect, &refinement(2)).unwrap().unwrap();
        assert_ne!(&refined[..4], &refined[8 * 4..9 * 4]);
        assert_eq!(decoder.cache_write, 1);
        decoder.reset(24, 8);
        assert!(decoder.decode_rect(rect, &refinement(2)).is_err());
        let cache_payload = cache(&[64_999], true);
        assert_eq!(
            decoder.decode_rect(rect, &cache_payload).unwrap().unwrap(),
            refined
        );
        for key in [0, 65_000, u16::MAX] {
            assert!(
                decoder
                    .decode_rect(rect, &cache(&[key, key], false))
                    .is_err()
            );
        }

        let mut quant = [0; 129];
        quant[0] = 2;
        assert!(decoder.decode_rect(rect, &quant).unwrap().is_none());
        let recolored = decoder.decode_rect(rect, &cache_payload).unwrap().unwrap();
        assert_eq!(recolored, [128, 128, 128, 255].repeat(16 * 8));
    }

    #[test]
    fn refinement_keeps_skipped_pixels_and_validates_copy_generation() {
        let mut decoder = AppleAdaptiveDctDecoder::new();
        let rect = VncRect::new(0, 0, 24, 8);
        let mut commands = BitWriter::default();
        commands.put(0, 1);
        commands.command(5, 1);
        commands.command(1, 1);
        commands.command(0, 1);
        let mut data = BitWriter::default();
        data.put(0b0100_0010_0010, 12);
        decoder.decode_rect(rect, &image(commands, data)).unwrap();

        let mut bits = BitWriter::default();
        bits.put(1, 2);
        bits.put(0, 6);
        bits.put(0, 2);
        bits.put(2, 2);
        bits.put(0, 2);
        let payload = [vec![1, 0, 0], bits.bytes].concat();
        let frame = decoder.decode_rect(rect, &payload).unwrap().unwrap();
        for row in frame.as_chunks::<{ 24 * 4 }>().0 {
            assert_eq!(&row[..16 * 4], [128, 128, 128, 255].repeat(16));
            assert_eq!(&row[16 * 4..], [255; 8 * 4]);
        }
        assert!(decoder.decode_rect(rect, &[1, 0, 0, 0]).unwrap().is_none());
        let first = VncRect::new(0, 0, 8, 8);
        decoder.decode_rect(first, &base(1, "solid")).unwrap();
        assert!(
            decoder
                .decode_rect(rect, &[1, 0, 0, 0b0010_0000])
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn solid_and_palette_reuse_followed_by_vertical_copy() {
        let mut decoder = AppleAdaptiveDctDecoder::new();
        decoder.reset(32, 16);
        let mut commands = BitWriter::default();
        commands.put(0, 1);
        commands.command(4, 4);
        let mut data = BitWriter::default();
        let gray = |y: u32| (y << 12) | (32 << 6) | 32;
        data.put(0, 2);
        data.put(gray(19), 20);
        data.put(1, 2);
        data.put(2, 2);
        data.put(gray(19), 20);
        data.put(gray(201), 20);
        data.put(0xfe, 8);
        data.put(0xaa, 8);
        data.put(3, 2);
        data.put(0xfe, 8);
        data.put(0, 8);
        let top = decoder
            .decode_rect(VncRect::new(0, 0, 32, 8), &image(commands, data))
            .unwrap()
            .unwrap();
        let mut expected = [19, 19, 19, 255].repeat(32 * 7);
        expected.extend([19, 19, 19, 255].repeat(16));
        expected.extend([19, 19, 19, 255, 201, 201, 201, 255].repeat(4));
        expected.extend([201, 201, 201, 255].repeat(8));
        assert_eq!(top, expected);

        let mut above = BitWriter::default();
        above.put(0, 1);
        above.command(2, 4);
        let bottom = decoder
            .decode_rect(
                VncRect::new(0, 8, 32, 8),
                &image(above, BitWriter::default()),
            )
            .unwrap()
            .unwrap();
        assert_eq!(bottom, top);
    }

    #[test]
    fn huffman_chroma_refinement_is_recalled_from_cache() {
        let mut decoder = AppleAdaptiveDctDecoder::new();
        let rect = VncRect::new(0, 0, 8, 8);
        decoder.decode_rect(rect, &base(1, "dc")).unwrap();
        let mut data = BitWriter::default();
        data.put(1, 2);
        data.put(0, 6);
        data.put(0, 1);
        data.put(0b001, 3);
        data.put(0, 1);
        data.put(0b1010, 4);
        let payload = [vec![1, 1, 1], data.bytes].concat();
        let refined = decoder.decode_rect(rect, &payload).unwrap().unwrap();
        assert_ne!(&refined[..4], &refined[28..32]);
        assert_eq!(refined[0], refined[28]);
        assert_eq!(
            decoder
                .decode_rect(rect, &[1, 0, 0, 0xe0])
                .unwrap()
                .unwrap(),
            refined
        );
    }
}
