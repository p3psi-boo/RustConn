use super::{VncClientError, protocol_error};

const MAGIC: &[u8; 8] = b"bplist00";
const MAX_BYTES: usize = 1 << 20;
const MAX_OBJECTS: usize = 4096;
const MAX_DEPTH: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum BplistValue {
    Bool(bool),
    Int(i64),
    Uint(u64),
    Data(Vec<u8>),
    AsciiString(String),
    Utf16String(String),
    Array(Vec<Self>),
    Dict(Vec<(String, Self)>),
}

pub(super) fn encode_bplist00(value: &BplistValue) -> Result<Vec<u8>, VncClientError> {
    let mut encoder = Encoder {
        objects: Vec::new(),
        budget: MAX_BYTES,
    };
    let root = encoder.insert(value, 0)?;
    let ref_width = table_width(encoder.objects.len() - 1);
    let mut wire = MAGIC.to_vec();
    let mut offsets = Vec::with_capacity(encoder.objects.len());
    for object in encoder.objects {
        offsets.push(wire.len());
        match object {
            Object::Bytes(bytes) => wire.extend(bytes),
            Object::Refs { marker, len, ids } => {
                write_length(&mut wire, marker, len);
                for id in ids {
                    write_uint(&mut wire, id as u64, ref_width);
                }
            }
        }
    }
    let table = wire.len();
    let offset_width = table_width(table);
    for offset in &offsets {
        write_uint(&mut wire, *offset as u64, offset_width);
    }
    wire.extend_from_slice(&[0; 6]);
    wire.extend_from_slice(&[offset_width as u8, ref_width as u8]);
    for field in [offsets.len(), root, table] {
        write_uint(&mut wire, field as u64, 8);
    }
    if wire.len() > MAX_BYTES {
        return Err(invalid());
    }
    Ok(wire)
}

pub(super) fn decode_bplist00(wire: &[u8]) -> Result<BplistValue, VncClientError> {
    if !(MAGIC.len() + 32..=MAX_BYTES).contains(&wire.len()) || !wire.starts_with(MAGIC) {
        return Err(invalid());
    }
    let (body, trailer) = wire.split_at(wire.len() - 32);
    let (offset_width, ref_width) = (usize::from(trailer[6]), usize::from(trailer[7]));
    let count = read_usize(&trailer[8..16])?;
    let root = read_usize(&trailer[16..24])?;
    let table = read_usize(&trailer[24..32])?;
    if !matches!(offset_width, 1 | 2 | 4 | 8)
        || !matches!(ref_width, 1 | 2 | 4)
        || !(1..=MAX_OBJECTS).contains(&count)
        || root >= count
        || table < MAGIC.len()
        || body.len().checked_sub(table) != Some(count * offset_width)
    {
        return Err(invalid());
    }

    let mut offsets = body[table..]
        .chunks_exact(offset_width)
        .map(read_usize)
        .enumerate()
        .map(|(id, offset)| offset.map(|offset| (offset, id)))
        .collect::<Result<Vec<_>, _>>()?;
    offsets.sort_unstable();
    let mut objects = vec![&[][..]; count];
    for (index, &(start, id)) in offsets.iter().enumerate() {
        let end = offsets.get(index + 1).map_or(table, |&(offset, _)| offset);
        if start < MAGIC.len() || start >= end {
            return Err(invalid());
        }
        objects[id] = body.get(start..end).ok_or_else(invalid)?;
    }
    Decoder {
        objects,
        ref_width,
        remaining_objects: MAX_OBJECTS,
        budget: MAX_BYTES,
    }
    .object(root, 0)
}

enum Object {
    Bytes(Vec<u8>),
    Refs {
        marker: u8,
        len: usize,
        ids: Vec<usize>,
    },
}

struct Encoder {
    objects: Vec<Object>,
    budget: usize,
}

impl Encoder {
    fn push(&mut self, object: Object) -> Result<usize, VncClientError> {
        let id = self.objects.len();
        if id >= MAX_OBJECTS {
            return Err(invalid());
        }
        self.objects.push(object);
        Ok(id)
    }

    fn insert(&mut self, value: &BplistValue, depth: usize) -> Result<usize, VncClientError> {
        if depth > MAX_DEPTH {
            return Err(invalid());
        }

        let bytes = match value {
            BplistValue::Bool(value) => vec![if *value { 0x09 } else { 0x08 }],
            BplistValue::Int(value) => {
                let width = if *value < 0 {
                    8
                } else {
                    integer_width(*value as u64)
                };
                let mut bytes = vec![0x10 | width.trailing_zeros() as u8];
                write_uint(&mut bytes, *value as u64, width);
                bytes
            }
            BplistValue::Uint(value) => {
                let mut bytes = vec![0x14];
                bytes.extend_from_slice(&[0; 8]);
                bytes.extend_from_slice(&value.to_be_bytes());
                bytes
            }
            BplistValue::Data(data) => return self.insert_bytes(0x40, data),
            BplistValue::AsciiString(value) => {
                if !value.is_ascii() {
                    return Err(invalid());
                }
                return self.insert_bytes(0x50, value.as_bytes());
            }
            BplistValue::Utf16String(value) => {
                let units = value.encode_utf16().count();
                charge(&mut self.budget, units.checked_mul(3).ok_or_else(invalid)?)?;
                let mut bytes = Vec::new();
                write_length(&mut bytes, 0x60, units);
                bytes.extend(value.encode_utf16().flat_map(u16::to_be_bytes));
                bytes
            }
            BplistValue::Array(values) if values.len() <= MAX_OBJECTS => {
                let ids = values
                    .iter()
                    .map(|item| self.insert(item, depth + 1))
                    .collect::<Result<_, _>>()?;
                return self.push(Object::Refs {
                    marker: 0xa0,
                    len: values.len(),
                    ids,
                });
            }
            BplistValue::Dict(entries) if entries.len() <= MAX_OBJECTS / 2 => {
                let mut ids = Vec::with_capacity(entries.len() * 2);
                for (key, _) in entries {
                    ids.push(if key.is_ascii() {
                        self.insert_bytes(0x50, key.as_bytes())?
                    } else {
                        if key.len() > self.budget {
                            return Err(invalid());
                        }
                        self.insert(&BplistValue::Utf16String(key.clone()), depth + 1)?
                    });
                }
                for (_, item) in entries {
                    ids.push(self.insert(item, depth + 1)?);
                }
                return self.push(Object::Refs {
                    marker: 0xd0,
                    len: entries.len(),
                    ids,
                });
            }
            BplistValue::Array(_) | BplistValue::Dict(_) => return Err(invalid()),
        };
        self.push(Object::Bytes(bytes))
    }

    fn insert_bytes(&mut self, marker: u8, data: &[u8]) -> Result<usize, VncClientError> {
        charge(&mut self.budget, data.len())?;
        let mut bytes = Vec::new();
        write_length(&mut bytes, marker, data.len());
        bytes.extend_from_slice(data);
        self.push(Object::Bytes(bytes))
    }
}

struct Decoder<'a> {
    objects: Vec<&'a [u8]>,
    ref_width: usize,
    remaining_objects: usize,
    budget: usize,
}

impl Decoder<'_> {
    fn object(&mut self, id: usize, depth: usize) -> Result<BplistValue, VncClientError> {
        if depth > MAX_DEPTH {
            return Err(invalid());
        }
        charge(&mut self.remaining_objects, 1)?;
        let (&marker, body) = self
            .objects
            .get(id)
            .and_then(|record| record.split_first())
            .ok_or_else(invalid)?;
        match marker {
            0x08 | 0x09 if body.is_empty() => Ok(BplistValue::Bool(marker == 0x09)),
            0x10..=0x13 if body.len() == 1 << (marker & 0x0f) => {
                Ok(BplistValue::Int(read_uint(body)? as i64))
            }
            0x14 if body.len() == 16 && body[..8] == [0; 8] => {
                Ok(BplistValue::Uint(read_uint(&body[8..])?))
            }
            0x40..=0x6f => self.scalar(marker, body),
            0xa0..=0xaf | 0xd0..=0xdf => self.container(marker, body, depth),
            _ => Err(invalid()),
        }
    }

    fn scalar(&mut self, marker: u8, body: &[u8]) -> Result<BplistValue, VncClientError> {
        let (len, body) = read_length(marker, body)?;
        match marker >> 4 {
            4 if body.len() == len => {
                charge(&mut self.budget, len)?;
                Ok(BplistValue::Data(body.to_vec()))
            }
            5 if body.len() == len && body.is_ascii() => {
                charge(&mut self.budget, len)?;
                Ok(BplistValue::AsciiString(
                    String::from_utf8(body.to_vec()).map_err(|_| invalid())?,
                ))
            }
            6 if len.checked_mul(2) == Some(body.len()) => {
                charge(&mut self.budget, len.checked_mul(3).ok_or_else(invalid)?)?;
                let units = body
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .copied()
                    .map(u16::from_be_bytes);
                let value = char::decode_utf16(units)
                    .collect::<Result<String, _>>()
                    .map_err(|_| invalid())?;
                Ok(BplistValue::Utf16String(value))
            }
            _ => Err(invalid()),
        }
    }

    fn container(
        &mut self,
        marker: u8,
        body: &[u8],
        depth: usize,
    ) -> Result<BplistValue, VncClientError> {
        let (len, body) = read_length(marker, body)?;
        let dictionary = marker >> 4 == 0xd;
        let list_width = self.ref_width;
        let refs = len
            .checked_mul(if dictionary { 2 } else { 1 })
            .ok_or_else(invalid)?;
        if refs > self.remaining_objects || refs * list_width != body.len() {
            return Err(invalid());
        }
        if dictionary {
            let (keys, values) = body.split_at(len * list_width);
            let mut entries = Vec::with_capacity(len);
            for (key, value) in keys
                .chunks_exact(list_width)
                .zip(values.chunks_exact(list_width))
            {
                let key = match self.object(read_usize(key)?, depth + 1)? {
                    BplistValue::AsciiString(key) | BplistValue::Utf16String(key) => key,
                    _ => return Err(invalid()),
                };
                entries.push((key, self.object(read_usize(value)?, depth + 1)?));
            }
            Ok(BplistValue::Dict(entries))
        } else {
            body.chunks_exact(list_width)
                .map(|id| self.object(read_usize(id)?, depth + 1))
                .collect::<Result<_, _>>()
                .map(BplistValue::Array)
        }
    }
}

fn invalid() -> VncClientError {
    protocol_error("Invalid or oversized Apple media binary plist")
}

fn charge(remaining: &mut usize, amount: usize) -> Result<(), VncClientError> {
    *remaining = remaining.checked_sub(amount).ok_or_else(invalid)?;
    Ok(())
}

fn read_uint(bytes: &[u8]) -> Result<u64, VncClientError> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(invalid());
    }
    Ok(bytes
        .iter()
        .fold(0, |value, &byte| (value << 8) | u64::from(byte)))
}

fn read_usize(bytes: &[u8]) -> Result<usize, VncClientError> {
    usize::try_from(read_uint(bytes)?).map_err(|_| invalid())
}

fn write_uint(bytes: &mut Vec<u8>, value: u64, width: usize) {
    bytes.extend_from_slice(&value.to_be_bytes()[8 - width..]);
}

fn table_width(value: usize) -> usize {
    if u8::try_from(value).is_ok() {
        1
    } else if u16::try_from(value).is_ok() {
        2
    } else {
        4
    }
}

fn integer_width(value: u64) -> usize {
    if u32::try_from(value).is_ok() {
        table_width(value as usize)
    } else {
        8
    }
}

fn write_length(bytes: &mut Vec<u8>, marker: u8, len: usize) {
    if len < 15 {
        bytes.push(marker | len as u8);
    } else {
        let width = integer_width(len as u64);
        bytes.extend_from_slice(&[marker | 0x0f, 0x10 | width.trailing_zeros() as u8]);
        write_uint(bytes, len as u64, width);
    }
}

fn read_length(marker: u8, body: &[u8]) -> Result<(usize, &[u8]), VncClientError> {
    if marker & 0x0f < 15 {
        return Ok((usize::from(marker & 0x0f), body));
    }
    let (&size, rest) = body.split_first().ok_or_else(invalid)?;
    if !(0x10..=0x13).contains(&size) {
        return Err(invalid());
    }
    let (length, body) = rest
        .split_at_checked(1 << (size & 0x0f))
        .ok_or_else(invalid)?;
    Ok((read_usize(length)?, body))
}

#[cfg(test)]
mod tests {
    use super::{BplistValue, decode_bplist00, encode_bplist00};

    #[test]
    fn supported_values_round_trip_with_wide_reference_table() {
        let values = (0..260).map(BplistValue::Int).collect();
        let value = BplistValue::Dict(vec![
            ("unicode".into(), BplistValue::Utf16String("Піксель".into())),
            ("array".into(), BplistValue::Array(values)),
            ("bool".into(), BplistValue::Bool(true)),
            ("max".into(), BplistValue::Uint(u64::MAX)),
            ("min".into(), BplistValue::Int(i64::MIN)),
            ("data".into(), BplistValue::Data(vec![5; 65_536])),
        ]);
        let wire = encode_bplist00(&value).unwrap();
        assert_eq!(&wire[wire.len() - 26..wire.len() - 24], &[4, 2]);
        assert_eq!(decode_bplist00(&wire).unwrap(), value);
    }

    #[test]
    fn rejects_a_cycle_and_objects_outside_the_object_table() {
        let mut wire =
            encode_bplist00(&BplistValue::Array(vec![BplistValue::Bool(false)])).unwrap();
        wire[10] = 1;
        assert!(decode_bplist00(&wire).is_err());
        wire[10] = 0;
        wire[11] = 99;
        assert!(decode_bplist00(&wire).is_err());
    }
}
