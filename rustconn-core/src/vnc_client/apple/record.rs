use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Instant;

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use crypto_bigint::CtEq;
use ring::digest::{Context, Digest, SHA1_FOR_LEGACY_USE_ONLY};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use super::super::VncClientError;

pub(crate) const DECRYPT_RECEIVED_ACK: [u8; 8] = [0x12, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00];

const BLOCK_LEN: usize = 16;
const CHECKSUM_LEN: usize = 20;
const MAX_PAYLOAD: usize = 65_520 - 2 - CHECKSUM_LEN;

type SecretBlock = Zeroizing<[u8; BLOCK_LEN]>;

struct RecordDirection {
    iv: SecretBlock,
    sequence: u32,
}

pub(crate) struct RecordLayer {
    key: SecretBlock,
    send: RecordDirection,
    receive: RecordDirection,
}

impl RecordLayer {
    pub(crate) fn new(key: SecretBlock, iv: SecretBlock) -> Result<Self, VncClientError> {
        Ok(Self {
            key,
            send: RecordDirection {
                iv: iv.clone(),
                sequence: 0,
            },
            receive: RecordDirection { iv, sequence: 0 },
        })
    }

    pub(crate) fn unwrap_key_iv(
        session_key: &[u8; 16],
        wrapped_key: &[u8; 16],
        wrapped_iv: &[u8; 16],
    ) -> Result<(SecretBlock, SecretBlock), VncClientError> {
        let cipher = Aes128::new(session_key.into());
        let mut key = Zeroizing::new(*wrapped_key);
        let mut iv = Zeroizing::new(*wrapped_iv);
        cipher.decrypt_block((&mut *key).into());
        cipher.decrypt_block((&mut *iv).into());
        Ok((key, iv))
    }

    pub(crate) fn open_one(
        &mut self,
        input: &[u8],
        plain: &mut Vec<u8>,
    ) -> Result<Option<usize>, VncClientError> {
        let [hi, lo, rest @ ..] = input else {
            return Ok(None);
        };
        let len = usize::from(u16::from_be_bytes([*hi, *lo]));
        if len < 2 * BLOCK_LEN || !len.is_multiple_of(BLOCK_LEN) {
            return Err(protocol_error("Invalid Apple encrypted record length"));
        }
        let Some(encrypted) = rest.get(..len) else {
            return Ok(None);
        };
        let next_sequence = self
            .receive
            .sequence
            .checked_add(1)
            .ok_or_else(sequence_error)?;
        let mut decrypted = Zeroizing::new(encrypted.to_vec());
        let cipher = Aes128::new((&*self.key).into());
        let mut previous = &self.receive.iv[..];
        for (source, block) in encrypted
            .as_chunks::<BLOCK_LEN>()
            .0
            .iter()
            .zip(decrypted.as_chunks_mut::<BLOCK_LEN>().0)
        {
            cipher.decrypt_block(block.into());
            for (byte, iv) in block.iter_mut().zip(previous) {
                *byte ^= iv;
            }
            previous = source;
        }
        let (body, received_checksum) = decrypted.split_at(len - CHECKSUM_LEN);
        let payload_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
        let payload = body
            .get(2..2 + payload_len)
            .ok_or_else(|| protocol_error("Apple encrypted payload exceeds its record"))?;
        if !bool::from(
            checksum(self.receive.sequence, body)
                .as_ref()
                .ct_eq(received_checksum),
        ) {
            return Err(protocol_error("Apple encrypted record checksum mismatch"));
        }

        self.receive
            .iv
            .copy_from_slice(&encrypted[len - BLOCK_LEN..]);
        self.receive.sequence = next_sequence;
        plain.extend_from_slice(payload);
        Ok(Some(2 + len))
    }

    pub(crate) fn seal(&mut self, plain: &[u8], out: &mut Vec<u8>) -> Result<(), VncClientError> {
        let record_count =
            u32::try_from(plain.len().div_ceil(MAX_PAYLOAD)).map_err(|_| sequence_error())?;
        self.send
            .sequence
            .checked_add(record_count)
            .ok_or_else(sequence_error)?;
        let cipher = Aes128::new((&*self.key).into());
        for payload in plain.chunks(MAX_PAYLOAD) {
            let len = (2 + payload.len() + CHECKSUM_LEN).next_multiple_of(BLOCK_LEN);
            let mut record = Zeroizing::new(vec![0; len]);
            let (body, checksum_bytes) = record.split_at_mut(len - CHECKSUM_LEN);
            let payload_len = u16::try_from(payload.len())
                .map_err(|_| protocol_error("Apple payload is too long"))?;
            let frame_len = u16::try_from(len)
                .map_err(|_| protocol_error("Apple encrypted record is too long"))?;
            body[..2].copy_from_slice(&payload_len.to_be_bytes());
            body[2..2 + payload.len()].copy_from_slice(payload);
            checksum_bytes.copy_from_slice(checksum(self.send.sequence, body).as_ref());

            for block in record.as_chunks_mut::<BLOCK_LEN>().0 {
                for (byte, iv) in block.iter_mut().zip(self.send.iv.iter()) {
                    *byte ^= iv;
                }
                cipher.encrypt_block(block.into());
                self.send.iv.copy_from_slice(block);
            }
            self.send.sequence += 1;
            out.extend_from_slice(&frame_len.to_be_bytes());
            out.extend_from_slice(&record);
        }
        Ok(())
    }
}

fn checksum(sequence: u32, body: &[u8]) -> Digest {
    let mut hash = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    hash.update(&sequence.to_be_bytes());
    hash.update(body);
    hash.finish()
}

fn protocol_error(reason: &str) -> VncClientError {
    VncClientError::ProtocolError(reason.into())
}

fn sequence_error() -> VncClientError {
    protocol_error("Apple encrypted record sequence exhausted")
}

pub(crate) struct AppleInputCipher {
    key: SecretBlock,
    last_pointer_event: Mutex<Option<Instant>>,
}

impl AppleInputCipher {
    pub(crate) fn new(session_key: SecretBlock) -> Self {
        Self {
            key: session_key,
            last_pointer_event: Mutex::new(None),
        }
    }

    pub(crate) fn update_key(&mut self, key: SecretBlock) {
        self.key = key;
    }

    pub(crate) fn encrypt_event(&self, plain_event: &[u8]) -> Result<Vec<u8>, VncClientError> {
        let mut block = Zeroizing::new([0; BLOCK_LEN]);
        match plain_event {
            [4, down, _, _, keysym @ ..] if keysym.len() == 4 => {
                block[0] = 0xff;
                block[1] = *down;
                block[2..6].copy_from_slice(keysym);
            }
            [5, buttons, coords @ ..] if coords.len() == 4 => {
                let now = Instant::now();
                let elapsed = self
                    .last_pointer_event
                    .lock()
                    .map_err(|_| protocol_error("Apple pointer timing state is unavailable"))?
                    .replace(now)
                    .map_or(0, |previous| now.duration_since(previous).as_micros());
                block[6..10]
                    .copy_from_slice(&u32::try_from(elapsed).unwrap_or(u32::MAX).to_be_bytes());
                block[10] = 0xff;
                block[11] = *buttons;
                block[12..].copy_from_slice(coords);
            }
            _ => return Err(protocol_error("Unsupported Apple encrypted input event")),
        }
        Aes128::new((&*self.key).into()).encrypt_block((&mut *block).into());
        let mut message = Vec::with_capacity(2 + BLOCK_LEN);
        message.extend_from_slice(&[0x10, 0]);
        message.extend_from_slice(&block[..]);
        Ok(message)
    }
}

pub(crate) struct AppleStream {
    tcp: TcpStream,
    read_plain_buf: Vec<u8>,
    plain_offset: usize,
    read_cipher_buf: Vec<u8>,
    cipher_offset: usize,
    record: Option<RecordLayer>,
}

impl AppleStream {
    pub(crate) fn new(tcp: TcpStream) -> Self {
        Self {
            tcp,
            read_plain_buf: Vec::new(),
            plain_offset: 0,
            read_cipher_buf: Vec::new(),
            cipher_offset: 0,
            record: None,
        }
    }

    async fn fill_plain(&mut self) -> Result<(), VncClientError> {
        if self.plain_offset < self.read_plain_buf.len() {
            return Ok(());
        }
        self.read_plain_buf.clear();
        self.plain_offset = 0;
        let mut chunk = [0; 8192];
        loop {
            if self.has_buffered_data()
                && let Some(record) = &mut self.record
                && let Some(consumed) = record.open_one(
                    &self.read_cipher_buf[self.cipher_offset..],
                    &mut self.read_plain_buf,
                )?
            {
                self.cipher_offset += consumed;
                if !self.read_plain_buf.is_empty() {
                    return Ok(());
                }
                continue;
            }
            let count = self.tcp.read(&mut chunk).await?;
            if count == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            if self.record.is_none() {
                self.read_plain_buf.extend_from_slice(&chunk[..count]);
                return Ok(());
            }
            self.read_cipher_buf.drain(..self.cipher_offset);
            self.cipher_offset = 0;
            self.read_cipher_buf.extend_from_slice(&chunk[..count]);
        }
    }

    pub(crate) async fn read_exact(&mut self, mut dst: &mut [u8]) -> Result<(), VncClientError> {
        while !dst.is_empty() {
            self.fill_plain().await?;
            let remaining = &self.read_plain_buf[self.plain_offset..];
            let count = remaining.len().min(dst.len());
            let (head, tail) = dst.split_at_mut(count);
            head.copy_from_slice(&remaining[..count]);
            self.plain_offset += count;
            dst = tail;
        }
        Ok(())
    }

    pub(crate) async fn read_u8(&mut self) -> Result<u8, VncClientError> {
        self.fill_plain().await?;
        let byte = self.read_plain_buf[self.plain_offset];
        self.plain_offset += 1;
        Ok(byte)
    }

    pub(crate) async fn encrypted_record_start(&mut self) -> Result<Option<&[u8]>, VncClientError> {
        if self.record.is_none() {
            return Ok(None);
        }
        self.fill_plain().await?;
        Ok((self.plain_offset == 0).then_some(self.read_plain_buf.as_slice()))
    }

    pub(crate) fn advance_plain(&mut self, count: usize) {
        self.plain_offset += count;
    }

    pub(crate) async fn read_u16_be(&mut self) -> Result<u16, VncClientError> {
        let mut bytes = [0; 2];
        self.read_exact(&mut bytes).await?;
        Ok(u16::from_be_bytes(bytes))
    }

    pub(crate) async fn read_u32_be(&mut self) -> Result<u32, VncClientError> {
        let mut bytes = [0; 4];
        self.read_exact(&mut bytes).await?;
        Ok(u32::from_be_bytes(bytes))
    }

    pub(crate) async fn read_i32_be(&mut self) -> Result<i32, VncClientError> {
        let mut bytes = [0; 4];
        self.read_exact(&mut bytes).await?;
        Ok(i32::from_be_bytes(bytes))
    }

    pub(crate) async fn write_all(&mut self, data: &[u8]) -> Result<(), VncClientError> {
        if let Some(record) = &mut self.record {
            let mut cipher = Vec::new();
            record.seal(data, &mut cipher)?;
            self.tcp.write_all(&cipher).await?;
        } else {
            self.tcp.write_all(data).await?;
        }
        Ok(())
    }

    pub(crate) async fn activate_encryption(
        &mut self,
        key: SecretBlock,
        iv: SecretBlock,
        send_ack: bool,
    ) -> Result<(), VncClientError> {
        let record = RecordLayer::new(key, iv)?;
        if self.record.is_none() {
            if send_ack {
                self.tcp.write_all(&DECRYPT_RECEIVED_ACK).await?;
            }
            self.read_plain_buf.drain(..self.plain_offset);
            self.read_plain_buf
                .extend_from_slice(&self.read_cipher_buf[self.cipher_offset..]);
            self.read_cipher_buf = std::mem::take(&mut self.read_plain_buf);
            self.plain_offset = 0;
            self.cipher_offset = 0;
        }
        self.record = Some(record);
        Ok(())
    }

    pub(crate) fn has_buffered_data(&self) -> bool {
        self.plain_offset < self.read_plain_buf.len()
            || self.cipher_offset < self.read_cipher_buf.len()
    }

    pub(crate) fn peer_addr(&self) -> Result<SocketAddr, VncClientError> {
        Ok(self.tcp.peer_addr()?)
    }
}

#[cfg(test)]
mod tests {
    use super::{AppleInputCipher, AppleStream, RecordLayer, SecretBlock};
    use aes::Aes128;
    use aes::cipher::{BlockCipherDecrypt, KeyInit};
    use std::future::{Future, poll_fn};
    use std::task::Poll;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use zeroize::Zeroizing;

    const FIRST: &str = "0020d0d26827c3ef5d5a2b75ba648fddf1104ac6cfb63a79ebdb7e5f25d644b0d9b9";
    const SECOND: &str = "0030483c47b23a84ada43dea91c89d2a191e84195beababac5b8209153f48ff340815cad4485ad76995f867af00dab775fb7";
    const RAW_UPDATE: &str = "000000010000000000020001000000000102030405060708";

    fn key_iv() -> (SecretBlock, SecretBlock) {
        (
            Zeroizing::new(std::array::from_fn(|i| (i * 7 + 1) as u8)),
            Zeroizing::new(std::array::from_fn(|i| (i * 11 + 3) as u8)),
        )
    }

    #[test]
    fn encrypted_pointer_preserves_apple_button_order() {
        let (key, _) = key_iv();
        let aes = Aes128::new((&*key).into());
        let input = AppleInputCipher::new(key);
        for buttons in [0x04, 0x02] {
            let wire = input.encrypt_event(&[5, buttons, 0, 1, 0, 2]).unwrap();
            let mut block: [u8; 16] = wire[2..].try_into().unwrap();
            aes.decrypt_block((&mut block).into());
            assert_eq!(&block[10..], &[0xff, buttons, 0, 1, 0, 2]);
        }
    }

    #[test]
    fn fragmented_and_corrupt_records_do_not_advance_chain() {
        let payload = hex::decode(RAW_UPDATE).unwrap();
        let first = hex::decode(FIRST).unwrap();
        let second = hex::decode(SECOND).unwrap();
        let (key, iv) = key_iv();
        let mut layer = RecordLayer::new(key, iv).unwrap();
        let mut wire = Vec::new();
        layer.seal(&payload[..9], &mut wire).unwrap();
        layer.seal(&payload[9..], &mut wire).unwrap();
        assert_eq!(wire, [first.as_slice(), &second].concat());

        let mut plain = Vec::new();
        for end in 0..first.len() {
            assert_eq!(layer.open_one(&first[..end], &mut plain).unwrap(), None);
        }
        let mut corrupt = first.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(layer.open_one(&corrupt, &mut plain).is_err());
        assert!(plain.is_empty());
        assert_eq!(
            layer.open_one(&wire, &mut plain).unwrap(),
            Some(first.len())
        );
        assert_eq!(
            layer.open_one(&second, &mut plain).unwrap(),
            Some(second.len())
        );
        assert_eq!(plain, payload);
    }

    #[test]
    fn large_payload_is_split_into_chained_records() {
        let (key, iv) = key_iv();
        let mut layer = RecordLayer::new(key, iv).unwrap();
        let payload = vec![42; super::MAX_PAYLOAD + 1];
        let mut wire = Vec::new();
        let mut plain = Vec::new();
        layer.seal(&payload, &mut wire).unwrap();
        let start = layer.open_one(&wire, &mut plain).unwrap().unwrap();
        assert_eq!(plain.len(), super::MAX_PAYLOAD);
        assert_eq!(
            layer.open_one(&wire[start..], &mut plain).unwrap(),
            Some(wire.len() - start)
        );
        assert_eq!(plain, payload);
    }

    #[tokio::test]
    async fn key_update_and_partial_record_can_share_the_tcp_read() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut server = server.unwrap().0;
        let mut stream = AppleStream::new(client.unwrap());
        let session_key = hex::decode("55a54008ad1ba589aa210d2629c1df41")
            .unwrap()
            .try_into()
            .unwrap();
        let update = hex::decode(concat!(
            "0000000100000000000000000000044f00000001",
            "6e7e2f3dbb6165b4104b5b4a8b396d36f5e63eaabec42dfbf8f52bd6efcc4d8b",
        ))
        .unwrap();
        let first = hex::decode(FIRST).unwrap();
        let second = hex::decode(SECOND).unwrap();
        server
            .write_all(&[update.as_slice(), &first[..15]].concat())
            .await
            .unwrap();

        let mut prefix = [0; 20];
        stream.read_exact(&mut prefix).await.unwrap();
        assert_eq!(prefix, update[..20]);
        let mut wrapped_key = [0; 16];
        let mut wrapped_iv = [0; 16];
        stream.read_exact(&mut wrapped_key).await.unwrap();
        stream.read_exact(&mut wrapped_iv).await.unwrap();
        let (key, iv) =
            RecordLayer::unwrap_key_iv(&session_key, &wrapped_key, &wrapped_iv).unwrap();
        let (expected_key, expected_iv) = key_iv();
        assert_eq!(*key, *expected_key);
        assert_eq!(*iv, *expected_iv);
        stream.activate_encryption(key, iv, true).await.unwrap();
        let mut ack = [0; 8];
        server.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack, [0x12, 0, 0, 2, 0, 1, 0, 0]);

        {
            let mut read = std::pin::pin!(stream.read_u8());
            poll_fn(|cx| {
                assert!(read.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        server
            .write_all(&[&first[15..], &second].concat())
            .await
            .unwrap();
        let mut actual = [0; 24];
        actual[0] = stream.read_u8().await.unwrap();
        stream.read_exact(&mut actual[1..]).await.unwrap();
        assert_eq!(hex::encode(actual), RAW_UPDATE);
    }
}
