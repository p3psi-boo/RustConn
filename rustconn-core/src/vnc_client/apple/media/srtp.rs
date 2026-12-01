use aes::cipher::{KeyIvInit, StreamCipher};
use crypto_bigint::ctutils::CtEq;
use ring::hmac;
use zeroize::Zeroizing;

use super::{VncClientError, protocol_error};

type SrtpCipher = ctr::Ctr128BE<aes::Aes256>;
pub(super) type MediaKey = Zeroizing<[u8; 46]>;
const TAG_LEN: usize = 10;
const SRTCP_ENCRYPTED: u32 = 1 << 31;
pub(super) const RTP_REPLAY_PACKETS: u16 = 1024;

struct SessionKeys {
    cipher: Zeroizing<[u8; 32]>,
    auth: Zeroizing<[u8; 20]>,
    salt: Zeroizing<[u8; 14]>,
}

impl SessionKeys {
    fn derive(master: &MediaKey, first_label: u8) -> Self {
        fn key<const N: usize>(master: &MediaKey, label: u8) -> Zeroizing<[u8; N]> {
            let mut iv = Zeroizing::new([0; 16]);
            iv[..14].copy_from_slice(&master[32..]);
            iv[7] ^= label;
            let mut derived = Zeroizing::new([0; N]);
            SrtpCipher::new((&master.as_chunks::<32>().0[0]).into(), (&*iv).into())
                .apply_keystream(derived.as_mut());
            derived
        }
        Self {
            cipher: key(master, first_label),
            auth: key(master, first_label + 1),
            salt: key(master, first_label + 2),
        }
    }

    fn transform(&self, payload: &mut [u8], ssrc: u32, index: u64) {
        let mut nonce = Zeroizing::new([0; 16]);
        nonce[..14].copy_from_slice(self.salt.as_ref());
        for (byte, ssrc_byte) in nonce[4..8].iter_mut().zip(ssrc.to_be_bytes()) {
            *byte ^= ssrc_byte;
        }
        for (byte, index_byte) in nonce[8..14].iter_mut().zip(&index.to_be_bytes()[2..]) {
            *byte ^= index_byte;
        }
        SrtpCipher::new((&*self.cipher).into(), (&*nonce).into()).apply_keystream(payload);
    }

    fn tag(&self, packet: &[u8], roc: Option<u32>) -> hmac::Tag {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, self.auth.as_ref());
        let mut context = hmac::Context::with_key(&key);
        context.update(packet);
        if let Some(roc) = roc {
            context.update(&roc.to_be_bytes());
        }
        context.sign()
    }

    fn authenticate(&self, packet: &[u8], tag: &[u8], roc: Option<u32>) -> bool {
        self.tag(packet, roc).as_ref()[..TAG_LEN].ct_eq(tag).into()
    }
}

struct ReplayWindow<const WORDS: usize> {
    highest: Option<u64>,
    seen: [u64; WORDS],
}

impl<const WORDS: usize> Default for ReplayWindow<WORDS> {
    fn default() -> Self {
        Self {
            highest: None,
            seen: [0; WORDS],
        }
    }
}

impl<const WORDS: usize> ReplayWindow<WORDS> {
    const CAPACITY: u64 = WORDS as u64 * 64;

    fn accepts(&self, index: u64) -> bool {
        let Some(highest) = self.highest else {
            return true;
        };
        index > highest
            || (highest - index < Self::CAPACITY
                && self.seen[index as usize / 64 % WORDS] & (1 << (index % 64)) == 0)
    }

    fn record(&mut self, index: u64) {
        if let Some(highest) = self.highest {
            if index.saturating_sub(highest) >= Self::CAPACITY {
                self.seen.fill(0);
            } else {
                for expired in highest + 1..index {
                    self.seen[expired as usize / 64 % WORDS] &= !(1 << (expired % 64));
                }
            }
        }
        self.highest = Some(self.highest.map_or(index, |highest| highest.max(index)));
        self.seen[index as usize / 64 % WORDS] |= 1 << (index % 64);
    }
}

pub(super) struct RtpHeader {
    pub(super) len: usize,
    pub(super) timestamp: u32,
    pub(super) sequence: u16,
    pub(super) ssrc: u32,
    pub(super) marker: bool,
}

impl RtpHeader {
    pub(super) fn parse(packet: &[u8]) -> Option<Self> {
        if packet.len() < 12 || packet[0] >> 6 != 2 {
            return None;
        }
        let mut len = 12 + 4 * usize::from(packet[0] & 0x0f);
        if packet[0] & 0x10 != 0 {
            let ext = packet.get(len..len + 4)?;
            len += 4 + 4 * usize::from(u16::from_be_bytes([ext[2], ext[3]]));
        }
        (len <= packet.len()).then(|| Self {
            len,
            timestamp: u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]),
            sequence: u16::from_be_bytes([packet[2], packet[3]]),
            ssrc: u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]),
            marker: packet[1] & 0x80 != 0,
        })
    }
}

pub(super) struct SrtpContext {
    keys: SessionKeys,
    replay: ReplayWindow<{ RTP_REPLAY_PACKETS as usize / 64 }>,
}

impl SrtpContext {
    pub(super) fn new(master: &MediaKey) -> Self {
        Self {
            keys: SessionKeys::derive(master, 0),
            replay: ReplayWindow::default(),
        }
    }

    pub(super) fn unprotect(&mut self, packet: &[u8]) -> Option<(RtpHeader, Vec<u8>)> {
        let (encrypted, tag) = packet.split_at_checked(packet.len().checked_sub(TAG_LEN)?)?;
        let header = RtpHeader::parse(encrypted)?;
        let roc = self.estimate_roc(header.sequence)?;
        let index = (u64::from(roc) << 16) | u64::from(header.sequence);
        if !self.replay.accepts(index) || !self.keys.authenticate(encrypted, tag, Some(roc)) {
            return None;
        }

        let mut payload = encrypted[header.len..].to_vec();
        self.keys.transform(&mut payload, header.ssrc, index);
        if encrypted[0] & 0x20 != 0 {
            let padding = usize::from(*payload.last()?);
            if padding == 0 || padding > payload.len() {
                return None;
            }
            payload.truncate(payload.len() - padding);
        }
        self.replay.record(index);
        Some((header, payload))
    }

    fn estimate_roc(&self, sequence: u16) -> Option<u32> {
        let Some(highest) = self.replay.highest else {
            return Some(0);
        };
        let roc = (highest >> 16) as u32;
        let delta = i32::from(sequence) - i32::from(highest as u16);
        if delta < -0x8000 {
            roc.checked_add(1)
        } else if delta > 0x8000 && roc != 0 {
            Some(roc - 1)
        } else {
            Some(roc)
        }
    }

    pub(super) fn highest_sequence(&self) -> u32 {
        self.replay.highest.unwrap_or(0) as u32
    }
}

pub(super) struct SrtcpContext {
    keys: SessionKeys,
    send_index: u32,
    replay: ReplayWindow<1>,
}

impl SrtcpContext {
    pub(super) fn new(master: &MediaKey) -> Self {
        Self {
            keys: SessionKeys::derive(master, 3),
            send_index: 0,
            replay: ReplayWindow::default(),
        }
    }

    pub(super) fn protect(&mut self, rtcp: &[u8]) -> Result<Vec<u8>, VncClientError> {
        let ssrc = rtcp_ssrc(rtcp).ok_or_else(|| protocol_error("Invalid outbound RTCP packet"))?;
        let index = self.send_index + 1;
        if index >= SRTCP_ENCRYPTED {
            return Err(protocol_error("Apple media SRTCP index exhausted"));
        }
        self.send_index = index;
        let mut packet = Vec::with_capacity(rtcp.len() + 4 + TAG_LEN);
        packet.extend_from_slice(rtcp);
        self.keys
            .transform(&mut packet[8..], ssrc, u64::from(index));
        packet.extend_from_slice(&(index | SRTCP_ENCRYPTED).to_be_bytes());
        let tag = self.keys.tag(&packet, None);
        packet.extend_from_slice(&tag.as_ref()[..TAG_LEN]);
        Ok(packet)
    }

    pub(super) fn unprotect(&mut self, srtcp: &[u8]) -> Option<Vec<u8>> {
        let (authenticated, tag) = srtcp.split_at_checked(srtcp.len().checked_sub(TAG_LEN)?)?;
        let (rtcp, index_bytes) =
            authenticated.split_at_checked(authenticated.len().checked_sub(4)?)?;
        let ssrc = rtcp_ssrc(rtcp)?;
        let word = u32::from_be_bytes(index_bytes.try_into().ok()?);
        let index = u64::from(word & !SRTCP_ENCRYPTED);
        if !self.replay.accepts(index) || !self.keys.authenticate(authenticated, tag, None) {
            return None;
        }
        let mut packet = rtcp.to_vec();
        if word & SRTCP_ENCRYPTED != 0 {
            self.keys.transform(&mut packet[8..], ssrc, index);
        }
        self.replay.record(index);
        Some(packet)
    }
}

fn rtcp_ssrc(packet: &[u8]) -> Option<u32> {
    (packet.len() >= 8 && packet[0] >> 6 == 2 && (192..=223).contains(&packet[1]))
        .then(|| u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]))
}

pub(super) fn receiver_report(sender: u32, source: Option<(u32, u32)>) -> Vec<u8> {
    let mut packet = if source.is_some() {
        vec![0x81, 201, 0, 7]
    } else {
        vec![0x80, 201, 0, 1]
    };
    packet.extend_from_slice(&sender.to_be_bytes());
    if let Some((ssrc, highest_sequence)) = source {
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(&[0; 4]);
        packet.extend_from_slice(&highest_sequence.to_be_bytes());
        packet.extend_from_slice(&[0; 12]);
    }
    packet
}

pub(super) fn build_rtcp_rr_sdes(ssrc: u32, remote_ssrc: u32, highest_sequence: u32) -> Vec<u8> {
    let mut packet = receiver_report(ssrc, Some((remote_ssrc, highest_sequence)));
    packet.extend_from_slice(&[0x81, 202, 0, 2]);
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&[1, 0, 0, 0]);
    packet
}

pub(super) fn full_intra_request(sender: u32, source: u32, sequence: u8) -> [u8; 20] {
    let mut packet = [0; 20];
    packet[..4].copy_from_slice(&[0x84, 206, 0, 4]);
    packet[4..8].copy_from_slice(&sender.to_be_bytes());
    packet[12..16].copy_from_slice(&source.to_be_bytes());
    packet[16] = sequence;
    packet
}

pub(super) fn generic_nack(
    sender: u32,
    source: u32,
    missing: impl Iterator<Item = u16>,
) -> Vec<u8> {
    let mut packet = vec![0x81, 205, 0, 0];
    packet.extend_from_slice(&sender.to_be_bytes());
    packet.extend_from_slice(&source.to_be_bytes());
    let mut missing = missing.peekable();
    while let Some(first) = missing.next() {
        let mut mask = 0u16;
        while let Some(next) = missing.next_if(|next| next.wrapping_sub(first) <= 16) {
            mask |= 1 << (next.wrapping_sub(first) - 1);
        }
        packet.extend_from_slice(&first.to_be_bytes());
        packet.extend_from_slice(&mask.to_be_bytes());
    }
    let words = (packet.len() / 4 - 1) as u16;
    packet[2..4].copy_from_slice(&words.to_be_bytes());
    packet
}

pub(super) fn rate_control(
    sender: u32,
    timestamp: u32,
    delay_ms: u16,
    send_time_q10: u16,
    received: u16,
    burst_loss: u8,
    bandwidth_kbps: u16,
) -> [u8; 32] {
    let mut packet = [0; 32];
    packet[..4].copy_from_slice(&[0x80, 204, 0, 7]);
    packet[4..8].copy_from_slice(&sender.to_be_bytes());
    packet[8..16].copy_from_slice(b"RCTL\x85\0\0\x04");
    packet[16..18].copy_from_slice(&((timestamp >> 8) as u16).to_be_bytes());
    packet[22..24].copy_from_slice(&delay_ms.to_be_bytes());
    packet[24..26].copy_from_slice(&send_time_q10.to_be_bytes());
    packet[28..30].copy_from_slice(
        &((u16::from(burst_loss.min(15)) << 12) | (received & 0x0fff)).to_be_bytes(),
    );
    packet[30..32].copy_from_slice(&bandwidth_kbps.to_be_bytes());
    packet
}

#[cfg(test)]
mod tests {
    use data_encoding::BASE64;

    use super::{
        MediaKey, RTP_REPLAY_PACKETS, ReplayWindow, SrtcpContext, SrtpContext, TAG_LEN,
        build_rtcp_rr_sdes, full_intra_request, generic_nack, rate_control, receiver_report,
    };

    fn key() -> MediaKey {
        MediaKey::new(std::array::from_fn(|index| index as u8))
    }

    #[test]
    fn apple_suite_5_authentication_and_ctr_reset() {
        let encrypted = BASE64.decode(b"kGASNAECAwQRIjNEvt4AAaChoqP5uBi2sP75CY69L33Z/+U/WzaVmrZS0yJWMzsBZefJem06t3Hqh9pN49XoRfBwPuON97n+31NigxWW").unwrap();
        let expected: Vec<_> = (0..48).collect();
        let mut context = SrtpContext::new(&key());
        let mut corrupted = encrypted.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(context.unprotect(&corrupted).is_none());
        assert_eq!(context.unprotect(&encrypted).unwrap().1, expected);
        assert!(context.unprotect(&encrypted).is_none());

        let mut next = encrypted[..20].to_vec();
        next[2..4].copy_from_slice(&0x1235_u16.to_be_bytes());
        next.extend_from_slice(&expected);
        context.keys.transform(&mut next[20..], 0x1122_3344, 0x1235);
        next.extend_from_slice(&context.keys.tag(&next, Some(0)).as_ref()[..TAG_LEN]);
        assert_eq!(context.unprotect(&next).unwrap().1, expected);

        let mut replay = ReplayWindow::<{ RTP_REPLAY_PACKETS as usize / 64 }>::default();
        replay.record(65_500);
        replay.record(66_100);
        assert!(replay.accepts(65_535));
        replay.record(65_535);
        assert!(!replay.accepts(65_535));
        assert!(!replay.accepts(65_500));
        replay.record(66_125);
        assert!(replay.accepts(66_124 - u64::from(RTP_REPLAY_PACKETS) / 2));
        assert!(!replay.accepts(66_125 - u64::from(RTP_REPLAY_PACKETS)));
    }

    #[test]
    fn apple_srtcp_sender_report_and_feedback() {
        let encrypted = BASE64
            .decode(b"gMgABhEiM0R6CmmE9ckW/5A4cfEBYtI0A5xbwIAAAAHrkmPXe5xJQHrm")
            .unwrap();
        let expected = BASE64
            .decode(b"gMgABhEiM0QBAgMEBQYHCAkKCwwAAAACAAAAQA==")
            .unwrap();
        let mut tx = SrtcpContext::new(&key());
        let mut rx = SrtcpContext::new(&key());
        assert_eq!(tx.protect(&expected).unwrap(), encrypted);
        assert_eq!(rx.unprotect(&encrypted).unwrap(), expected);
        assert!(rx.unprotect(&encrypted).is_none());

        let fir = full_intra_request(42, 7, 2);
        assert_eq!(
            fir,
            [
                0x84, 206, 0, 4, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0, 7, 2, 0, 0, 0
            ]
        );
        let rr = receiver_report(42, Some((7, 65_536)));
        assert_eq!(
            &rr[..16],
            &[0x81, 201, 0, 7, 0, 0, 0, 42, 0, 0, 0, 7, 0, 0, 0, 0]
        );
        let audio = build_rtcp_rr_sdes(42, 7, 65_536);
        assert_eq!(&audio[..32], rr);
        assert_eq!(&audio[32..], &[0x81, 202, 0, 2, 0, 0, 0, 42, 1, 0, 0, 0]);
        assert_eq!(tx.protect(&audio).unwrap().len(), 58);
        let nack = generic_nack(42, 7, [u16::MAX, 0, 2].into_iter());
        assert_eq!(
            nack,
            [0x81, 205, 0, 3, 0, 0, 0, 42, 0, 0, 0, 7, 255, 255, 0, 5]
        );
        let rate = rate_control(42, 0x12_34_56, 3, 0x789, 0x1abc, 16, 12_000);
        assert_eq!(
            rate,
            [
                0x80, 204, 0, 7, 0, 0, 0, 42, b'R', b'C', b'T', b'L', 0x85, 0, 0, 4, 0x12, 0x34, 0,
                0, 0, 0, 0, 3, 7, 0x89, 0, 0, 0xfa, 0xbc, 0x2e, 0xe0,
            ]
        );
        for packet in [fir.as_slice(), &rr, &audio, &nack, &rate] {
            assert_eq!(rx.unprotect(&tx.protect(packet).unwrap()).unwrap(), packet);
        }
    }
}
