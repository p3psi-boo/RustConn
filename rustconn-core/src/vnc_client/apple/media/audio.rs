use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::srtp::RtpHeader;

const AUDIO_PAYLOAD_TYPE: u8 = 101;
const AUDIO_SAMPLE_RATE: u32 = 48_000;
const AUDIO_CHANNELS: u16 = 2;
const FRAMES_PER_AU: usize = 480;
const AU_DURATION_MS: u64 = 1000 * FRAMES_PER_AU as u64 / AUDIO_SAMPLE_RATE as u64;
const GAP_CONFIRMATION_PACKETS: usize = 3;
const MAX_PENDING_PACKETS: usize = 32;
const AUDIO_QUEUE_CAPACITY: usize = 8;
const CLUSTER_DURATION_MS: u64 = 30_000;
const UNKNOWN_EBML_SIZE: [u8; 8] = [0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
const AUDIO_SPECIFIC_CONFIG: [u8; 4] = [0xf8, 0xe6, 0x50, 0x00];

#[derive(Clone, Copy)]
pub(super) enum AudioPacketization {
    CodecAccessUnit,
    Rfc3640,
}

impl AudioPacketization {
    pub(super) fn from_external_bundling(external: bool) -> Self {
        if external {
            Self::Rfc3640
        } else {
            Self::CodecAccessUnit
        }
    }
}

pub(super) struct AppleRemoteAudioRtpDepacketizer;

impl AppleRemoteAudioRtpDepacketizer {
    pub(super) fn can_handle_rtp(data: &[u8]) -> bool {
        data.len() >= 12 && data[0] >> 6 == 2 && data[1] & 0x7f == AUDIO_PAYLOAD_TYPE
    }

    pub(super) fn parse(
        header: &RtpHeader,
        payload: Vec<u8>,
        packetization: AudioPacketization,
    ) -> Option<AudioPacket> {
        if payload.is_empty() {
            return None;
        }
        let access_units = match packetization {
            AudioPacketization::CodecAccessUnit => vec![payload],
            AudioPacketization::Rfc3640 => {
                let (length, body) = payload.split_first_chunk::<2>()?;
                let bits = usize::from(u16::from_be_bytes(*length));
                if bits == 0 || !bits.is_multiple_of(16) {
                    return None;
                }
                let (headers, mut data) = body.split_at_checked(bits / 8)?;
                let mut access_units = Vec::with_capacity(bits / 16);
                for word in headers.as_chunks::<2>().0 {
                    let size = usize::from(u16::from_be_bytes(*word) >> 3);
                    if size == 0 {
                        return None;
                    }
                    let (unit, remaining) = data.split_at_checked(size)?;
                    access_units.push(unit.to_vec());
                    data = remaining;
                }
                if !data.is_empty() {
                    return None;
                }
                access_units
            }
        };
        Some(AudioPacket {
            sequence: header.sequence,
            ssrc: header.ssrc,
            access_units,
        })
    }
}

pub(super) struct AudioPacket {
    sequence: u16,
    ssrc: u32,
    access_units: Vec<Vec<u8>>,
}

#[derive(Default)]
pub(super) struct AppleRemoteAudioReorderBuffer {
    stream: Option<(u32, u16)>,
    pending: HashMap<u16, AudioPacket>,
}

impl AppleRemoteAudioReorderBuffer {
    pub(super) fn push(&mut self, packet: AudioPacket) -> Vec<Vec<u8>> {
        let Some((ssrc, mut expected)) = self.stream.filter(|(ssrc, _)| *ssrc == packet.ssrc)
        else {
            self.pending.clear();
            self.stream = Some((packet.ssrc, packet.sequence.wrapping_add(1)));
            return packet.access_units;
        };
        let mut access_units = Vec::new();
        if self.pending.len() >= MAX_PENDING_PACKETS {
            expected = self.drain_ready(expected, &mut access_units);
        }
        if (packet.sequence.wrapping_sub(expected) as i16) >= 0
            && !self.pending.contains_key(&packet.sequence)
        {
            self.pending.insert(packet.sequence, packet);
            expected = self.drain_ready(expected, &mut access_units);
        }
        self.stream = Some((ssrc, expected));
        access_units
    }

    fn drain_ready(&mut self, mut expected: u16, access_units: &mut Vec<Vec<u8>>) -> u16 {
        if !self.pending.contains_key(&expected)
            && self.pending.len() >= GAP_CONFIRMATION_PACKETS
            && let Some(nearest) = self
                .pending
                .keys()
                .min_by_key(|sequence| sequence.wrapping_sub(expected))
        {
            expected = *nearest;
        }

        while let Some(packet) = self.pending.remove(&expected) {
            access_units.extend(packet.access_units);
            expected = expected.wrapping_add(1);
        }
        expected
    }
}

pub(crate) struct AudioPcmFrame {
    pub(crate) sample_rate: u32,
    pub(crate) channels: u16,
    pub(crate) pcm_s16le: Vec<u8>,
}

pub(super) struct FfmpegAacEldDecoder {
    units: mpsc::Sender<Vec<u8>>,
    _stop: oneshot::Sender<()>,
    pub(super) task: JoinHandle<io::Result<()>>,
}

impl FfmpegAacEldDecoder {
    pub(super) async fn start(output: mpsc::Sender<AudioPcmFrame>) -> io::Result<Self> {
        let ffmpeg = Path::new("ffmpeg");
        let codec = probe_aac_eld_decoder(ffmpeg).await?;
        let mut child = decoder_command(ffmpeg, codec).spawn()?;
        let (Some(mut stdin), Some(mut stdout), Some(mut stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(io::Error::other(
                "FFmpeg AAC-ELD decoder pipes are unavailable",
            ));
        };
        let (units, mut input) = mpsc::channel::<Vec<u8>>(AUDIO_QUEUE_CAPACITY);
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let result = tokio::select! {
                _ = stopped => Ok(()),
                () = output.closed() => Ok(()),
                status = child.wait() => status.and_then(|status| {
                    Err(io::Error::other(format!("FFmpeg AAC-ELD decoder exited: {status}")))
                }),
                result = async {
                    stdin.write_all(&matroska_header()).await?;
                    let mut mux = MatroskaAudio::default();
                    let mut block = Vec::new();
                    while let Some(unit) = input.recv().await {
                        block.clear();
                        mux.encode(&unit, &mut block);
                        stdin.write_all(&block).await?;
                    }
                    stdin.shutdown().await
                } => result,
                result = async {
                    loop {
                        let mut frame = AudioPcmFrame {
                            sample_rate: AUDIO_SAMPLE_RATE,
                            channels: AUDIO_CHANNELS,
                            pcm_s16le: Vec::new(),
                        };
                        let samples = frame.sample_rate as usize * AU_DURATION_MS as usize / 1000;
                        frame.pcm_s16le.resize(samples * usize::from(frame.channels) * size_of::<i16>(), 0);
                        stdout.read_exact(&mut frame.pcm_s16le).await?;
                        let _ = output.try_send(frame);
                    }
                } => result,
                result = async { tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await } => {
                    result.and_then(|_| Err(io::Error::other("FFmpeg AAC-ELD decoder closed stderr")))
                }
            };
            child.kill().await?;
            result
        });
        Ok(Self {
            units,
            _stop: stop,
            task,
        })
    }

    pub(super) fn submit(&self, unit: Vec<u8>) {
        let _ = self.units.try_send(unit);
    }
}

async fn probe_aac_eld_decoder(ffmpeg: &Path) -> io::Result<&'static str> {
    let output = timeout(
        Duration::from_secs(3),
        Command::new(ffmpeg)
            .args(["-hide_banner", "-decoders"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    if output.status.success() {
        let decoders = String::from_utf8_lossy(&output.stdout);
        for codec in ["libfdk_aac", "aac"] {
            if decoders.lines().any(|line| {
                let mut fields = line.split_whitespace();
                fields.next().is_some_and(|flags| flags.starts_with('A'))
                    && fields.next() == Some(codec)
            }) {
                return Ok(codec);
            }
        }
    }
    Err(io::Error::other("FFmpeg has no AAC-ELD decoder"))
}

fn decoder_command(ffmpeg: &Path, codec: &str) -> Command {
    let mut command = Command::new(ffmpeg);
    command.args([
        "-hide_banner",
        "-loglevel",
        "error",
        "-fflags",
        "nobuffer",
        "-flags",
        "low_delay",
        "-probesize",
        "32",
        "-analyzeduration",
        "0",
        "-nofind_stream_info",
        "-f",
        "matroska",
        "-c:a",
        codec,
        "-i",
        "pipe:0",
        "-ar",
        &AUDIO_SAMPLE_RATE.to_string(),
        "-ac",
        &AUDIO_CHANNELS.to_string(),
        "-f",
        "s16le",
        "pipe:1",
    ]);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

fn ebml_header(out: &mut Vec<u8>, id: &[u8], size: usize) {
    out.extend_from_slice(id);
    let bits = usize::BITS - (size + 1).leading_zeros();
    let bytes = bits.div_ceil(7).max(1) as usize;
    let vint = (1_u64 << (7 * bytes)) | size as u64;
    out.extend_from_slice(&vint.to_be_bytes()[8 - bytes..]);
}

fn ebml_element(out: &mut Vec<u8>, id: &[u8], payload: &[u8]) {
    ebml_header(out, id, payload.len());
    out.extend_from_slice(payload);
}

fn matroska_header() -> Vec<u8> {
    let mut out = Vec::new();
    let mut ebml = Vec::new();
    for (id, value) in [
        (0x86, 1),
        (0xf7, 1),
        (0xf2, 4),
        (0xf3, 8),
        (0x87, 4),
        (0x85, 2),
    ] {
        ebml_element(&mut ebml, &[0x42, id], &[value]);
    }
    ebml_element(&mut ebml, &[0x42, 0x82], b"matroska");
    ebml_element(&mut out, &[0x1a, 0x45, 0xdf, 0xa3], &ebml);
    out.extend_from_slice(&[0x18, 0x53, 0x80, 0x67]);
    out.extend_from_slice(&UNKNOWN_EBML_SIZE);

    let mut info = Vec::new();
    ebml_element(&mut info, &[0x2a, 0xd7, 0xb1], &1_000_000_u32.to_be_bytes());
    ebml_element(&mut out, &[0x15, 0x49, 0xa9, 0x66], &info);

    let mut audio = Vec::new();
    ebml_element(
        &mut audio,
        &[0xb5],
        &(AUDIO_SAMPLE_RATE as f32).to_be_bytes(),
    );
    ebml_element(&mut audio, &[0x9f], &AUDIO_CHANNELS.to_be_bytes());
    let mut track = Vec::new();
    ebml_element(&mut track, &[0xd7], &[1]);
    ebml_element(&mut track, &[0x73, 0xc5], &[1]);
    ebml_element(&mut track, &[0x83], &[2]);
    ebml_element(&mut track, &[0x86], b"A_AAC");
    ebml_element(&mut track, &[0x63, 0xa2], &AUDIO_SPECIFIC_CONFIG);
    ebml_element(&mut track, &[0xe1], &audio);
    let mut tracks = Vec::new();
    ebml_element(&mut tracks, &[0xae], &track);
    ebml_element(&mut out, &[0x16, 0x54, 0xae, 0x6b], &tracks);
    out
}

#[derive(Default)]
struct MatroskaAudio {
    timestamp_ms: u64,
    cluster_ms: u64,
}

impl MatroskaAudio {
    fn encode(&mut self, unit: &[u8], out: &mut Vec<u8>) {
        if self.timestamp_ms == 0 || self.timestamp_ms - self.cluster_ms >= CLUSTER_DURATION_MS {
            self.cluster_ms = self.timestamp_ms;
            out.extend_from_slice(&[0x1f, 0x43, 0xb6, 0x75]);
            out.extend_from_slice(&UNKNOWN_EBML_SIZE);
            ebml_element(out, &[0xe7], &self.cluster_ms.to_be_bytes());
        }
        ebml_header(out, &[0xa3], unit.len() + 4);
        out.push(0x81);
        out.extend_from_slice(&((self.timestamp_ms - self.cluster_ms) as i16).to_be_bytes());
        out.push(0x80);
        out.extend_from_slice(unit);
        self.timestamp_ms += AU_DURATION_MS;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AUDIO_CHANNELS, AUDIO_SAMPLE_RATE, AUDIO_SPECIFIC_CONFIG, AppleRemoteAudioReorderBuffer,
        AppleRemoteAudioRtpDepacketizer, AudioPacket, AudioPacketization, CLUSTER_DURATION_MS,
        FRAMES_PER_AU, MAX_PENDING_PACKETS, MatroskaAudio, RtpHeader, UNKNOWN_EBML_SIZE,
        decoder_command, matroska_header, probe_aac_eld_decoder,
    };
    use std::path::Path;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    const INACTIVE_AU: [u8; 4] = [0x01, 0x40, 0x20, 0x06];

    #[test]
    fn apple_audio_depacketizes_both_payload_layouts() {
        let mut header = [0x80, 0xe5, 0, 4, 0, 0, 0, 0, 0, 0, 0, 7];
        assert!(AppleRemoteAudioRtpDepacketizer::can_handle_rtp(&header));
        assert!(!AppleRemoteAudioRtpDepacketizer::can_handle_rtp(
            &header[..11]
        ));
        let rtp = RtpHeader::parse(&header).unwrap();
        let payload = AppleRemoteAudioRtpDepacketizer::parse(
            &rtp,
            INACTIVE_AU.to_vec(),
            AudioPacketization::CodecAccessUnit,
        )
        .unwrap();
        assert_eq!(payload.access_units, [INACTIVE_AU]);

        let payload = [0, 32, 0, 33, 0, 18, 1, 0x40, 0x20, 6, 7, 8];
        let parse = |data: &[u8]| {
            AppleRemoteAudioRtpDepacketizer::parse(&rtp, data.to_vec(), AudioPacketization::Rfc3640)
        };
        assert_eq!(
            parse(&payload).unwrap().access_units,
            [INACTIVE_AU.to_vec(), vec![7, 8]]
        );
        assert!(parse(&payload[..5]).is_none());
        assert!(parse(&payload[..11]).is_none());
        header[1] = 100;
        assert!(!AppleRemoteAudioRtpDepacketizer::can_handle_rtp(&header));
        header[1] = 101;
        header[0] = 0x40;
        assert!(!AppleRemoteAudioRtpDepacketizer::can_handle_rtp(&header));
    }

    #[test]
    fn apple_audio_reorders_wraps_skips_gaps_and_resets_on_source_change() {
        let mut buffer = AppleRemoteAudioReorderBuffer::default();
        let mut push = |ssrc, sequence: u16| {
            buffer.push(AudioPacket {
                sequence,
                ssrc,
                access_units: vec![vec![sequence as u8]],
            })
        };
        assert_eq!(push(1, 65_534), [vec![254]]);
        assert!(push(1, 0).is_empty());
        assert!(push(1, 0).is_empty());
        assert_eq!(push(1, 65_535), [vec![255], vec![0]]);
        assert_eq!(push(1, 1), [vec![1]]);
        assert!(push(1, 4).is_empty());
        assert!(push(1, 5).is_empty());
        assert!(push(1, 5).is_empty());
        assert_eq!(push(1, 3), [vec![3], vec![4], vec![5]]);
        assert!(push(1, 2).is_empty());
        assert!(push(1, 8).is_empty());
        assert_eq!(push(2, 7), [vec![7]]);
        assert_eq!(push(2, 8), [vec![8]]);
    }

    #[test]
    fn apple_audio_drains_a_full_buffer_before_an_out_of_order_burst() {
        let mut buffer = AppleRemoteAudioReorderBuffer::default();
        let packet = |sequence| AudioPacket {
            sequence,
            ssrc: 1,
            access_units: vec![vec![sequence as u8]],
        };
        assert_eq!(buffer.push(packet(0)), [vec![0]]);
        let first_new = 2 + MAX_PENDING_PACKETS as u16;
        buffer.pending.extend(
            (2..first_new)
                .rev()
                .map(|sequence| (sequence, packet(sequence))),
        );
        let burst = MAX_PENDING_PACKETS as u16 + 2;
        let mut output = Vec::new();
        for sequence in (first_new..first_new + burst).step_by(2) {
            output.extend(buffer.push(packet(sequence + 1)));
            output.extend(buffer.push(packet(sequence)));
        }
        assert_eq!(
            output,
            (2..first_new + burst)
                .map(|sequence| vec![sequence as u8])
                .collect::<Vec<_>>()
        );
        assert!(buffer.pending.is_empty());
    }

    #[test]
    fn matroska_rolls_clusters_at_thirty_seconds() {
        let header = matroska_header();
        assert_eq!(&header[..4], &[0x1a, 0x45, 0xdf, 0xa3]);
        assert!(header.windows(12).any(|bytes| {
            bytes[..4] == [0x18, 0x53, 0x80, 0x67] && bytes[4..] == UNKNOWN_EBML_SIZE
        }));
        assert!(header.windows(7).any(|bytes| {
            bytes[..3] == [0x63, 0xa2, 0x84] && bytes[3..] == AUDIO_SPECIFIC_CONFIG
        }));
        let mut mux = MatroskaAudio::default();
        let mut wire = Vec::new();
        mux.encode(&INACTIVE_AU, &mut wire);
        assert_eq!(&wire[..4], &[0x1f, 0x43, 0xb6, 0x75]);
        assert_eq!(&wire[4..12], &UNKNOWN_EBML_SIZE);
        assert_eq!(
            &wire[22..],
            &[0xa3, 0x88, 0x81, 0, 0, 0x80, 1, 0x40, 0x20, 6]
        );
        for _ in 1..3000 {
            wire.clear();
            mux.encode(&INACTIVE_AU, &mut wire);
            assert_eq!(wire[0], 0xa3);
        }
        wire.clear();
        mux.encode(&INACTIVE_AU, &mut wire);
        assert_eq!(&wire[..4], &[0x1f, 0x43, 0xb6, 0x75]);
        assert_eq!(&wire[14..22], &CLUSTER_DURATION_MS.to_be_bytes());
        assert_eq!(&wire[25..27], &[0, 0]);
    }

    #[tokio::test]
    async fn ffmpeg_decodes_first_inactive_frame_before_eof() {
        let mut ffmpeg = Path::new("ffmpeg");
        let codec = if let Ok(codec) = probe_aac_eld_decoder(ffmpeg).await {
            codec
        } else {
            ffmpeg = Path::new(
                "/nix/store/g02x8w554zwgflvm6fdnafqzzkrhh3rp-ffmpeg-9.0.2-bin/bin/ffmpeg",
            );
            let Ok(codec) = probe_aac_eld_decoder(ffmpeg).await else {
                return;
            };
            codec
        };
        let mut child = decoder_command(ffmpeg, codec).spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut wire = matroska_header();
        MatroskaAudio::default().encode(&INACTIVE_AU, &mut wire);
        stdin.write_all(&wire).await.unwrap();
        let mut pcm = [0; FRAMES_PER_AU * AUDIO_CHANNELS as usize * size_of::<i16>()];
        assert_eq!(
            timeout(Duration::from_secs(5), stdout.read_exact(&mut pcm))
                .await
                .unwrap()
                .unwrap(),
            1920
        );
        assert_eq!(AUDIO_SAMPLE_RATE, 48_000);
        assert!(pcm.iter().all(|&sample| sample == 0));
        drop(stdin);
        let output = timeout(Duration::from_secs(5), child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        assert_eq!(stdout.read(&mut pcm).await.unwrap(), 0);
    }
}
