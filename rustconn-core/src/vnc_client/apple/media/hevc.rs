use std::collections::HashMap;
use std::io;
use std::process::{Command, Stdio};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::ChildStdout;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use super::srtp::{RTP_REPLAY_PACKETS, RtpHeader};
use super::{VncClientError, protocol_error};

const ANNEX_B: [u8; 4] = [0, 0, 0, 1];
const MAX_NAL_BYTES: usize = 8 << 20;
const MAX_AU_BYTES: usize = 16 << 20;
const MAX_PARAMETER_BYTES: usize = 64 << 10;
const DON_STARTUP_UNITS: usize = 4;
const DON_WINDOW: usize = 12;
const MAX_REORDER_BYTES: usize = 32 << 20;
const RTP_NACK_INTERVAL: Duration = Duration::from_millis(25);
const RTP_GAP_TIMEOUT: Duration = Duration::from_millis(300);
const ACCESS_UNIT_DELIMITER: [u8; 7] = [0, 0, 0, 1, 70, 1, 0x50];

struct Fragment {
    timestamp: u32,
    don: Option<u16>,
    header: [u8; 2],
    bytes: Vec<u8>,
}

#[derive(Default)]
struct AccessUnit {
    timestamp: u32,
    don: Option<u16>,
    bytes: Vec<u8>,
    vcl: bool,
    random_access: bool,
    parameter_mask: u8,
}

#[derive(Default)]
struct DonReorder {
    next: Option<u16>,
    startup_reference: Option<u16>,
    bytes: usize,
    pending: HashMap<u16, AccessUnit>,
}

impl DonReorder {
    fn push(&mut self, don: u16, unit: AccessUnit, output: &mut Vec<AccessUnit>) -> bool {
        let reference = *self.startup_reference.get_or_insert(don);
        if self
            .next
            .is_some_and(|expected| don.wrapping_sub(expected) >= 0x8000)
            || self.pending.contains_key(&don)
        {
            return false;
        }

        let mut loss = self.bytes + unit.bytes.len() > MAX_REORDER_BYTES;
        if loss {
            self.pending.clear();
            self.bytes = 0;
            self.next = Some(don);
        }
        self.bytes += unit.bytes.len();
        self.pending.insert(don, unit);
        if self.next.is_none() && self.pending.len() == DON_STARTUP_UNITS {
            self.next = self
                .pending
                .keys()
                .copied()
                .min_by_key(|don| don.wrapping_sub(reference) as i16);
        }

        while let Some(expected) = self.next {
            if let Some(unit) = self.pending.remove(&expected) {
                self.bytes -= unit.bytes.len();
                output.push(unit);
                self.next = Some(expected.wrapping_add(1));
            } else if let Some(nearest) = self
                .pending
                .keys()
                .copied()
                .min_by_key(|don| don.wrapping_sub(expected))
                && (self.pending.len() >= DON_WINDOW
                    || usize::from(nearest.wrapping_sub(expected)) >= DON_WINDOW)
            {
                loss = true;
                self.next = Some(nearest);
            } else {
                break;
            }
        }
        loss
    }
}

pub(super) struct HevcRtp {
    donl: bool,
    next_sequence: Option<u16>,
    highest_sequence: u16,
    packets: HashMap<u16, (RtpHeader, Vec<u8>)>,
    gap: Option<(Instant, Instant)>,
    fragment: Option<Fragment>,
    pending: Option<AccessUnit>,
    reorder: DonReorder,
    parameters: [Vec<u8>; 3],
    needs_keyframe: bool,
}

#[derive(Default)]
pub(super) struct Depacketized {
    pub(super) access_units: Vec<Vec<u8>>,
    pub(super) loss: bool,
    pub(super) burst_loss: u8,
}

impl HevcRtp {
    pub(super) fn new(donl: bool) -> Self {
        Self {
            donl,
            next_sequence: None,
            highest_sequence: 0,
            packets: HashMap::new(),
            gap: None,
            fragment: None,
            pending: None,
            reorder: DonReorder::default(),
            parameters: Default::default(),
            needs_keyframe: true,
        }
    }

    pub(super) fn require_keyframe(&mut self) {
        self.needs_keyframe = true;
    }

    pub(super) fn enqueue(
        &mut self,
        header: RtpHeader,
        payload: Vec<u8>,
        now: Instant,
    ) -> Depacketized {
        let sequence = header.sequence;
        let next = *self.next_sequence.get_or_insert(sequence);
        let distance = sequence.wrapping_sub(next);
        if distance >= 0x8000 {
            return Depacketized::default();
        }
        if self.packets.is_empty() || distance > self.highest_sequence.wrapping_sub(next) {
            self.highest_sequence = sequence;
        }
        self.packets.insert(sequence, (header, payload));
        self.release(now)
    }

    pub(super) fn feedback_deadline(&self) -> Option<Instant> {
        self.gap.map(|(expires, nack)| expires.min(nack))
    }

    pub(super) fn missing_packets(&mut self, now: Instant) -> impl Iterator<Item = u16> + '_ {
        let expected = self.next_sequence.unwrap_or(self.highest_sequence);
        let count = if let Some((_, nack)) = &mut self.gap
            && now >= *nack
        {
            *nack = now + RTP_NACK_INTERVAL;
            self.highest_sequence.wrapping_sub(expected)
        } else {
            0
        };
        (0..count)
            .map(move |offset| expected.wrapping_add(offset))
            .filter(|sequence| !self.packets.contains_key(sequence))
    }

    pub(super) fn release(&mut self, now: Instant) -> Depacketized {
        let mut output = Depacketized::default();
        while let Some(expected) = self.next_sequence {
            if let Some((header, payload)) = self.packets.remove(&expected) {
                self.next_sequence = Some(expected.wrapping_add(1));
                self.push(&header, &payload, &mut output);
            } else if self.packets.is_empty() {
                self.gap = None;
                break;
            } else if (self.highest_sequence.wrapping_sub(expected) >= RTP_REPLAY_PACKETS
                || self.gap.is_some_and(|(expires, _)| now >= expires))
                && let Some(nearest) = self
                    .packets
                    .keys()
                    .copied()
                    .min_by_key(|sequence| sequence.wrapping_sub(expected))
            {
                output.burst_loss = output
                    .burst_loss
                    .max(nearest.wrapping_sub(expected).min(15) as u8);
                self.next_sequence = Some(nearest);
                self.damage(&mut output);
            } else {
                self.gap
                    .get_or_insert((now + RTP_GAP_TIMEOUT, now + RTP_NACK_INTERVAL));
                break;
            }
        }
        output
    }

    fn push(&mut self, header: &RtpHeader, payload: &[u8], output: &mut Depacketized) {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.timestamp != header.timestamp)
            && self.pending.take().is_some_and(|pending| pending.vcl)
            || self
                .fragment
                .as_ref()
                .is_some_and(|fragment| fragment.timestamp != header.timestamp)
        {
            self.damage(output);
        }
        if !self.packet(header, payload) || (header.marker && self.fragment.is_some()) {
            self.damage(output);
            return;
        }

        if header.marker
            && let Some(unit) = self.pending.take().filter(|unit| unit.vcl)
        {
            let mut ordered = Vec::new();
            if let Some(don) = unit.don {
                if self.reorder.push(don, unit, &mut ordered) {
                    output.loss = true;
                    self.needs_keyframe = true;
                }
            } else {
                ordered.push(unit);
            }
            for unit in ordered {
                if let Some(bytes) = self.annex_b(unit) {
                    output.access_units.push(bytes);
                }
            }
        }
    }

    fn damage(&mut self, output: &mut Depacketized) {
        self.pending = None;
        self.fragment = None;
        self.needs_keyframe = true;
        output.loss = true;
    }

    fn packet(&mut self, header: &RtpHeader, bytes: &[u8]) -> bool {
        let Some((nal_header, payload)) = bytes.split_first_chunk::<2>() else {
            return false;
        };
        let Some(kind) = nal_type(*nal_header) else {
            return false;
        };
        if kind == 49 {
            return self.fragment(header.timestamp, *nal_header, payload);
        }
        if self.fragment.take().is_some() {
            return false;
        }
        let Some((don, payload)) = read_don(self.donl, payload) else {
            return false;
        };
        match kind {
            0..=47 if !payload.is_empty() => {
                self.append(header.timestamp, don, *nal_header, payload)
            }
            48 => self.aggregate(header.timestamp, don, payload),
            _ => false,
        }
    }

    fn aggregate(&mut self, timestamp: u32, don: Option<u16>, mut bytes: &[u8]) -> bool {
        let mut count = 0;
        while !bytes.is_empty() {
            let Some((size, rest)) = bytes.split_first_chunk::<2>() else {
                return false;
            };
            let Some((nal, remaining)) =
                rest.split_at_checked(usize::from(u16::from_be_bytes(*size)))
            else {
                return false;
            };
            let Some((header, payload)) = nal.split_first_chunk::<2>() else {
                return false;
            };
            if nal_type(*header).is_none_or(|kind| kind >= 48)
                || payload.is_empty()
                || !self.append(timestamp, don, *header, payload)
            {
                return false;
            }
            bytes = remaining;
            count += 1;
        }
        count >= 2
    }

    fn fragment(&mut self, timestamp: u32, indicator: [u8; 2], bytes: &[u8]) -> bool {
        let Some((&fu, rest)) = bytes.split_first() else {
            return false;
        };
        let Some((don, rest)) = read_don(self.donl, rest) else {
            return false;
        };
        let (start, end, kind) = (fu & 0x80 != 0, fu & 0x40 != 0, fu & 0x3f);
        let header = [(indicator[0] & 0x81) | (kind << 1), indicator[1]];
        if rest.is_empty() || kind >= 48 {
            return false;
        }
        if start {
            if self.fragment.is_some() {
                return false;
            }
            if end {
                return self.append(timestamp, don, header, rest);
            }
            self.fragment = Some(Fragment {
                timestamp,
                don,
                header,
                bytes: rest.to_vec(),
            });
            return true;
        }

        let Some(fragment) = self.fragment.as_mut() else {
            return false;
        };
        if fragment.timestamp != timestamp
            || fragment.don != don
            || fragment.header != header
            || fragment.bytes.len() + rest.len() > MAX_NAL_BYTES
        {
            return false;
        }
        fragment.bytes.extend_from_slice(rest);
        if end && let Some(fragment) = self.fragment.take() {
            return self.append(timestamp, fragment.don, fragment.header, &fragment.bytes);
        }
        true
    }

    fn append(
        &mut self,
        timestamp: u32,
        don: Option<u16>,
        header: [u8; 2],
        payload: &[u8],
    ) -> bool {
        let kind = (header[0] >> 1) & 0x3f;
        let unit = self.pending.get_or_insert_with(|| AccessUnit {
            timestamp,
            ..AccessUnit::default()
        });
        if kind < 32 && !unit.vcl && payload[0] & 0x80 == 0 {
            return false;
        }
        let size = ANNEX_B.len() + header.len() + payload.len();
        if unit.bytes.len() + size > MAX_AU_BYTES {
            return false;
        }

        let offset = unit.bytes.len();
        unit.bytes.extend_from_slice(&ANNEX_B);
        unit.bytes.extend_from_slice(&header);
        unit.bytes.extend_from_slice(payload);
        if kind < 32 {
            if !unit.vcl {
                unit.don = don;
            }
            unit.vcl = true;
            unit.random_access |= (16..=23).contains(&kind);
        } else if (32..=34).contains(&kind) && size <= MAX_PARAMETER_BYTES {
            let parameter = usize::from(kind - 32);
            unit.parameter_mask |= 1 << parameter;
            self.parameters[parameter].clear();
            self.parameters[parameter].extend_from_slice(&unit.bytes[offset..]);
        }
        true
    }

    fn annex_b(&mut self, mut unit: AccessUnit) -> Option<Vec<u8>> {
        if self.needs_keyframe {
            if !unit.random_access || self.parameters.iter().any(Vec::is_empty) {
                return None;
            }
            if unit.parameter_mask != 0b111 {
                let size = self.parameters.iter().map(Vec::len).sum::<usize>() + unit.bytes.len();
                if size > MAX_AU_BYTES {
                    return None;
                }
                let mut with_parameters = Vec::with_capacity(size);
                for parameter in &self.parameters {
                    with_parameters.extend_from_slice(parameter);
                }
                with_parameters.append(&mut unit.bytes);
                unit.bytes = with_parameters;
            }
            self.needs_keyframe = false;
        }
        Some(unit.bytes)
    }
}

fn nal_type(header: [u8; 2]) -> Option<u8> {
    let temporal_id = header[1] & 0x07;
    (header[0] & 0x80 == 0 && temporal_id != 0).then_some((header[0] >> 1) & 0x3f)
}

fn read_don(present: bool, bytes: &[u8]) -> Option<(Option<u16>, &[u8])> {
    if present {
        let (don, rest) = bytes.split_first_chunk::<2>()?;
        Some((Some(u16::from_be_bytes(*don)), rest))
    } else {
        Some((None, bytes))
    }
}

pub(super) fn probe_ffmpeg_hevc() -> bool {
    Command::new("ffmpeg")
        .args(["-hide_banner", "-decoders"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).lines().any(|line| {
                    let mut tokens = line.split_whitespace();
                    tokens.next().is_some_and(|flags| flags.starts_with('V'))
                        && tokens.next() == Some("hevc")
                })
        })
}

pub(super) fn frame_bytes(width: u16, height: u16) -> Result<usize, VncClientError> {
    if width == 0 || height == 0 {
        return Err(protocol_error("Apple media dimensions are empty"));
    }
    super::super::rect::frame_bytes(width, height)
}

pub(super) struct DecodedFrame {
    pub(super) generation: u64,
    pub(super) width: u16,
    pub(super) height: u16,
    pub(super) bgra: Vec<u8>,
}

pub(super) struct FfmpegHevcDecoder {
    units: mpsc::Sender<Vec<u8>>,
    pub(super) frames: mpsc::Receiver<DecodedFrame>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<io::Result<()>>>,
}

impl FfmpegHevcDecoder {
    pub(super) fn start(generation: u64) -> Result<Self, VncClientError> {
        let mut child = tokio::process::Command::new("ffmpeg")
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-flags",
                "low_delay",
                "-probesize",
                "32",
                "-analyzeduration",
                "0",
                "-threads",
                "1",
                "-f",
                "hevc",
                "-i",
                "pipe:0",
                "-vf",
                "vflip",
                "-c:v",
                "bmp",
                "-pix_fmt",
                "bgra",
                "-fps_mode",
                "passthrough",
                "-flush_packets",
                "1",
                "-f",
                "image2pipe",
                "pipe:1",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| {
                VncClientError::IoError(format!("Could not start FFmpeg HEVC decoder: {error}"))
            })?;
        let (Some(mut stdin), Some(mut stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(protocol_error("FFmpeg HEVC decoder pipes are unavailable"));
        };

        let (units, mut input) = mpsc::channel::<Vec<u8>>(12);
        let (output, frames) = mpsc::channel(1);
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut tasks = JoinSet::<io::Result<()>>::new();
            tasks.spawn(async move {
                while let Some(unit) = input.recv().await {
                    stdin.write_all(&unit).await?;
                    stdin.write_all(&ACCESS_UNIT_DELIMITER).await?;
                }
                stdin.shutdown().await
            });
            tasks.spawn(async move {
                loop {
                    match output.try_send(read_bmp_frame(&mut stdout, generation).await?) {
                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => return Ok(()),
                    }
                }
            });
            tasks.spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Some(line) = lines.next_line().await? {
                    tracing::debug!(%line, "FFmpeg HEVC diagnostic");
                }
                std::future::pending().await
            });

            let result = tokio::select! {
                biased;
                _ = stopped => Ok(()),
                status = child.wait() => Err(io::Error::other(format!("FFmpeg HEVC decoder exited: {}", status?))),
                worker = tasks.join_next() => {
                    match worker {
                        Some(Ok(Err(error))) => Err(error),
                        Some(Err(error)) => Err(io::Error::other(error)),
                        _ => Err(io::Error::other("FFmpeg HEVC decoder pipe closed")),
                    }
                }
            };
            tasks.shutdown().await;
            child.kill().await?;
            result
        });
        Ok(Self {
            units,
            frames,
            stop: Some(stop),
            task: Some(task),
        })
    }

    pub(super) fn submit(&self, unit: Vec<u8>) -> bool {
        self.units.try_send(unit).is_ok()
    }

    pub(super) async fn failure(&mut self) -> String {
        let result = if let Some(task) = self.task.as_mut() {
            task.await
        } else {
            return "FFmpeg HEVC decoder stopped".into();
        };
        self.task = None;
        match result {
            Ok(Ok(())) => "FFmpeg HEVC decoder stopped".into(),
            Ok(Err(error)) => format!("FFmpeg HEVC decoder failed: {error}"),
            Err(error) => format!("FFmpeg HEVC decoder task failed: {error}"),
        }
    }

    pub(super) async fn shutdown(&mut self) {
        self.stop();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

async fn read_bmp_frame(stdout: &mut ChildStdout, generation: u64) -> io::Result<DecodedFrame> {
    let mut header = [0; 54];
    stdout.read_exact(&mut header).await?;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "Invalid FFmpeg BGRA frame");
    if header[..2] != *b"BM"
        || header[10..18] != [54, 0, 0, 0, 40, 0, 0, 0]
        || header[26..34] != [1, 0, 32, 0, 0, 0, 0, 0]
    {
        return Err(invalid());
    }
    let width = u16::try_from(u32::from_le_bytes(
        header[18..22].try_into().map_err(|_| invalid())?,
    ))
    .map_err(|_| invalid())?;
    let height = u16::try_from(u32::from_le_bytes(
        header[22..26].try_into().map_err(|_| invalid())?,
    ))
    .map_err(|_| invalid())?;
    let bytes = frame_bytes(width, height).map_err(|_| invalid())?;
    if u32::from_le_bytes(header[2..6].try_into().map_err(|_| invalid())?) as usize
        != bytes + header.len()
    {
        return Err(invalid());
    }
    let mut bgra = vec![0; bytes];
    stdout.read_exact(&mut bgra).await?;
    Ok(DecodedFrame {
        generation,
        width,
        height,
        bgra,
    })
}

impl Drop for FfmpegHevcDecoder {
    fn drop(&mut self) {
        self.stop();
    }
}

pub(super) const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::time::Duration;

    use super::{
        ANNEX_B, AccessUnit, DonReorder, FfmpegHevcDecoder, HevcRtp, Instant, RTP_GAP_TIMEOUT,
        RTP_NACK_INTERVAL, RtpHeader,
    };

    #[tokio::test]
    async fn ffmpeg_decodes_the_first_picture_without_waiting_for_more_input() {
        let has_x265 = Command::new("ffmpeg")
            .args(["-hide_banner", "-encoders"])
            .output()
            .is_ok_and(|output| {
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout)
                        .lines()
                        .any(|line| line.split_whitespace().nth(1) == Some("libx265"))
            });
        if !has_x265 {
            return;
        }
        let input = Command::new("ffmpeg")
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc2=size=640x360:rate=25",
                "-frames:v",
                "1",
                "-c:v",
                "libx265",
                "-preset",
                "ultrafast",
                "-x265-params",
                "bframes=0:pools=1:log-level=error",
                "-f",
                "hevc",
                "pipe:1",
            ])
            .output()
            .unwrap();
        assert!(input.status.success());
        let mut decoder = FfmpegHevcDecoder::start(0).unwrap();
        assert!(decoder.submit(input.stdout));
        let frame = tokio::time::timeout(Duration::from_secs(5), decoder.frames.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (frame.width, frame.height, frame.bgra.len()),
            (640, 360, 640 * 360 * 4)
        );
        assert!(
            frame
                .bgra
                .as_chunks::<4>()
                .0
                .iter()
                .any(|pixel| pixel[..3] != [0; 3])
        );
        decoder.shutdown().await;
    }

    #[test]
    fn output_dimensions_support_a_composite_desktop_within_the_framebuffer_budget() {
        assert_eq!(super::frame_bytes(4392, 3674).unwrap(), 64_544_832);
        assert!(super::frame_bytes(8192, 8192).is_err());
        assert!(super::frame_bytes(0, 3674).is_err());
    }

    #[test]
    fn don_reordering_handles_wraparound() {
        let mut reorder = DonReorder::default();
        let mut released = Vec::new();
        for don in [1, u16::MAX, 2, 0] {
            let unit = AccessUnit {
                don: Some(don),
                ..AccessUnit::default()
            };
            assert!(!reorder.push(don, unit, &mut released));
        }
        assert_eq!(
            released
                .into_iter()
                .filter_map(|unit| unit.don)
                .collect::<Vec<_>>(),
            [u16::MAX, 0, 1, 2]
        );
    }

    #[test]
    fn suffix_marker_finishes_no_donl_vcl_and_fragments() {
        let mut rtp = HevcRtp::new(false);
        let now = Instant::now();
        let header = |sequence, marker| RtpHeader {
            len: 20,
            timestamp: 0,
            sequence,
            ssrc: 9,
            marker,
        };
        let nals: [&[u8]; 6] = [
            &[64, 1, 9],
            &[66, 1, 8],
            &[68, 1, 7],
            &[38, 1, 0x86, 5],
            &[2, 1, 4],
            &[80, 1, 3],
        ];
        for (sequence, payload) in [
            (
                u16::MAX - 1,
                &[96, 1, 0, 3, 64, 1, 9, 0, 3, 66, 1, 8, 0, 3, 68, 1, 7][..],
            ),
            (0, &[98, 1, 0x40 | 0x13, 5][..]),
            (u16::MAX, &[98, 1, 0x80 | 0x13, 0x86][..]),
            (1, nals[4]),
        ] {
            let result = rtp.enqueue(header(sequence, false), payload.to_vec(), now);
            assert!(!result.loss);
            assert!(result.access_units.is_empty());
        }
        let expected: Vec<_> = nals
            .into_iter()
            .flat_map(|nal| ANNEX_B.into_iter().chain(nal.iter().copied()))
            .collect();
        assert_eq!(
            rtp.enqueue(header(2, true), nals[5].to_vec(), now)
                .access_units,
            [expected],
        );

        let result = rtp.enqueue(header(4, true), nals[4].to_vec(), now);
        assert!(!result.loss);
        assert_eq!(rtp.feedback_deadline(), Some(now + RTP_NACK_INTERVAL));
        assert_eq!(
            rtp.missing_packets(now + RTP_NACK_INTERVAL)
                .collect::<Vec<_>>(),
            [3]
        );
        assert!(rtp.release(now + RTP_GAP_TIMEOUT).loss);
        let recovered = rtp.enqueue(header(5, true), nals[3].to_vec(), now + RTP_GAP_TIMEOUT);
        assert!(!recovered.loss);
        let expected: Vec<_> = nals[..4]
            .iter()
            .flat_map(|nal| ANNEX_B.into_iter().chain(nal.iter().copied()))
            .collect();
        assert_eq!(recovered.access_units, [expected]);
    }
}
