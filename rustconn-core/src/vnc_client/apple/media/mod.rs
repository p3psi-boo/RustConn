use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ring::rand::{SecureRandom, SystemRandom};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc::{self, Receiver, Sender};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, interval, interval_at, sleep_until};
use uuid::Uuid;

use super::super::{VncClientError, VncRect};
use super::control::encode_viewer_info;

mod audio;
pub(crate) mod bplist;
pub(crate) mod hevc;
pub(crate) mod offer;
pub(crate) mod srtp;

pub(crate) use audio::AudioPcmFrame;
use audio::{
    AppleRemoteAudioReorderBuffer, AppleRemoteAudioRtpDepacketizer, AudioPacketization,
    FfmpegAacEldDecoder,
};
use hevc::{
    Depacketized, FIRST_FRAME_TIMEOUT, FfmpegHevcDecoder, HevcRtp, frame_bytes, probe_ffmpeg_hevc,
};
use offer::{HEVC_PAYLOAD_TYPE, make_audio_offer, make_video_offer, parse_answer};
use srtp::{
    MediaKey, RtpHeader, SrtcpContext, SrtpContext, build_rtcp_rr_sdes, full_intra_request,
    generic_nack, rate_control, receiver_report,
};

const REPORT_INTERVAL: Duration = Duration::from_secs(1);
const AUDIO_KEEPALIVE_INTERVAL: Duration = Duration::from_millis(500);
const FIR_INTERVAL: Duration = Duration::from_millis(500);
const RATE_CONTROL_INTERVAL: Duration = Duration::from_millis(50);
const INITIAL_SCREEN_BANDWIDTH_KBPS: u16 = 12_000;
const MIN_SCREEN_BANDWIDTH_KBPS: u16 = 3_000;
const AUDIO_FRAME_QUEUE_CAPACITY: usize = 8;
const AUDIO_DATAGRAM_QUEUE_CAPACITY: usize = 32;
const MAX_RETIRED_AUDIO_SOURCES: usize = 32;

#[derive(Clone, Copy)]
pub(crate) struct MediaConfig {
    pub(crate) peer_ip: IpAddr,
    pub(crate) width: u16,
    pub(crate) height: u16,
}

pub(crate) enum MediaEvent {
    Control(Vec<u8>),
    Frame { rect: VncRect, bgra: Vec<u8> },
    Unavailable { reason: String },
}

#[derive(Clone, Copy)]
struct Resolution {
    width: u16,
    height: u16,
    generation: u64,
}

struct StreamOffer {
    local_ssrc: u32,
    call_id: Uuid,
    send: MediaKey,
    receive: MediaKey,
}

impl StreamOffer {
    fn new(random: &SystemRandom) -> Result<Self, VncClientError> {
        let mut ssrc = [0; 4];
        let mut send = MediaKey::new([0; 46]);
        let mut receive = MediaKey::new([0; 46]);
        for destination in [&mut ssrc[..], send.as_mut(), receive.as_mut()] {
            random
                .fill(destination)
                .map_err(|_| VncClientError::IoError("Cannot generate Apple media keys".into()))?;
        }
        Ok(Self {
            local_ssrc: u32::from_be_bytes(ssrc).max(1),
            call_id: Uuid::new_v4(),
            send,
            receive,
        })
    }
}

struct Negotiation {
    audio: StreamOffer,
    video: StreamOffer,
    id: Uuid,
}

impl Negotiation {
    fn new() -> Result<Self, VncClientError> {
        let random = SystemRandom::new();
        Ok(Self {
            audio: StreamOffer::new(&random)?,
            video: StreamOffer::new(&random)?,
            id: Uuid::new_v4(),
        })
    }
}

pub(crate) struct MediaSession {
    peer_ip: IpAddr,
    events: Sender<MediaEvent>,
    audio_frames: Option<Sender<AudioPcmFrame>>,
    audio_receiver: Option<Receiver<AudioPcmFrame>>,
    resolution: Resolution,
    resolutions: watch::Sender<Resolution>,
    negotiation: Option<Negotiation>,
    socket: Option<Arc<UdpSocket>>,
    audio_socket: Option<Arc<UdpSocket>>,
    audio_keepalive: Option<oneshot::Sender<()>>,
    video_port: u16,
    audio_port: u16,
    task: Option<JoinHandle<()>>,
}

impl MediaSession {
    pub(crate) fn probe_hevc_available() -> bool {
        probe_ffmpeg_hevc()
    }

    pub(crate) fn start(cfg: MediaConfig) -> Result<(Self, Receiver<MediaEvent>), VncClientError> {
        frame_bytes(cfg.width, cfg.height)?;
        let (events, receiver) = mpsc::channel(2);
        let (audio_frames, audio_receiver) = mpsc::channel(AUDIO_FRAME_QUEUE_CAPACITY);
        let resolution = Resolution {
            width: cfg.width,
            height: cfg.height,
            generation: 0,
        };
        let (resolutions, _) = watch::channel(resolution);
        Ok((
            Self {
                peer_ip: cfg.peer_ip,
                events,
                audio_frames: Some(audio_frames),
                audio_receiver: Some(audio_receiver),
                resolution,
                resolutions,
                negotiation: Some(Negotiation::new()?),
                socket: None,
                audio_socket: None,
                audio_keepalive: None,
                video_port: 0,
                audio_port: 0,
                task: None,
            },
            receiver,
        ))
    }

    pub(crate) fn take_audio_receiver(&mut self) -> Option<Receiver<AudioPcmFrame>> {
        self.audio_receiver.take()
    }

    pub(crate) fn build_compound_config_0x1c(&self) -> Result<Vec<u8>, VncClientError> {
        let keys = self
            .negotiation
            .as_ref()
            .ok_or_else(|| protocol_error("No pending Apple media offer"))?;
        let audio = make_audio_offer(keys.audio.local_ssrc, keys.audio.call_id)?;
        let video = make_video_offer(keys.video.local_ssrc, keys.video.call_id)?;
        let total = u16::try_from(220 + audio.len() + video.len())
            .map_err(|_| protocol_error("Apple media configuration is too large"))?;
        let mut wire = vec![0; 36];
        wire.reserve_exact(usize::from(total) - wire.len());
        wire[0] = 0x1c;
        wire[2..4].copy_from_slice(&(total - 4).to_be_bytes());
        wire[4..6].copy_from_slice(&3u16.to_be_bytes());
        wire[6..10].copy_from_slice(&4u32.to_be_bytes());
        wire[10..12].copy_from_slice(&(audio.len() as u16).to_be_bytes());
        wire[12..14].copy_from_slice(&(video.len() as u16).to_be_bytes());
        wire[20..36].copy_from_slice(keys.id.as_bytes());
        wire.extend_from_slice(keys.audio.send.as_ref());
        wire.extend_from_slice(keys.audio.receive.as_ref());
        wire.extend(audio);
        wire.extend_from_slice(keys.video.send.as_ref());
        wire.extend_from_slice(keys.video.receive.as_ref());
        wire.extend(video);
        Ok(wire)
    }

    pub(crate) fn handle_server_answer(&mut self, payload: &[u8]) -> Result<(), VncClientError> {
        let answer = parse_answer(payload).inspect_err(|error| {
            let _ = self.events.try_send(MediaEvent::Unavailable {
                reason: error.to_string(),
            });
        })?;
        tracing::debug!(
            audio = answer.audio.is_some(),
            "Apple VNC media Answer parsed"
        );
        if self.negotiation.is_none() && self.task.is_some() {
            return Ok(());
        }
        let socket = Arc::clone(self.socket.as_ref().ok_or_else(|| {
            protocol_error("Apple media answer arrived without a UDP port offer")
        })?);
        let keys = self
            .negotiation
            .take()
            .ok_or_else(|| protocol_error("Unexpected Apple media answer"))?;
        let keepalive = self.audio_keepalive.take();
        let audio = answer.audio.and_then(|answer| {
            let shared = self.audio_port == self.video_port;
            let socket = if shared {
                Arc::clone(&socket)
            } else {
                Arc::clone(self.audio_socket.as_ref()?)
            };
            let (datagrams, packets) = if shared {
                let (send, receive) = mpsc::channel(AUDIO_DATAGRAM_QUEUE_CAPACITY);
                (Some(send), Some(receive))
            } else {
                (None, None)
            };
            Some((
                AudioStream {
                    socket,
                    stream: MediaStream::new(&keys.audio, answer.ssrc),
                    receive_key: keys.audio.receive,
                    packetization: answer.packetization,
                    packets,
                    keepalive,
                },
                datagrams,
            ))
        });
        let (audio, audio_datagrams) = match audio {
            Some((audio, datagrams)) => (Some(audio), datagrams),
            None => (None, None),
        };
        let media = UdpMedia {
            socket,
            video: MediaStream::new(&keys.video, answer.video_ssrc),
            audio_datagrams,
            depacketizer: HevcRtp::new(false),
            fir_sequence: 0,
            needs_fir: false,
            video_packets: 0,
            video_echo: None,
            burst_loss: 0,
            bandwidth_kbps: INITIAL_SCREEN_BANDWIDTH_KBPS,
        };
        let resolution = self.resolutions.subscribe();
        let events = self.events.clone();
        let audio_frames = self.audio_frames.clone();
        self.task = Some(tokio::spawn(async move {
            if events
                .send(MediaEvent::Control(encode_viewer_info(&[0, 2, 3])))
                .await
                .is_err()
            {
                return;
            }
            let video = media.run(resolution, &events);
            tokio::pin!(video);
            let result = if let (Some(audio), Some(audio_frames)) = (audio, audio_frames) {
                tokio::select! {
                    result = &mut video => result,
                    result = audio.run(audio_frames) => {
                        if let Err(error) = result {
                            tracing::warn!(%error, "Apple media audio stopped");
                        }
                        video.await
                    }
                }
            } else {
                video.await
            };
            if let Err(error) = result {
                let _ = events
                    .send(MediaEvent::Unavailable {
                        reason: error.to_string(),
                    })
                    .await;
            }
        }));
        Ok(())
    }

    pub(crate) fn handle_stream_offer_36(
        &mut self,
        payload: &[u8],
    ) -> Result<Vec<u8>, VncClientError> {
        let wire: &[u8; 36] = payload
            .try_into()
            .map_err(|_| protocol_error("Invalid 36-byte Apple media offer"))?;
        if wire[..4] == [0, 1, 0, 1] {
            if wire[20..22] != [0, 0] {
                return Err(VncClientError::Unsupported(
                    "Apple media offered multiple video streams".into(),
                ));
            }
            let audio_port = u16::from_be_bytes([wire[8], wire[9]]);
            let video_port = match u16::from_be_bytes([wire[14], wire[15]]) {
                0 => audio_port,
                port => port,
            };
            if video_port < 1024 {
                return Err(protocol_error("Invalid Apple media UDP port"));
            }
            if self.negotiation.is_none() {
                self.negotiation = Some(Negotiation::new()?);
                self.resolution.generation = self.resolution.generation.wrapping_add(1);
                self.resolutions.send_replace(self.resolution);
            }
            if let Some(task) = self.task.take() {
                task.abort();
            }
            if self.socket.is_none() || video_port != self.video_port {
                self.socket = Some(bind_media_socket(self.peer_ip, video_port)?);
            }
            if audio_port == video_port || audio_port < 1024 {
                self.audio_keepalive = None;
                self.audio_socket = None;
            } else if self.audio_socket.is_none() || self.audio_port != audio_port {
                self.audio_keepalive = None;
                self.audio_socket = match bind_media_socket(self.peer_ip, audio_port) {
                    Ok(socket) => Some(socket),
                    Err(error) => {
                        tracing::warn!(%error, audio_port, "Cannot bind Apple media audio socket");
                        None
                    }
                };
            }
            if self.audio_keepalive.is_none()
                && let Some(socket) = &self.audio_socket
            {
                let (stop, mut stopped) = oneshot::channel();
                self.audio_keepalive = Some(stop);
                let socket = Arc::clone(socket);
                let rr = receiver_report(0, None);
                let mut ticks = interval_at(
                    Instant::now() + AUDIO_KEEPALIVE_INTERVAL,
                    AUDIO_KEEPALIVE_INTERVAL,
                );
                ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            _ = &mut stopped => break,
                            _ = ticks.tick() => {
                                if let Err(error) = socket.send(&rr).await {
                                    tracing::warn!(%error, "Cannot send Apple media audio keepalive");
                                }
                            }
                        }
                    }
                });
            }
            self.video_port = video_port;
            self.audio_port = audio_port;
            tracing::debug!(audio_port, video_port, "Apple VNC UDP ports configured");
        }
        Ok(vec![0x12, 0, 0, 2, wire[2], wire[3], 0, 0])
    }

    pub(crate) fn update_dimensions(
        &mut self,
        width: u16,
        height: u16,
    ) -> Result<(), VncClientError> {
        frame_bytes(width, height)?;
        if (self.resolution.width, self.resolution.height) != (width, height) {
            self.resolution = Resolution {
                width,
                height,
                generation: self.resolution.generation.wrapping_add(1),
            };
            self.resolutions.send_replace(self.resolution);
        }
        Ok(())
    }

    pub(crate) fn shutdown(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        self.socket = None;
        self.audio_keepalive = None;
        self.audio_socket = None;
        drop(self.take_audio_receiver());
        self.audio_frames = None;
        self.negotiation = None;
    }
}

impl Drop for MediaSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn bind_media_socket(peer_ip: IpAddr, port: u16) -> io::Result<Arc<UdpSocket>> {
    let bind_ip = match peer_ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let addr = SocketAddr::new(bind_ip, port);
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    if let Err(error) = socket.set_recv_buffer_size(8 * 1024 * 1024) {
        tracing::debug!(%error, "Cannot enlarge Apple media UDP receive buffer");
    }
    tracing::debug!(
        port,
        bytes = socket.recv_buffer_size().ok(),
        "Apple VNC UDP receive buffer"
    );
    socket.bind(&addr.into())?;
    socket.connect(&SocketAddr::new(peer_ip, port).into())?;
    socket.set_nonblocking(true)?;
    let socket = std::net::UdpSocket::from(socket);
    if let Err(error) = socket.send(&receiver_report(0, None)) {
        tracing::warn!(%error, port, "Cannot send initial Apple media keepalive");
    }
    Ok(Arc::new(UdpSocket::from_std(socket)?))
}

async fn receive_media_datagram(socket: &UdpSocket, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match socket.recv(buffer).await {
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                tracing::trace!("Apple VNC UDP port unreachable while receiving");
            }
            result => return result,
        }
    }
}

async fn send_media_datagram(socket: &UdpSocket, packet: &[u8]) -> io::Result<()> {
    match socket.send(packet).await {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
            tracing::trace!("Apple VNC UDP port unreachable while sending");
            Ok(())
        }
        Err(error) => Err(error),
    }
}

struct MediaStream {
    local_ssrc: u32,
    source: Option<u32>,
    srtp: SrtpContext,
    rtcp_in: SrtcpContext,
    rtcp_out: SrtcpContext,
}

impl MediaStream {
    fn new(keys: &StreamOffer, source: Option<u32>) -> Self {
        Self {
            local_ssrc: keys.local_ssrc,
            source,
            srtp: SrtpContext::new(&keys.receive),
            rtcp_in: SrtcpContext::new(&keys.receive),
            rtcp_out: SrtcpContext::new(&keys.send),
        }
    }

    fn ingest_rtcp(&mut self, wire: &[u8]) -> bool {
        let Some(report) = self.rtcp_in.unprotect(wire) else {
            return false;
        };
        if report[1] == 200
            && let Some(source) = report[4..8].first_chunk::<4>()
        {
            self.source
                .get_or_insert_with(|| u32::from_be_bytes(*source));
        }
        true
    }

    async fn report(&mut self, socket: &UdpSocket) -> Result<(), VncClientError> {
        let source = self.source.map(|ssrc| (ssrc, self.srtp.highest_sequence()));
        let rr = receiver_report(self.local_ssrc, source);
        send_media_datagram(socket, &self.rtcp_out.protect(&rr)?).await?;
        Ok(())
    }
}

struct AudioStream {
    socket: Arc<UdpSocket>,
    stream: MediaStream,
    receive_key: MediaKey,
    packetization: AudioPacketization,
    packets: Option<Receiver<Vec<u8>>>,
    keepalive: Option<oneshot::Sender<()>>,
}

impl AudioStream {
    async fn run(mut self, output: Sender<AudioPcmFrame>) -> Result<(), VncClientError> {
        let mut decoder = FfmpegAacEldDecoder::start(output).await?;
        let mut reorder = AppleRemoteAudioReorderBuffer::default();
        let mut source = None;
        let mut retired_sources = Vec::new();
        let mut receive = vec![0; 65_536];
        let mut reports = interval(REPORT_INTERVAL);
        reports.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let datagram;
            let wire = tokio::select! {
                result = &mut decoder.task => {
                    return result.map_err(|error| VncClientError::IoError(error.to_string()))?.map_err(Into::into);
                }
                _ = reports.tick(), if source.is_some() => {
                    if let Some(ssrc) = source {
                        let rr = build_rtcp_rr_sdes(
                            self.stream.local_ssrc,
                            ssrc,
                            self.stream.srtp.highest_sequence(),
                        );
                        send_media_datagram(&self.socket, &self.stream.rtcp_out.protect(&rr)?)
                            .await?;
                    }
                    continue;
                }
                received = receive_media_datagram(&self.socket, &mut receive), if self.packets.is_none() => {
                    &receive[..received?]
                }
                received = async {
                    if let Some(packets) = &mut self.packets {
                        packets.recv().await
                    } else {
                        std::future::pending().await
                    }
                } => {
                    let Some(received) = received else { return Ok(()); };
                    datagram = received;
                    datagram.as_slice()
                }
            };
            if wire.get(1).is_some_and(|kind| (192..=223).contains(kind)) {
                if source
                    .or(self.stream.source)
                    .is_none_or(|ssrc| wire.get(4..8) == Some(ssrc.to_be_bytes().as_slice()))
                {
                    let _ = self.stream.rtcp_in.unprotect(wire);
                }
                continue;
            }
            if !AppleRemoteAudioRtpDepacketizer::can_handle_rtp(wire) {
                continue;
            }
            let Some(ssrc) = RtpHeader::parse(wire).map(|header| header.ssrc) else {
                continue;
            };
            let packet = if let Some(previous) = source.filter(|&previous| previous != ssrc) {
                if retired_sources.len() >= MAX_RETIRED_AUDIO_SOURCES
                    || retired_sources.contains(&ssrc)
                {
                    continue;
                }
                let mut context = SrtpContext::new(&self.receive_key);
                let Some(packet) = context.unprotect(wire) else {
                    continue;
                };
                retired_sources.push(previous);
                self.stream.srtp = context;
                self.stream.rtcp_in = SrtcpContext::new(&self.receive_key);
                packet
            } else {
                let Some(packet) = self.stream.srtp.unprotect(wire) else {
                    continue;
                };
                packet
            };
            let (header, payload) = packet;
            if source.is_none() {
                tracing::debug!(
                    payload_type = wire[1] & 0x7f,
                    "Apple VNC first authenticated audio RTP packet"
                );
                drop(self.keepalive.take());
                reports.reset();
            }
            source = Some(header.ssrc);
            tracing::trace!("Apple VNC authenticated audio RTP packet");
            if let Some(packet) =
                AppleRemoteAudioRtpDepacketizer::parse(&header, payload, self.packetization)
            {
                for unit in reorder.push(packet) {
                    decoder.submit(unit);
                }
            }
        }
    }
}

struct UdpMedia {
    socket: Arc<UdpSocket>,
    video: MediaStream,
    audio_datagrams: Option<Sender<Vec<u8>>>,
    depacketizer: HevcRtp,
    fir_sequence: u8,
    needs_fir: bool,
    video_packets: u16,
    video_echo: Option<(u32, Instant, u16)>,
    burst_loss: u8,
    bandwidth_kbps: u16,
}

impl UdpMedia {
    async fn run(
        mut self,
        mut resolutions: watch::Receiver<Resolution>,
        events: &Sender<MediaEvent>,
    ) -> Result<(), VncClientError> {
        let mut resolution = *resolutions.borrow_and_update();
        let mut decoder = FfmpegHevcDecoder::start(resolution.generation)?;
        send_media_datagram(&self.socket, &receiver_report(0, None)).await?;

        let mut receive = vec![0; 65_536];
        let start = Instant::now();
        let mut reports = interval_at(start + REPORT_INTERVAL, REPORT_INTERVAL);
        reports.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut rate_feedback = interval_at(start + RATE_CONTROL_INTERVAL, RATE_CONTROL_INTERVAL);
        rate_feedback.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut first_frame = Some(Instant::now() + FIRST_FRAME_TIMEOUT);
        let mut received_udp = false;
        let mut last_fir = None;

        loop {
            let feedback_deadline = self.depacketizer.feedback_deadline();
            tokio::select! {
                biased;
                changed = resolutions.changed() => {
                    if changed.is_err() { break; }
                    resolution = *resolutions.borrow_and_update();
                    decoder.shutdown().await;
                    decoder = FfmpegHevcDecoder::start(resolution.generation)?;
                    self.depacketizer = HevcRtp::new(false);
                    self.needs_fir = true;
                    first_frame = Some(Instant::now() + FIRST_FRAME_TIMEOUT);
                    last_fir = None;
                }
                frame = decoder.frames.recv() => {
                    let Some(frame) = frame else {
                        return Err(VncClientError::IoError(decoder.failure().await));
                    };
                    let current = resolutions.borrow();
                    if frame.generation == current.generation {
                        let rect = VncRect::new(0, 0, frame.width, frame.height);
                        match events.try_send(MediaEvent::Frame { rect, bgra: frame.bgra }) {
                            Ok(()) => {
                                tracing::trace!("Apple VNC decoded HEVC frame delivered");
                                first_frame = None;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                            Err(mpsc::error::TrySendError::Full(_)) => {}
                        }
                    }
                }
                () = async {
                    if let Some(deadline) = first_frame {
                        sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => return Err(VncClientError::IoError("Apple media provided no decodable HEVC frame".into())),
                () = async {
                    if let Some(deadline) = feedback_deadline {
                        sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    let now = Instant::now();
                    let completed = self.depacketizer.release(now);
                    self.submit(completed, &decoder);
                    if let Some(source) = self.video.source {
                        let packet = {
                            let mut missing = self.depacketizer.missing_packets(now).peekable();
                            missing.peek().is_some().then(|| generic_nack(self.video.local_ssrc, source, missing))
                        };
                        if let Some(packet) = packet {
                            send_media_datagram(&self.socket, &self.video.rtcp_out.protect(&packet)?).await?;
                            tracing::trace!("Apple VNC video RTP retransmission requested");
                        }
                    }
                    self.send_fir(&mut last_fir).await?;
                }
                _ = reports.tick() => {
                    self.video.report(&self.socket).await?;
                    if first_frame.is_some() {
                        self.needs_fir = true;
                    }
                    self.send_fir(&mut last_fir).await?;
                }
                _ = rate_feedback.tick() => self.report_rate(start).await?,
                received = receive_media_datagram(&self.socket, &mut receive) => {
                    let received = received?;
                    if !received_udp {
                        tracing::debug!("Apple VNC first video UDP datagram");
                        received_udp = true;
                    }
                    self.ingest(&receive[..received], &decoder)?;
                    self.send_fir(&mut last_fir).await?;
                }
                () = events.closed() => break,
            }
        }

        decoder.shutdown().await;
        Ok(())
    }

    fn ingest(&mut self, wire: &[u8], decoder: &FfmpegHevcDecoder) -> Result<(), VncClientError> {
        let Some(&payload_type) = wire.get(1) else {
            return Ok(());
        };
        if (192..=223).contains(&payload_type) {
            if !self.video.ingest_rtcp(wire)
                && let Some(audio) = &self.audio_datagrams
                && let Ok(slot) = audio.try_reserve()
            {
                slot.send(wire.to_vec());
            }
        } else if payload_type & 0x7f == HEVC_PAYLOAD_TYPE {
            if let Some((header, payload)) = self.video.srtp.unprotect(wire) {
                if *self.video.source.get_or_insert(header.ssrc) != header.ssrc {
                    return Err(VncClientError::Unsupported(
                        "Apple media changed HEVC source without renegotiation".into(),
                    ));
                }
                let now = Instant::now();
                if self.video_echo.is_none_or(|(timestamp, _, _)| {
                    (header.timestamp.wrapping_sub(timestamp) as i32) > 0
                }) {
                    self.video_echo = Some((header.timestamp, now, self.video_packets));
                }
                self.video_packets = self.video_packets.wrapping_add(1);
                let completed = self.depacketizer.enqueue(header, payload, now);
                self.submit(completed, decoder);
            }
        } else if AppleRemoteAudioRtpDepacketizer::can_handle_rtp(wire)
            && let Some(audio) = &self.audio_datagrams
            && let Ok(slot) = audio.try_reserve()
        {
            slot.send(wire.to_vec());
        }
        Ok(())
    }

    fn submit(&mut self, completed: Depacketized, decoder: &FfmpegHevcDecoder) {
        self.needs_fir |= completed.loss;
        self.burst_loss = self.burst_loss.max(completed.burst_loss);
        for unit in completed.access_units {
            tracing::trace!(bytes = unit.len(), "Apple VNC HEVC access unit assembled");
            if !decoder.submit(unit) {
                self.depacketizer.require_keyframe();
                self.needs_fir = true;
                break;
            }
        }
    }

    async fn report_rate(&mut self, start: Instant) -> Result<(), VncClientError> {
        if let Some((timestamp, arrival, received)) = self.video_echo {
            let burst_loss = std::mem::take(&mut self.burst_loss);
            if burst_loss != 0 {
                self.bandwidth_kbps = (self.bandwidth_kbps * 3 / 4).max(MIN_SCREEN_BANDWIDTH_KBPS);
                tracing::debug!(
                    burst_loss,
                    kbps = self.bandwidth_kbps,
                    "Apple VNC reported video RTP loss"
                );
            }
            let packet = rate_control(
                self.video.local_ssrc,
                timestamp,
                arrival.elapsed().as_millis().min(u128::from(u16::MAX)) as u16,
                (start.elapsed().as_micros() * 1024 / 1_000_000) as u16,
                received,
                burst_loss,
                self.bandwidth_kbps,
            );
            send_media_datagram(&self.socket, &self.video.rtcp_out.protect(&packet)?).await?;
        }
        Ok(())
    }

    async fn send_fir(&mut self, last_fir: &mut Option<Instant>) -> Result<(), VncClientError> {
        if self.needs_fir
            && self.video_echo.is_some()
            && let Some(ssrc) = self.video.source
            && last_fir.is_none_or(|at| at.elapsed() >= FIR_INTERVAL)
        {
            self.fir_sequence = self.fir_sequence.wrapping_add(1);
            let packet = full_intra_request(self.video.local_ssrc, ssrc, self.fir_sequence);
            send_media_datagram(&self.socket, &self.video.rtcp_out.protect(&packet)?).await?;
            tracing::debug!(
                sequence = self.fir_sequence,
                "Apple VNC requested an HEVC keyframe"
            );
            *last_fir = Some(Instant::now());
            self.needs_fir = false;
        }
        Ok(())
    }
}

fn protocol_error(message: &str) -> VncClientError {
    VncClientError::ProtocolError(message.into())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    use super::bplist::decode_bplist00;
    use super::{MediaConfig, MediaSession, receive_media_datagram, send_media_datagram};

    #[tokio::test]
    async fn udp_bootstrap_survives_a_peer_that_opens_its_port_late() {
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer = server.local_addr().unwrap();
        drop(server);
        client.connect(peer).await.unwrap();
        send_media_datagram(&client, b"before peer binds")
            .await
            .unwrap();
        let mut datagram = [0; 16];
        assert!(
            timeout(
                Duration::from_millis(50),
                receive_media_datagram(&client, &mut datagram)
            )
            .await
            .is_err()
        );

        let server = UdpSocket::bind(peer).await.unwrap();
        server
            .send_to(b"media", client.local_addr().unwrap())
            .await
            .unwrap();
        assert_eq!(
            timeout(
                Duration::from_secs(1),
                receive_media_datagram(&client, &mut datagram)
            )
            .await
            .unwrap()
            .unwrap(),
            5
        );
        assert_eq!(&datagram[..5], b"media");
    }

    #[test]
    fn compound_config_has_one_video_offer_without_padding() {
        let (media, _receiver) = MediaSession::start(MediaConfig {
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            width: 1920,
            height: 1080,
        })
        .unwrap();
        let wire = media.build_compound_config_0x1c().unwrap();
        let audio = usize::from(u16::from_be_bytes([wire[10], wire[11]]));
        let video = usize::from(u16::from_be_bytes([wire[12], wire[13]]));
        assert_eq!(wire.len(), 220 + audio + video);
        assert_eq!(
            usize::from(u16::from_be_bytes([wire[2], wire[3]])),
            wire.len() - 4
        );
        assert_eq!(&wire[4..10], &[0, 3, 0, 0, 0, 4]);
        assert_eq!(&wire[14..16], &[0; 2]);
        assert!(decode_bplist00(&wire[128..128 + audio]).is_ok());
        assert!(decode_bplist00(&wire[220 + audio..]).is_ok());
    }
}
