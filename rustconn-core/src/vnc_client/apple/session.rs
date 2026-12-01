use std::future::pending;
use std::sync::mpsc::Sender;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc::Receiver;
use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep_until, timeout_at};
use zeroize::Zeroizing;

use super::super::{VncClientCommand, VncClientConfig, VncClientError, VncClientEvent, VncRect};
use super::auth::{self, AppleSecurityType};
use super::control::{
    ADAPTIVE_DCT, AUTO_UPDATE, AppleDisplayInfo, AppleScrollAccumulator, AppleServerCapabilities,
    CLIPBOARD_ENABLE, CLIPBOARD_NOTICE, DISPLAY_INFO, DISPLAY_INFO_2, ENCRYPTED_INPUT,
    MAX_CLIPBOARD_BYTES, MEDIA_CONTROL, PACKED_CLIPBOARD, SELECT_DISPLAY, SET_ENCRYPTION,
    STREAM_ANSWER, STREAM_OFFER, VIEWER_INFO, VIRTUAL_DISPLAY, bgra_framebuffer, decode_cut_text,
    encode_apple_clipboard_enable, encode_apple_clipboard_request, encode_apple_clipboard_text,
    encode_auto_update, encode_client_cut_text, encode_curtain_mode,
    encode_framebuffer_update_request, encode_key_event, encode_pointer_event,
    encode_select_display, encode_set_encodings, encode_set_encryption, encode_set_pixel_format,
    encode_viewer_info, encode_virtual_display, extended_clipboard_reply,
    parse_apple_clipboard_text, parse_display_info, parse_extended_clipboard_text,
    parse_server_init_name,
};
use super::media::{AudioPcmFrame, MediaConfig, MediaEvent, MediaSession};
use super::record::{AppleInputCipher, AppleStream, RecordLayer};
use super::rect::{FramebufferSpec, RectDecoder, RectOutput};
use super::{APPLE_RFB_BANNER, AppleSessionExit};

const FIRST_MEDIA_FRAME_TIMEOUT: Duration = Duration::from_secs(8);
const AUTO_UPDATE_REFRESH: Duration = Duration::from_secs(10);

pub(crate) async fn run(
    mut tcp: TcpStream,
    cfg: &VncClientConfig,
    event_tx: &Sender<VncClientEvent>,
    cmd_rx: &mut Receiver<VncClientCommand>,
    hp_enabled: bool,
) -> Result<AppleSessionExit, VncClientError> {
    tcp.write_all(APPLE_RFB_BANNER).await?;
    tracing::debug!("Apple VNC protocol banner sent");
    let auth = auth::authenticate(&mut tcp, cfg).await?;
    let mut stream = AppleStream::new(tcp);
    let client_init = if hp_enabled { 0xc1 } else { 0x81 };
    stream.write_all(&[client_init]).await?;
    tracing::debug!(client_init, "Apple VNC ClientInit sent");

    let (fb, capabilities) = read_server_init(&mut stream).await?;
    let (width, height) = (fb.width, fb.height);
    tracing::debug!(
        width,
        height,
        named_desktop = !capabilities.display_name.is_empty(),
        security_type = ?auth.security_type,
        offered_security_types = auth.server_security_types.len(),
        "Apple VNC ServerInit"
    );
    if !hp_enabled {
        let _ = event_tx.send(VncClientEvent::Connected);
    }
    if width != 0 && height != 0 {
        let _ = event_tx.send(VncClientEvent::ResolutionChanged {
            width: u32::from(width),
            height: u32::from(height),
        });
    }

    let password_only = auth.security_type == AppleSecurityType::VncDes;
    if (password_only && hp_enabled) || (!hp_enabled && capabilities.announces_session_selection())
    {
        auth::select_password_only_session(&mut stream, hp_enabled).await?;
    }

    send_client_settings(
        &mut stream,
        &fb,
        &capabilities,
        cfg.clipboard_enabled(),
        hp_enabled,
        auth.session_key.is_some(),
    )
    .await?;

    let media = if hp_enabled {
        let (mut session, events) = match MediaSession::start(MediaConfig {
            peer_ip: stream.peer_addr()?.ip(),
            width,
            height,
        }) {
            Ok(session) => session,
            Err(error) => {
                tracing::warn!(%error, "Apple VNC could not start media; retrying Standard");
                return Ok(AppleSessionExit::RetryStandard);
            }
        };
        Some(Media {
            audio_rx: session.take_audio_receiver(),
            session,
            events,
            first_frame_deadline: Some(Instant::now() + FIRST_MEDIA_FRAME_TIMEOUT),
            configured: false,
            failure: None,
        })
    } else {
        None
    };
    let mut session = Session {
        stream,
        cfg,
        event_tx,
        capabilities,
        fb,
        decoder: RectDecoder::new(),
        scroll_acc: AppleScrollAccumulator::default(),
        input_cipher: auth.session_key.clone().map(AppleInputCipher::new),
        auth_key: auth.session_key,
        encryption_ack_sent: false,
        media,
        updates: FrameUpdates::Full,
        selected_display: None,
        curtain_available: false,
    };
    let result = session.run_loop(cmd_rx).await;
    if let Some(media) = &mut session.media {
        media.session.shutdown();
        if media.first_frame_deadline.is_some()
            && let Err(error) = &result
        {
            tracing::warn!(%error, "Apple VNC media setup failed; retrying Standard");
            return Ok(AppleSessionExit::RetryStandard);
        }
    }
    result
}

async fn send_client_settings(
    stream: &mut AppleStream,
    fb: &FramebufferSpec,
    capabilities: &AppleServerCapabilities,
    clipboard_enabled: bool,
    hp_enabled: bool,
    keyed: bool,
) -> Result<(), VncClientError> {
    let keyed_hp = hp_enabled && keyed;
    let request_encryption = keyed && capabilities.supports_server_command(SET_ENCRYPTION);
    stream.write_all(&encode_set_pixel_format(fb)).await?;
    stream
        .write_all(&encode_set_encodings(
            hp_enabled,
            request_encryption,
            clipboard_enabled,
        ))
        .await?;
    if keyed_hp || !hp_enabled && capabilities.supports_server_command(VIEWER_INFO) {
        stream
            .write_all(&session_viewer_info(clipboard_enabled))
            .await?;
    }
    if !hp_enabled && clipboard_enabled && capabilities.supports_server_command(CLIPBOARD_ENABLE) {
        stream
            .write_all(&encode_apple_clipboard_enable(true))
            .await?;
    }
    if keyed_hp || !hp_enabled && request_encryption {
        stream.write_all(&encode_set_encryption()).await?;
        if keyed_hp {
            stream.write_all(&[0x0a, 0, 0, 1]).await?;
        }
    }
    Ok(())
}

struct Media {
    session: MediaSession,
    events: Receiver<MediaEvent>,
    audio_rx: Option<Receiver<AudioPcmFrame>>,
    first_frame_deadline: Option<Instant>,
    configured: bool,
    failure: Option<VncClientError>,
}

#[derive(PartialEq, Eq)]
enum FrameUpdates {
    Full,
    Incremental,
    Automatic,
}

struct Session<'a> {
    stream: AppleStream,
    cfg: &'a VncClientConfig,
    event_tx: &'a Sender<VncClientEvent>,
    capabilities: AppleServerCapabilities,
    fb: FramebufferSpec,
    decoder: RectDecoder,
    scroll_acc: AppleScrollAccumulator,
    auth_key: Option<StreamKey>,
    input_cipher: Option<AppleInputCipher>,
    encryption_ack_sent: bool,
    media: Option<Media>,
    updates: FrameUpdates,
    selected_display: Option<u32>,
    curtain_available: bool,
}

type StreamKey = Zeroizing<[u8; 16]>;

#[derive(Default)]
struct FramebufferUpdate {
    pending_encryption: Option<(StreamKey, StreamKey)>,
    deferred_controls: Vec<Zeroizing<Vec<u8>>>,
    displays: Vec<AppleDisplayInfo>,
    has_pixels: bool,
    has_dct_tables: bool,
    resized: bool,
}

impl Session<'_> {
    async fn run_loop(
        &mut self,
        cmd_rx: &mut Receiver<VncClientCommand>,
    ) -> Result<AppleSessionExit, VncClientError> {
        self.request_update(false).await?;
        let mut auto_refresh =
            interval_at(Instant::now() + AUTO_UPDATE_REFRESH, AUTO_UPDATE_REFRESH);
        auto_refresh.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let hp_enabled = self.media.is_some();
        loop {
            if let Some(error) = self.media.as_mut().and_then(|media| media.failure.take()) {
                tracing::warn!(%error, "Apple VNC media negotiation failed; retrying Standard");
                return Ok(AppleSessionExit::RetryStandard);
            }
            let first_frame_deadline = self
                .media
                .as_ref()
                .and_then(|media| media.first_frame_deadline);
            let (media_events, audio_rx) = self.media.as_mut().map_or((None, None), |media| {
                (Some(&mut media.events), media.audio_rx.as_mut())
            });
            tokio::select! {
                message = read_server_message_start(&mut self.stream, hp_enabled) => {
                    let message = message?;
                    if let Some(deadline) = first_frame_deadline {
                        if let Ok(result) = timeout_at(deadline, self.handle_server_message(message)).await {
                            result?;
                        } else {
                            return Ok(media_timeout());
                        }
                    } else {
                        self.handle_server_message(message).await?;
                    }
                }
                command = cmd_rx.recv() => {
                    match command {
                        None | Some(VncClientCommand::Disconnect) => return Ok(AppleSessionExit::Closed),
                        Some(command) => self.handle_command(command).await?,
                    }
                }
                event = async {
                    if let Some(events) = media_events {
                        events.recv().await
                    } else {
                        pending().await
                    }
                } => {
                    match event {
                        Some(MediaEvent::Control(bytes)) => {
                            if bytes.starts_with(&[VIEWER_INFO, 0, 0, 62]) {
                                self.stream.write_all(&session_viewer_info(self.cfg.clipboard_enabled())).await?;
                                if self.cfg.clipboard_enabled() && self.capabilities.supports_server_command(CLIPBOARD_ENABLE) {
                                    self.stream.write_all(&encode_apple_clipboard_enable(true)).await?;
                                }
                            } else {
                                self.stream.write_all(&bytes).await?;
                            }
                        }
                        Some(MediaEvent::Frame { rect, bgra }) => {
                            if self.media.as_mut().is_some_and(|media| media.first_frame_deadline.take().is_some()) {
                                tracing::debug!(width = rect.width, height = rect.height, "Apple VNC first HEVC frame");
                                self.emit(VncClientEvent::Connected);
                            }
                            self.resize(rect.width, rect.height)?;
                            self.emit(VncClientEvent::FrameUpdate { rect, data: bgra });
                        }
                        Some(MediaEvent::Unavailable { reason }) => {
                            tracing::warn!(%reason, "Apple VNC media unavailable; retrying Standard");
                            return Ok(AppleSessionExit::RetryStandard);
                        }
                        None => {
                            tracing::warn!("Apple VNC media stopped; retrying Standard");
                            return Ok(AppleSessionExit::RetryStandard);
                        }
                    }
                }
                frame = async {
                    match audio_rx {
                        Some(rx) => rx.recv().await,
                        None => pending().await,
                    }
                } => {
                    if let Some(AudioPcmFrame { sample_rate, channels, pcm_s16le }) = frame {
                        self.emit(VncClientEvent::AudioData { sample_rate, channels, data: pcm_s16le });
                    } else if let Some(media) = &mut self.media {
                        media.audio_rx = None;
                    }
                }
                () = async {
                    if let Some(deadline) = first_frame_deadline {
                        sleep_until(deadline).await;
                    } else {
                        pending::<()>().await;
                    }
                } => return Ok(media_timeout()),
                _ = auto_refresh.tick(), if self.updates == FrameUpdates::Automatic => {
                    self.auto_update().await?;
                }
            }
        }
    }

    async fn handle_server_message(
        &mut self,
        message: ServerMessage,
    ) -> Result<(), VncClientError> {
        let message = match message {
            ServerMessage::Rfb(kind) => kind,
            ServerMessage::MediaControl(encoding, payload) => {
                let mut update = FramebufferUpdate::default();
                match encoding {
                    STREAM_OFFER => self.handle_stream_offer(&payload, &mut update)?,
                    DISPLAY_INFO_2 => self.handle_display_info_2(&payload, &mut update),
                    _ => self.handle_media_control(encoding, &payload, &mut update),
                }
                return self.complete_framebuffer_update(update).await;
            }
        };
        match message {
            0 => self.read_framebuffer_update().await?,
            1 => {
                read_bytes::<3>(&mut self.stream).await?;
                let colors = self.stream.read_u16_be().await?;
                discard(&mut self.stream, usize::from(colors) * 6, usize::MAX).await?;
            }
            2 => self.emit(VncClientEvent::Bell),
            3 => self.read_server_cut_text().await?,
            CLIPBOARD_NOTICE => {
                read_bytes::<7>(&mut self.stream).await?;
                if self.cfg.clipboard_enabled() {
                    self.stream
                        .write_all(&encode_apple_clipboard_request(0))
                        .await?;
                }
            }
            PACKED_CLIPBOARD => self.read_packed_clipboard().await?,
            0x1e => {
                read_bytes::<7>(&mut self.stream).await?;
                let length = self.stream.read_u32_be().await? as usize;
                discard(&mut self.stream, length, 64 * 1024).await?;
            }
            0x20 => {
                read_bytes::<11>(&mut self.stream).await?;
                let length = self.stream.read_u32_be().await? as usize;
                discard(&mut self.stream, length, 16 * 1024 * 1024).await?;
            }
            0x22 => {
                self.stream.read_u8().await?;
                let length = self.stream.read_u32_be().await? as usize;
                if length < 8 {
                    return Err(VncClientError::ProtocolError(
                        "Invalid Apple file-copy length".into(),
                    ));
                }
                discard(&mut self.stream, length, 1024 * 1024).await?;
            }
            _ => {
                return Err(VncClientError::ProtocolError(format!(
                    "Unknown Apple VNC server message {message}"
                )));
            }
        }
        Ok(())
    }

    async fn read_framebuffer_update(&mut self) -> Result<(), VncClientError> {
        self.stream.read_u8().await?;
        let count = self.stream.read_u16_be().await?;
        tracing::trace!(count, "Apple VNC framebuffer update");
        let mut update = FramebufferUpdate::default();
        for _ in 0..count {
            let [xa, xb, ya, yb, wa, wb, ha, hb, a, b, c, d] =
                read_bytes::<12>(&mut self.stream).await?;
            let rect = VncRect::new(
                u16::from_be_bytes([xa, xb]),
                u16::from_be_bytes([ya, yb]),
                u16::from_be_bytes([wa, wb]),
                u16::from_be_bytes([ha, hb]),
            );
            let encoding = i32::from_be_bytes([a, b, c, d]);
            tracing::trace!(
                encoding,
                width = rect.width,
                height = rect.height,
                "Apple VNC rectangle"
            );
            match encoding {
                -224 => break,
                STREAM_OFFER | -301 => {
                    let payload = read_bytes::<36>(&mut self.stream).await?;
                    self.handle_stream_offer(&payload, &mut update)?;
                }
                MEDIA_CONTROL | 1107 | 1109 | 1110 => {
                    let len = usize::from(self.stream.read_u16_be().await?);
                    let mut payload = Zeroizing::new(vec![0; len]);
                    self.stream.read_exact(&mut payload).await?;
                    self.handle_media_control(encoding, &payload, &mut update);
                }
                DISPLAY_INFO => update
                    .displays
                    .push(parse_display_info(&read_bytes(&mut self.stream).await?)),
                DISPLAY_INFO_2 => {
                    let len = usize::from(self.stream.read_u16_be().await?);
                    let mut payload = vec![0; len];
                    self.stream.read_exact(&mut payload).await?;
                    self.handle_display_info_2(&payload, &mut update);
                }
                -267 => {
                    read_bytes::<8>(&mut self.stream).await?;
                }
                STREAM_ANSWER | 1100 => {}
                1101 => {
                    read_bytes::<8>(&mut self.stream).await?;
                    let displays = self.stream.read_u16_be().await?;
                    discard(&mut self.stream, usize::from(displays) * 28, usize::MAX).await?;
                }
                1104 => {
                    read_bytes::<4>(&mut self.stream).await?;
                    let length = self.stream.read_u32_be().await? as usize;
                    discard(&mut self.stream, length, MAX_CLIPBOARD_BYTES).await?;
                }
                -308 => {
                    let [screens, ..] = read_bytes::<4>(&mut self.stream).await?;
                    discard(&mut self.stream, usize::from(screens) * 16, usize::MAX).await?;
                    if rect.y == 0 {
                        update.resized |= self.resize(rect.width, rect.height)?;
                    }
                }
                _ => self.decode_rect(encoding, rect, &mut update).await?,
            }
        }
        self.complete_framebuffer_update(update).await
    }

    async fn complete_framebuffer_update(
        &mut self,
        mut update: FramebufferUpdate,
    ) -> Result<(), VncClientError> {
        if self
            .media
            .as_ref()
            .is_some_and(|media| media.failure.is_some())
        {
            return Ok(());
        }
        if let Some((key, iv)) = update.pending_encryption.take() {
            self.stream
                .activate_encryption(key.clone(), iv, !self.encryption_ack_sent)
                .await?;
            if let Some(cipher) = &mut self.input_cipher {
                cipher.update_key(key);
            }
            self.encryption_ack_sent = true;
            tracing::debug!("Apple VNC ComCryption active");
        }
        if !update.resized {
            update.resized = self.apply_display_layout(&update.displays).await?;
        }
        if update.resized
            && let Some(media) = &mut self.media
        {
            media.failure = media
                .session
                .update_dimensions(self.fb.width, self.fb.height)
                .err();
        }
        for control in &update.deferred_controls {
            self.stream.write_all(control).await?;
            if control.first() == Some(&0x1c) {
                tracing::debug!("Apple VNC compound media configuration sent (0x1c)");
            }
        }
        self.finish_update(&update).await
    }

    fn handle_stream_offer(
        &mut self,
        payload: &[u8],
        update: &mut FramebufferUpdate,
    ) -> Result<(), VncClientError> {
        let payload: &[u8; 36] = payload.try_into().map_err(|_| {
            VncClientError::ProtocolError("Invalid Apple VNC stream offer length".into())
        })?;
        let &[a, b, c, d, ..] = payload;
        tracing::debug!("Apple VNC 36-byte stream offer received");
        if u32::from_be_bytes([a, b, c, d]) == 1 {
            if let Some(session_key) = &self.auth_key {
                let wrapped_key = std::array::from_fn(|index| payload[index + 4]);
                let wrapped_iv = std::array::from_fn(|index| payload[index + 20]);
                if wrapped_key != [0; 16] && wrapped_iv != [0; 16] {
                    update.pending_encryption = Some(RecordLayer::unwrap_key_iv(
                        session_key,
                        &wrapped_key,
                        &wrapped_iv,
                    )?);
                }
            }
        } else if let Some(media) = &mut self.media {
            match media.session.handle_stream_offer_36(payload) {
                Ok(reply) => update.deferred_controls.push(Zeroizing::new(reply)),
                Err(error) => media.failure = Some(error),
            }
        }
        Ok(())
    }

    fn handle_media_control(
        &mut self,
        encoding: i32,
        payload: &[u8],
        update: &mut FramebufferUpdate,
    ) {
        let header = if encoding == MEDIA_CONTROL {
            payload
                .first_chunk::<4>()
                .map(|&[a, b, c, d]| (u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])))
        } else {
            None
        };
        tracing::debug!(
            encoding,
            ?header,
            bytes = payload.len(),
            "Apple VNC media control received"
        );
        if let Some(media) = &mut self.media
            && media.failure.is_none()
        {
            let send_configuration = match (encoding, header) {
                (MEDIA_CONTROL, Some((1, 1))) => {
                    if let Err(error) = media.session.handle_stream_offer_36(payload) {
                        media.failure = Some(error);
                        return;
                    }
                    true
                }
                (MEDIA_CONTROL, Some((1 | 2, 2))) => {
                    tracing::debug!("Apple VNC media Answer received");
                    media.failure = media.session.handle_server_answer(payload).err();
                    false
                }
                (1110, _) => !media.configured,
                _ => false,
            };
            if send_configuration {
                match media.session.build_compound_config_0x1c() {
                    Ok(configuration) => {
                        update.deferred_controls.push(Zeroizing::new(configuration));
                        media.configured = true;
                    }
                    Err(error) => media.failure = Some(error),
                }
            }
        }
    }

    fn handle_display_info_2(&mut self, payload: &[u8], update: &mut FramebufferUpdate) {
        if let Some((curtain, displays)) = parse_display_info_2(payload) {
            self.curtain_available = curtain;
            tracing::debug!(
                displays = displays.len(),
                "Apple VNC display layout received"
            );
            update.displays = displays;
        }
    }

    async fn decode_rect(
        &mut self,
        encoding: i32,
        rect: VncRect,
        update: &mut FramebufferUpdate,
    ) -> Result<(), VncClientError> {
        if let RectOutput::Event(event) = self
            .decoder
            .read_and_decode(&mut self.stream, encoding, rect, &self.fb)
            .await?
        {
            match event {
                VncClientEvent::ResolutionChanged { width, height } => {
                    let dimensions = u16::try_from(width)
                        .ok()
                        .zip(u16::try_from(height).ok())
                        .ok_or_else(|| {
                            VncClientError::ProtocolError(
                                "Apple framebuffer dimensions out of range".into(),
                            )
                        })?;
                    if self.resize(dimensions.0, dimensions.1)? {
                        update.resized = true;
                        update.has_pixels = false;
                    }
                }
                VncClientEvent::FrameUpdate { .. } => {
                    update.has_pixels = true;
                    self.emit(event);
                }
                _ => self.emit(event),
            }
        } else if encoding == ADAPTIVE_DCT && rect.width == 0 && rect.height == 0 {
            update.has_dct_tables = true;
        }
        Ok(())
    }

    async fn apply_display_layout(
        &mut self,
        displays: &[AppleDisplayInfo],
    ) -> Result<bool, VncClientError> {
        let selected = if self.media.is_some() {
            displays.first()
        } else {
            displays
                .iter()
                .min_by_key(|display| (display.x != 0 || display.y != 0, display.id))
        };
        let Some(selected) = selected else {
            return Ok(false);
        };
        if (self.media.is_some()
            || displays.len() > 1 && self.capabilities.supports_server_command(SELECT_DISPLAY))
            && self.selected_display != Some(selected.id)
        {
            self.stream
                .write_all(&encode_select_display(Some(selected.id)))
                .await?;
            self.selected_display = Some(selected.id);
            tracing::debug!(display_id = selected.id, "Apple VNC selected display");
        }
        tracing::trace!(
            display_id = selected.id,
            flags = selected.flags,
            "Apple VNC display layout"
        );
        if displays.len() == 1
            || self.selected_display == Some(selected.id)
            || self.fb.width == 0
            || self.fb.height == 0
        {
            let width = u16::try_from(selected.width).ok();
            let height = u16::try_from(selected.height).ok();
            if let Some((width, height)) = width.zip(height) {
                return self.resize(width, height);
            }
        }
        Ok(false)
    }

    fn resize(&mut self, width: u16, height: u16) -> Result<bool, VncClientError> {
        if width == 0 || height == 0 || (width, height) == (self.fb.width, self.fb.height) {
            return Ok(false);
        }
        validate_framebuffer_size(width, height)?;
        self.fb.width = width;
        self.fb.height = height;
        self.decoder.reset_for_size(width, height);
        self.emit(VncClientEvent::ResolutionChanged {
            width: u32::from(width),
            height: u32::from(height),
        });
        Ok(true)
    }

    async fn finish_update(&mut self, update: &FramebufferUpdate) -> Result<(), VncClientError> {
        if update.resized {
            if self.updates == FrameUpdates::Automatic {
                self.auto_update().await?;
            } else {
                self.updates = FrameUpdates::Full;
            }
            return self.request_update(false).await;
        }
        let media_configured = self.media.as_ref().is_some_and(|media| media.configured);
        if self.updates != FrameUpdates::Automatic
            && (media_configured
                || self.media.is_none()
                    && (update.has_dct_tables
                        || update.has_pixels
                            && self.capabilities.supports_server_command(AUTO_UPDATE)))
        {
            self.auto_update().await?;
            self.updates = FrameUpdates::Automatic;
            if self.media.is_none() {
                return self.request_update(false).await;
            }
        } else if self.updates == FrameUpdates::Full && (update.has_pixels || self.media.is_some())
        {
            self.updates = FrameUpdates::Incremental;
        }
        match self.updates {
            FrameUpdates::Full => self.request_update(false).await,
            FrameUpdates::Incremental => self.request_update(true).await,
            FrameUpdates::Automatic if self.media.is_some() => self.request_update(true).await,
            FrameUpdates::Automatic => Ok(()),
        }
    }

    async fn read_server_cut_text(&mut self) -> Result<(), VncClientError> {
        read_bytes::<3>(&mut self.stream).await?;
        let len = self.stream.read_i32_be().await?;
        let size = len.unsigned_abs() as usize;
        if !self.cfg.clipboard_enabled() {
            return discard(&mut self.stream, size, MAX_CLIPBOARD_BYTES).await;
        }
        let payload = read_payload(&mut self.stream, size, MAX_CLIPBOARD_BYTES).await?;
        if len < 0 {
            match parse_extended_clipboard_text(&payload) {
                Ok(Some(text)) => self.emit(VncClientEvent::ClipboardText(text)),
                Ok(None) => {
                    if let Some(reply) = extended_clipboard_reply(&payload) {
                        self.stream.write_all(&reply).await?;
                    }
                }
                Err(_) => tracing::debug!("Ignoring malformed Extended Clipboard text"),
            }
        } else {
            self.emit(VncClientEvent::ClipboardText(decode_cut_text(&payload)));
        }
        Ok(())
    }

    async fn read_packed_clipboard(&mut self) -> Result<(), VncClientError> {
        read_bytes::<7>(&mut self.stream).await?;
        let uncompressed = self.stream.read_u32_be().await? as usize;
        let len = self.stream.read_u32_be().await? as usize;
        if !self.cfg.clipboard_enabled() || uncompressed > MAX_CLIPBOARD_BYTES {
            return discard(&mut self.stream, len, MAX_CLIPBOARD_BYTES).await;
        }
        let payload = read_payload(&mut self.stream, len, MAX_CLIPBOARD_BYTES).await?;
        match parse_apple_clipboard_text(&payload, uncompressed) {
            Ok(Some(text)) => self.emit(VncClientEvent::ClipboardText(text)),
            Ok(None) => {}
            Err(_) => tracing::debug!("Ignoring malformed Apple clipboard text"),
        }
        Ok(())
    }

    async fn handle_command(&mut self, command: VncClientCommand) -> Result<(), VncClientError> {
        match command {
            VncClientCommand::RefreshScreen => self.request_update(false).await,
            VncClientCommand::ClipboardText(text) if self.cfg.clipboard_enabled() => {
                let encoded = if self.capabilities.supports_server_command(PACKED_CLIPBOARD) {
                    encode_apple_clipboard_text(&text)
                } else {
                    encode_client_cut_text(&text)
                };
                if let Ok(bytes) = encoded {
                    self.stream.write_all(&bytes).await?;
                } else {
                    tracing::debug!("Ignoring clipboard text outside the Apple VNC size limit");
                }
                Ok(())
            }
            _ if self.cfg.view_only || self.capabilities.observe_only() => Ok(()),
            command => self.handle_input(command).await,
        }
    }

    async fn handle_input(&mut self, command: VncClientCommand) -> Result<(), VncClientError> {
        match command {
            VncClientCommand::KeyEvent { keysym, pressed } => {
                self.send_input(&encode_key_event(keysym, pressed)).await
            }
            VncClientCommand::PointerEvent { x, y, buttons } => {
                let buttons = (buttons & !0x06) | ((buttons & 0x02) << 1) | ((buttons & 0x04) >> 1);
                let event = encode_pointer_event(x, y, buttons);
                if buttons & !0x07 == 0 {
                    self.send_input(&event).await
                } else {
                    self.stream.write_all(&event).await
                }
            }
            VncClientCommand::PreciseScroll {
                x,
                y,
                delta_x,
                delta_y,
                phase,
                is_continuous,
            } => {
                self.stream
                    .write_all(&self.scroll_acc.encode(
                        x,
                        y,
                        [delta_x, delta_y],
                        phase,
                        is_continuous,
                    ))
                    .await?;
                tracing::trace!(?phase, "Apple VNC PreciseScroll sent");
                Ok(())
            }
            VncClientCommand::SetCurtainMode(enabled) if self.curtain_available => {
                self.stream.write_all(&encode_curtain_mode(enabled)).await
            }
            VncClientCommand::SetDesktopSize { width, height } => {
                if (1..=8192).contains(&width)
                    && (1..=8192).contains(&height)
                    && self.capabilities.supports_server_command(VIRTUAL_DISPLAY)
                {
                    self.stream
                        .write_all(&encode_virtual_display(width, height))
                        .await
                } else {
                    self.request_update(false).await
                }
            }
            VncClientCommand::SendCtrlAltDel => {
                for (key, pressed) in [
                    (0xffe3, true),
                    (0xffe9, true),
                    (0xffff, true),
                    (0xffff, false),
                    (0xffe9, false),
                    (0xffe3, false),
                ] {
                    self.send_input(&encode_key_event(key, pressed)).await?;
                }
                Ok(())
            }
            VncClientCommand::TypeText(text) => {
                for character in text.chars() {
                    let keysym = match character {
                        '\n' | '\r' => 0xff0d,
                        '\t' => 0xff09,
                        '\u{20}'..='\u{7e}' | '\u{a0}'..='\u{ff}' => u32::from(character),
                        _ => 0x0100_0000 | u32::from(character),
                    };
                    for pressed in [true, false] {
                        self.send_input(&encode_key_event(keysym, pressed)).await?;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn send_input(&mut self, event: &[u8]) -> Result<(), VncClientError> {
        if self.capabilities.supports_server_command(ENCRYPTED_INPUT)
            && let Some(cipher) = &self.input_cipher
        {
            self.stream.write_all(&cipher.encrypt_event(event)?).await
        } else {
            self.stream.write_all(event).await
        }
    }

    async fn request_update(&mut self, incremental: bool) -> Result<(), VncClientError> {
        self.stream
            .write_all(&encode_framebuffer_update_request(
                incremental,
                self.geometry(),
            ))
            .await
    }

    async fn auto_update(&mut self) -> Result<(), VncClientError> {
        self.stream
            .write_all(&encode_auto_update(
                if self.media.is_some() { 16 } else { 0 },
                self.geometry(),
            ))
            .await
    }

    fn geometry(&self) -> VncRect {
        VncRect::new(0, 0, self.fb.width, self.fb.height)
    }

    fn emit(&self, event: VncClientEvent) {
        let _ = self.event_tx.send(event);
    }
}

async fn read_server_init(
    stream: &mut AppleStream,
) -> Result<(FramebufferSpec, AppleServerCapabilities), VncClientError> {
    let width = stream.read_u16_be().await?;
    let height = stream.read_u16_be().await?;
    validate_framebuffer_size(width, height)?;
    read_bytes::<16>(stream).await?;
    let name_len = stream.read_u32_be().await? as usize;
    let capabilities = parse_server_init_name(&read_payload(stream, name_len, 64 * 1024).await?);
    Ok((bgra_framebuffer(width, height), capabilities))
}

fn parse_display_info_2(payload: &[u8]) -> Option<(bool, Vec<AppleDisplayInfo>)> {
    let (header, records) = payload.split_first_chunk::<20>()?;
    let version = [header[0], header[1]];
    if !(4..=16).contains(&u16::from_be_bytes(version))
        && !(4..=16).contains(&u16::from_le_bytes(version))
    {
        return None;
    }
    let curtain = (header[14] | header[17]) & 0x02 != 0;
    let count = usize::from(u16::from_be_bytes([header[18], header[19]]));
    let displays = records
        .chunks(56)
        .take(count)
        .filter_map(|record| {
            let record = record.first_chunk::<40>()?;
            let min_y = u16::from_be_bytes([record[28], record[29]]);
            let min_x = u16::from_be_bytes([record[30], record[31]]);
            let max_y = u16::from_be_bytes([record[32], record[33]]);
            let max_x = u16::from_be_bytes([record[34], record[35]]);
            let width = max_x.checked_sub(min_x)?;
            let height = max_y.checked_sub(min_y)?;
            if width == 0 || height == 0 {
                return None;
            }
            Some(AppleDisplayInfo {
                id: u32::from_be_bytes([record[16], record[17], record[18], record[19]]),
                x: i32::from(min_x),
                y: i32::from(min_y),
                width: u32::from(width),
                height: u32::from(height),
                flags: u32::from_be_bytes([record[36], record[37], record[38], record[39]]),
            })
        })
        .collect();
    Some((curtain, displays))
}

fn session_viewer_info(clipboard_enabled: bool) -> Vec<u8> {
    encode_viewer_info(if clipboard_enabled {
        &[0, 1, 2, 3, CLIPBOARD_NOTICE, PACKED_CLIPBOARD]
    } else {
        &[0, 1, 2, 3]
    })
}

fn media_timeout() -> AppleSessionExit {
    tracing::warn!("Apple VNC did not decode a first media frame; retrying Standard");
    AppleSessionExit::RetryStandard
}

enum ServerMessage {
    Rfb(u8),
    MediaControl(i32, Zeroizing<Vec<u8>>),
}

async fn read_server_message_start(
    stream: &mut AppleStream,
    hp_enabled: bool,
) -> Result<ServerMessage, VncClientError> {
    if hp_enabled
        && let Some(record) = stream.encrypted_record_start().await?
        && !starts_rfb_message(record)
    {
        if record.get(2..).is_some_and(starts_rfb_message) {
            stream.advance_plain(2);
        } else if let Some((encoding, payload)) = media_record_control(record) {
            let message = ServerMessage::MediaControl(encoding, Zeroizing::new(payload.to_vec()));
            let consumed = record.len();
            stream.advance_plain(consumed);
            return Ok(message);
        }
    }
    Ok(ServerMessage::Rfb(stream.read_u8().await?))
}

fn starts_rfb_message(payload: &[u8]) -> bool {
    match payload {
        [0, 0, hi, lo, ..] => (1..=256).contains(&u16::from_be_bytes([*hi, *lo])),
        [2 | CLIPBOARD_NOTICE | PACKED_CLIPBOARD, ..] => true,
        [3, 0, 0, 0, ..] => payload.len() >= 8,
        _ => false,
    }
}

fn media_record_control(record: &[u8]) -> Option<(i32, &[u8])> {
    for offset in [0, 12, 14] {
        let Some((kind, body)) = record
            .get(offset..)
            .and_then(<[u8]>::split_first_chunk::<4>)
        else {
            continue;
        };
        let encoding = i32::from_be_bytes(*kind);
        match (encoding, body) {
            (STREAM_OFFER, payload) if payload.len() == 36 => return Some((encoding, payload)),
            (MEDIA_CONTROL, [hi, lo, payload @ ..])
                if usize::from(u16::from_be_bytes([*hi, *lo])) == payload.len() =>
            {
                return Some((encoding, payload));
            }
            _ => {}
        }
    }
    for offset in [14, 16] {
        if let Some([a, b, hi, lo, payload @ ..]) = record.get(offset..) {
            let encoding = i32::from(u16::from_be_bytes([*a, *b]));
            if matches!(encoding, 1104 | DISPLAY_INFO_2 | 1107 | 1109 | 1110) {
                let length = usize::from(u16::from_be_bytes([*hi, *lo]));
                if length == payload.len() || length == payload.len() + 2 {
                    return Some((encoding, payload));
                }
            }
        }
    }
    None
}

async fn read_bytes<const N: usize>(stream: &mut AppleStream) -> Result<[u8; N], VncClientError> {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn read_payload(
    stream: &mut AppleStream,
    len: usize,
    limit: usize,
) -> Result<Vec<u8>, VncClientError> {
    check_payload_len(len, limit)?;
    let mut payload = vec![0; len];
    stream.read_exact(&mut payload).await?;
    Ok(payload)
}

async fn discard(
    stream: &mut AppleStream,
    mut len: usize,
    limit: usize,
) -> Result<(), VncClientError> {
    check_payload_len(len, limit)?;
    let mut chunk = [0; 4096];
    while len != 0 {
        let count = len.min(chunk.len());
        stream.read_exact(&mut chunk[..count]).await?;
        len -= count;
    }
    Ok(())
}

fn check_payload_len(len: usize, limit: usize) -> Result<(), VncClientError> {
    if len > limit {
        return Err(VncClientError::ProtocolError(
            "Apple VNC payload exceeds its size limit".into(),
        ));
    }
    Ok(())
}

fn validate_framebuffer_size(width: u16, height: u16) -> Result<(), VncClientError> {
    if u32::from(width) * u32::from(height) > 32 * 1024 * 1024 {
        return Err(VncClientError::ProtocolError(
            "Apple framebuffer exceeds its size limit".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;

    use aes::Aes128;
    use aes::cipher::{BlockCipherDecrypt, KeyInit};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    use super::*;

    async fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (tcp, server)
    }

    #[tokio::test]
    async fn forwards_pcm_and_keeps_receiving_video_after_audio_closes() {
        let (tcp, mut server) = loopback_pair().await;
        let (event_tx, event_rx) = channel();
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel(1);
        let (audio_tx, audio_rx) = tokio::sync::mpsc::channel(1);
        let (video_tx, events) = tokio::sync::mpsc::channel(1);
        let (media, _) = MediaSession::start(MediaConfig {
            peer_ip: server.local_addr().unwrap().ip(),
            width: 1,
            height: 1,
        })
        .unwrap();
        let cfg = VncClientConfig::default();
        let mut session = Session {
            stream: AppleStream::new(tcp),
            cfg: &cfg,
            event_tx: &event_tx,
            capabilities: parse_server_init_name(b"Desktop"),
            fb: bgra_framebuffer(1, 1),
            decoder: RectDecoder::new(),
            scroll_acc: AppleScrollAccumulator::default(),
            auth_key: None,
            input_cipher: None,
            encryption_ack_sent: false,
            media: Some(Media {
                session: media,
                events,
                audio_rx: Some(audio_rx),
                first_frame_deadline: Some(Instant::now() + FIRST_MEDIA_FRAME_TIMEOUT),
                configured: false,
                failure: None,
            }),
            updates: FrameUpdates::Full,
            selected_display: None,
            curtain_available: false,
        };
        let mut run = Box::pin(session.run_loop(&mut cmd_rx));
        let mut request = [0; 10];
        tokio::select! {
            _ = &mut run => panic!("session ended before the first update request"),
            result = timeout(Duration::from_secs(5), server.read_exact(&mut request)) => {
                assert_eq!(result.unwrap().unwrap(), request.len());
            }
        }
        audio_tx
            .try_send(AudioPcmFrame {
                sample_rate: 48_000,
                channels: 2,
                pcm_s16le: vec![0x34, 0x12, 0xff, 0xff],
            })
            .unwrap();
        drop(audio_tx);
        tokio::select! {
            biased;
            _ = &mut run => panic!("session ended when audio closed"),
            () = std::future::ready(()) => {}
        }
        let VncClientEvent::AudioData {
            sample_rate,
            channels,
            data,
        } = event_rx.try_recv().unwrap()
        else {
            panic!("expected signed little-endian PCM");
        };
        assert_eq!(
            (sample_rate, channels, data.as_slice()),
            (48_000, 2, &[0x34, 0x12, 0xff, 0xff][..])
        );
        let rect = VncRect::new(0, 0, 1, 1);
        video_tx
            .try_send(MediaEvent::Frame {
                rect,
                bgra: vec![1, 2, 3, 255],
            })
            .unwrap();
        tokio::select! {
            biased;
            _ = &mut run => panic!("session ended before the video frame"),
            () = std::future::ready(()) => {}
        }
        assert!(matches!(
            event_rx.try_recv().unwrap(),
            VncClientEvent::Connected
        ));
        assert!(matches!(
            event_rx.try_recv().unwrap(),
            VncClientEvent::FrameUpdate { rect: received, data } if received == rect && data == [1, 2, 3, 255]
        ));
        cmd_tx.try_send(VncClientCommand::Disconnect).unwrap();
        assert!(matches!(
            timeout(Duration::from_secs(5), &mut run)
                .await
                .unwrap()
                .unwrap(),
            AppleSessionExit::Closed
        ));
        drop(run);
        assert!(session.media.unwrap().audio_rx.is_none());
    }

    #[tokio::test]
    async fn encrypted_pointer_translates_rfb_middle_and_right_buttons_once() {
        let (tcp, mut server) = loopback_pair().await;
        let (event_tx, _) = channel();
        let cfg = VncClientConfig::default();
        let mut capabilities = parse_server_init_name(b"Desktop");
        capabilities.bitmap[usize::from(ENCRYPTED_INPUT >> 3)] = 0x80 >> (ENCRYPTED_INPUT & 7);
        let key = [42; 16];
        let mut session = Session {
            stream: AppleStream::new(tcp),
            cfg: &cfg,
            event_tx: &event_tx,
            capabilities,
            fb: bgra_framebuffer(2, 3),
            decoder: RectDecoder::new(),
            scroll_acc: AppleScrollAccumulator::default(),
            input_cipher: Some(AppleInputCipher::new(Zeroizing::new(key))),
            auth_key: None,
            encryption_ack_sent: false,
            media: None,
            updates: FrameUpdates::Full,
            selected_display: None,
            curtain_available: false,
        };
        let aes = Aes128::new((&key).into());
        for (rfb, apple) in [(0x02, 0x04), (0x04, 0x02)] {
            session
                .handle_command(VncClientCommand::PointerEvent {
                    x: 1,
                    y: 2,
                    buttons: rfb,
                })
                .await
                .unwrap();
            let mut wire = [0; 18];
            timeout(Duration::from_secs(5), server.read_exact(&mut wire))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&wire[..2], &[ENCRYPTED_INPUT, 0]);
            let mut block: [u8; 16] = wire[2..].try_into().unwrap();
            aes.decrypt_block((&mut block).into());
            assert_eq!(&block[10..], &[0xff, apple, 0, 1, 0, 2]);
        }
    }

    #[tokio::test]
    async fn standard_session_preserves_framing_with_clipboard_disabled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let (event_tx, event_rx) = channel();
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel(1);
        let cfg = VncClientConfig::default().with_clipboard_enabled(false);

        let script = async {
            let mut banner = [0; 12];
            server.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, APPLE_RFB_BANNER);
            server.write_all(&[1, 1]).await.unwrap();
            assert_eq!(server.read_u8().await.unwrap(), 1);
            server.write_all(&[0; 4]).await.unwrap();
            assert_eq!(server.read_u8().await.unwrap(), 0x81);

            let mut init = vec![0, 1, 0, 1];
            init.extend([0; 16]);
            init.extend(7u32.to_be_bytes());
            init.extend(b"Desktop");
            server.write_all(&init).await.unwrap();
            let mut pixel_format = [0; 20];
            server.read_exact(&mut pixel_format).await.unwrap();
            assert_eq!(&pixel_format[..8], &[0, 0, 0, 0, 32, 24, 0, 1]);
            assert_eq!(server.read_u16().await.unwrap(), 0x0200);
            let count = server.read_u16().await.unwrap();
            let mut encodings = Vec::new();
            for _ in 0..count {
                encodings.push(server.read_i32().await.unwrap());
            }
            assert!(encodings.contains(&1011));
            assert!(!encodings.contains(&1010));
            assert!(!encodings.contains(&-1_063_131_698));
            let mut request = [0; 10];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [3, 0, 0, 0, 0, 0, 0, 1, 0, 1]);

            server
                .write_all(&[3, 0, 0, 0, 0xff, 0xff, 0xff, 0xfc, 16, 0, 0, 1, 2])
                .await
                .unwrap();
            server
                .write_all(&[
                    0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 13, 42, 81, 0,
                ])
                .await
                .unwrap();
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [3, 1, 0, 0, 0, 0, 0, 1, 0, 1]);
            cmd_tx.send(VncClientCommand::Disconnect).await.unwrap();
        };

        let (exit, ()) = Box::pin(timeout(Duration::from_secs(5), async {
            tokio::join!(run(tcp, &cfg, &event_tx, &mut cmd_rx, false), script)
        }))
        .await
        .unwrap();
        assert!(matches!(exit.unwrap(), AppleSessionExit::Closed));
        assert!(matches!(
            event_rx.try_recv().unwrap(),
            VncClientEvent::Connected
        ));
        assert!(matches!(
            event_rx.try_recv().unwrap(),
            VncClientEvent::ResolutionChanged {
                width: 1,
                height: 1
            }
        ));
        assert!(matches!(event_rx.try_recv().unwrap(), VncClientEvent::Bell));
        let VncClientEvent::FrameUpdate { rect, data } = event_rx.try_recv().unwrap() else {
            panic!("expected decoded framebuffer");
        };
        assert_eq!(rect, VncRect::new(0, 0, 1, 1));
        assert_eq!(data, [13, 42, 81, 255]);
        assert!(event_rx.try_recv().is_err());
    }
}
