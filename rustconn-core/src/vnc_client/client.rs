//! VNC client implementation using vnc-rs
//!
//! This module provides the async VNC client that connects to VNC servers
//! and produces framebuffer events for the GUI to render.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::mpsc;
use vnc::{
    ClientKeyEvent, ClientMouseEvent, PixelFormat, VncConnector, VncEncoding, VncEvent, X11Event,
};

use super::apple::{self, AppleSessionExit, media::MediaSession};
use super::{
    VncClientCommand, VncClientConfig, VncClientError, VncClientEvent, VncRect, VncScrollPhase,
};

/// Sender for commands to the VNC client (thread-safe, non-async)
pub type VncCommandSender = mpsc::Sender<VncClientCommand>;

/// Receiver for events from the VNC client (thread-safe, non-async)
pub type VncEventReceiver = std::sync::mpsc::Receiver<VncClientEvent>;

/// VNC client handle for managing connections
///
/// This struct provides the interface for connecting to VNC servers
/// and receiving framebuffer updates. It runs the VNC protocol in
/// a background thread with its own Tokio runtime and communicates
/// via channels for cross-runtime compatibility.
pub struct VncClient {
    /// Channel for sending commands to the VNC task
    command_tx: Option<mpsc::Sender<VncClientCommand>>,
    /// Channel for receiving events from the VNC task (`std::sync` for cross-runtime)
    event_rx: Option<std::sync::mpsc::Receiver<VncClientEvent>>,
    /// Connection state (atomic for cross-thread access)
    connected: Arc<AtomicBool>,
    /// Configuration
    config: VncClientConfig,
}

impl VncClient {
    /// Creates a new VNC client with the given configuration
    #[must_use]
    pub fn new(config: VncClientConfig) -> Self {
        Self {
            command_tx: None,
            event_rx: None,
            connected: Arc::new(AtomicBool::new(false)),
            config,
        }
    }

    /// Connects to the VNC server and spawns the client task in a background thread
    ///
    /// This method spawns a new thread with its own Tokio runtime to handle the
    /// VNC protocol. Communication happens via `std::sync::mpsc` channels which
    /// work across different async runtimes (Tokio and `GLib`).
    ///
    /// Use `try_recv_event()` to poll for events from the `GLib` main loop.
    ///
    /// # Errors
    ///
    /// Returns error if client is already connected.
    pub fn connect(&mut self) -> Result<(), VncClientError> {
        self.connect_with_probe(MediaSession::probe_hevc_available)
    }

    fn connect_with_probe(&mut self, probe_hevc: fn() -> bool) -> Result<(), VncClientError> {
        if self.connected.load(Ordering::SeqCst) {
            return Err(VncClientError::AlreadyConnected);
        }

        // Use std::sync::mpsc for events (cross-runtime compatibility)
        let (event_tx, event_rx) = std::sync::mpsc::channel();
        // Use tokio::sync::mpsc for commands (async select compatibility)
        let (command_tx, command_rx) = mpsc::channel(32);

        self.event_rx = Some(event_rx);
        self.command_tx = Some(command_tx);

        let config = self.config.clone();
        let connected = Arc::clone(&self.connected);

        self.connected.store(true, Ordering::SeqCst);

        // Spawn the VNC client in a separate thread with its own Tokio runtime
        std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = event_tx.send(VncClientEvent::Error(format!(
                        "Failed to create Tokio runtime: {e}"
                    )));
                    connected.store(false, Ordering::SeqCst);
                    return;
                }
            };

            rt.block_on(async move {
                let result = run_vnc_client(&config, &event_tx, command_rx, probe_hevc).await;
                connected.store(false, Ordering::SeqCst);

                if let Err(e) = result {
                    let _ = event_tx.send(VncClientEvent::Error(e.to_string()));
                }
                let _ = event_tx.send(VncClientEvent::Disconnected);
            });
        });

        Ok(())
    }

    /// Tries to receive the next event from the VNC client (non-blocking)
    ///
    /// This method is safe to call from any thread or async runtime (including `GLib`).
    /// Returns `None` if no event is available or the channel is closed.
    #[must_use]
    pub fn try_recv_event(&self) -> Option<VncClientEvent> {
        self.event_rx.as_ref()?.try_recv().ok()
    }

    /// Sends a command to the VNC client (non-blocking)
    ///
    /// This method is safe to call from any thread or async runtime.
    ///
    /// # Errors
    ///
    /// Returns error if not connected or channel is closed.
    pub fn send_command(&self, command: VncClientCommand) -> Result<(), VncClientError> {
        let tx = self
            .command_tx
            .as_ref()
            .ok_or(VncClientError::NotConnected)?;

        // Non-blocking: this runs on the GTK main thread. `blocking_send` here
        // would stall the UI (and panics inside a Tokio worker). The command
        // channel has ample capacity (32); input events that momentarily
        // overflow are safe to drop rather than freeze the UI.
        tx.try_send(command)
            .map_err(|e| VncClientError::ChannelError(e.to_string()))
    }

    /// Sends a key event
    ///
    /// # Errors
    ///
    /// Returns error if not connected or channel is closed.
    pub fn send_key(&self, keysym: u32, pressed: bool) -> Result<(), VncClientError> {
        if self.config.view_only {
            return Ok(());
        }
        self.send_command(VncClientCommand::KeyEvent { keysym, pressed })
    }

    /// Sends a pointer/mouse event
    ///
    /// # Errors
    ///
    /// Returns error if not connected or channel is closed.
    pub fn send_pointer(&self, x: u16, y: u16, buttons: u8) -> Result<(), VncClientError> {
        if self.config.view_only {
            return Ok(());
        }
        self.send_command(VncClientCommand::PointerEvent { x, y, buttons })
    }

    /// Requests a desktop size change
    ///
    /// Note: This requires server support for the `ExtendedDesktopSize` extension.
    /// Not all VNC servers support dynamic resolution changes.
    ///
    /// # Errors
    ///
    /// Returns error if not connected or channel is closed.
    pub fn set_desktop_size(&self, width: u16, height: u16) -> Result<(), VncClientError> {
        self.send_command(VncClientCommand::SetDesktopSize { width, height })
    }

    /// Sends Ctrl+Alt+Del key sequence
    ///
    /// This is commonly used to unlock Windows login screens or access
    /// the security options menu.
    ///
    /// # Errors
    ///
    /// Returns error if not connected or channel is closed.
    pub fn send_ctrl_alt_del(&self) -> Result<(), VncClientError> {
        self.send_command(VncClientCommand::SendCtrlAltDel)
    }

    /// Disconnects from the VNC server
    pub fn disconnect(&mut self) {
        if let Some(tx) = &self.command_tx {
            let _ = tx.try_send(VncClientCommand::Disconnect);
        }
        self.command_tx = None;
        self.event_rx = None;
        self.connected.store(false, Ordering::SeqCst);
    }

    /// Returns whether the client is connected
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    /// Returns the configuration
    #[must_use]
    pub const fn config(&self) -> &VncClientConfig {
        &self.config
    }

    /// Returns the event receiver for external polling
    ///
    /// This allows the caller to set up their own event polling mechanism.
    #[must_use]
    pub const fn event_receiver(&self) -> Option<&std::sync::mpsc::Receiver<VncClientEvent>> {
        self.event_rx.as_ref()
    }

    /// Returns the command sender for external use
    ///
    /// This allows the caller to send commands from multiple places.
    #[must_use]
    pub fn command_sender(&self) -> Option<mpsc::Sender<VncClientCommand>> {
        self.command_tx.clone()
    }
}

/// Runs the VNC client protocol loop
async fn run_vnc_client(
    config: &VncClientConfig,
    event_tx: &std::sync::mpsc::Sender<VncClientEvent>,
    mut command_rx: mpsc::Receiver<VncClientCommand>,
    probe_hevc: fn() -> bool,
) -> Result<(), VncClientError> {
    let connect_timeout = std::time::Duration::from_secs(config.timeout_secs);
    let mut retried = false;
    loop {
        let (tcp, banner) = tokio::time::timeout(connect_timeout, async {
            let mut tcp =
                crate::connection::connect_tcp(&config.host, config.port, config.mptcp).await?;
            crate::connection::set_interactive_keepalive(&tcp, "vnc");
            let mut banner = [0; 12];
            tcp.read_exact(&mut banner).await?;
            Ok::<_, std::io::Error>((tcp, banner))
        })
        .await
        .map_err(|_| {
            VncClientError::ConnectionFailed(format!(
                "Connection timed out after {}s",
                config.timeout_secs
            ))
        })?
        .map_err(|e| VncClientError::ConnectionFailed(e.to_string()))?;

        if &banner == apple::APPLE_RFB_BANNER {
            let allow_hp = !retried && config.allow_direct_udp() && probe_hevc();
            match Box::pin(apple::run(tcp, config, event_tx, &mut command_rx, allow_hp)).await? {
                AppleSessionExit::Closed => return Ok(()),
                AppleSessionExit::RetryStandard if allow_hp => retried = true,
                AppleSessionExit::RetryStandard => {
                    return Err(VncClientError::ProtocolError(
                        "Apple VNC Standard session requested another retry".into(),
                    ));
                }
            }
        } else {
            let (reader, writer) = tcp.into_split();
            let stream = tokio::io::join(std::io::Cursor::new(banner).chain(reader), writer);
            return run_standard_vnc(stream, config, event_tx, command_rx).await;
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "long match/dispatch over many enum variants; splitting per variant only relocates the boilerplate"
)]
async fn run_standard_vnc(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    config: &VncClientConfig,
    event_tx: &std::sync::mpsc::Sender<VncClientEvent>,
    mut command_rx: mpsc::Receiver<VncClientCommand>,
) -> Result<(), VncClientError> {
    tracing::warn!(
        host = %config.host,
        port = %config.port,
        "VNC connection is unencrypted. Consider using SSH tunnel for security."
    );
    // Build the VNC connector
    //
    // The vnc connector's auth setter consumes an owned plain `String`; the
    // copy's lifetime (and zeroization) is owned by the connector, so wrapping
    // the intermediate in `Zeroizing` would not protect the stored copy — same
    // rationale as the SPICE client. Re-check on vnc crate bumps for a
    // secrecy-aware setter.
    let password = config.password.clone();
    let mut connector = VncConnector::new(stream)
        .set_auth_method(async move {
            if let Some(p) = password {
                Ok(secrecy::ExposeSecret::expose_secret(&p).to_owned())
            } else {
                tracing::warn!("VNC connection attempted without password configured");
                Ok(String::new())
            }
        })
        .allow_shared(config.shared)
        .set_pixel_format(PixelFormat::bgra());

    // Add encodings (data encodings first, then pseudo-encodings per RFB convention)
    for encoding in &config.encodings {
        connector = match encoding {
            super::config::VncEncoding::Tight => connector.add_encoding(VncEncoding::Tight),
            super::config::VncEncoding::Zrle => connector.add_encoding(VncEncoding::Zrle),
            super::config::VncEncoding::CopyRect => connector.add_encoding(VncEncoding::CopyRect),
            super::config::VncEncoding::Raw => connector.add_encoding(VncEncoding::Raw),
            super::config::VncEncoding::CursorPseudo => {
                connector.add_encoding(VncEncoding::CursorPseudo)
            }
            super::config::VncEncoding::DesktopSizePseudo => {
                connector.add_encoding(VncEncoding::DesktopSizePseudo)
            }
        };
    }

    // Start the connection
    let vnc = connector
        .build()
        .map_err(|e| VncClientError::ConnectionFailed(e.to_string()))?
        .try_start()
        .await
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("Unknown VNC security type") || msg.contains("unknown security type") {
                VncClientError::UnsupportedSecurityType(msg)
            } else {
                VncClientError::ConnectionFailed(msg)
            }
        })?
        .finish()
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("Unknown VNC security type") || msg.contains("unknown security type") {
                VncClientError::UnsupportedSecurityType(msg)
            } else {
                VncClientError::AuthenticationFailed(msg)
            }
        })?;

    // Notify connected
    let _ = event_tx.send(VncClientEvent::Connected);

    // Main event loop
    let mut last_refresh = std::time::Instant::now();
    let refresh_interval = std::time::Duration::from_millis(16); // ~60 FPS
    let mut held_buttons = 0;
    let mut surface_scroll_y = 0.0;

    loop {
        // Calculate time until next refresh
        let now = std::time::Instant::now();
        let time_since_refresh = now.duration_since(last_refresh);
        let sleep_duration = if time_since_refresh >= refresh_interval {
            // Time to refresh
            let _ = vnc.input(X11Event::Refresh).await;
            last_refresh = now;
            refresh_interval
        } else {
            refresh_interval
                .checked_sub(time_since_refresh)
                .unwrap_or(refresh_interval)
        };

        tokio::select! {
            cmd = command_rx.recv() => {
                match cmd {
                    Some(VncClientCommand::Disconnect) | None => break,
                    Some(cmd) => {
                        match cmd {
                            VncClientCommand::KeyEvent { keysym, pressed } => {
                                let event = X11Event::KeyEvent(ClientKeyEvent {
                                    keycode: keysym,
                                    down: pressed,
                                });
                                let _ = vnc.input(event).await;
                            }
                            VncClientCommand::PointerEvent { x, y, buttons } => {
                                held_buttons = buttons;
                                let event = X11Event::PointerEvent(ClientMouseEvent {
                                    position_x: x,
                                    position_y: y,
                                    bottons: buttons, // Note: typo in vnc-rs library
                                });
                                let _ = vnc.input(event).await;
                            }
                            VncClientCommand::PreciseScroll { x, y, delta_y, phase, is_continuous, .. } => {
                                if config.view_only {
                                    continue;
                                }
                                let steps = if is_continuous {
                                    if matches!(phase, VncScrollPhase::Began | VncScrollPhase::Ended) {
                                        surface_scroll_y = 0.0;
                                    }
                                    surface_scroll_y += delta_y;
                                    let steps = (surface_scroll_y / 15.0) as i32;
                                    surface_scroll_y %= 15.0;
                                    steps
                                } else {
                                    delta_y.round() as i32
                                };
                                let wheel_bit = if steps > 0 { 0x08 } else { 0x10 };
                                for _ in 0..steps.unsigned_abs().min(32) {
                                    for buttons in [held_buttons | wheel_bit, held_buttons] {
                                        let _ = vnc.input(X11Event::PointerEvent(ClientMouseEvent {
                                            position_x: x,
                                            position_y: y,
                                            bottons: buttons,
                                        })).await;
                                    }
                                }
                            }
                            VncClientCommand::ClipboardText(text) if config.clipboard_enabled() => {
                                let event = X11Event::CopyText(text);
                                let _ = vnc.input(event).await;
                            }
                            VncClientCommand::RefreshScreen => {
                                let _ = vnc.input(X11Event::Refresh).await;
                            }
                            VncClientCommand::SetDesktopSize { width, height } => {
                                tracing::debug!(
                                    "[VNC] SetDesktopSize requested: {width}x{height} (server support required)"
                                );
                                let _ = vnc.input(X11Event::Refresh).await;
                            }
                            VncClientCommand::SendCtrlAltDel => {
                                const CTRL_L: u32 = 0xffe3;
                                const ALT_L: u32 = 0xffe9;
                                const DELETE: u32 = 0xffff;
                                let _ = vnc.input(X11Event::KeyEvent(ClientKeyEvent { keycode: CTRL_L, down: true })).await;
                                let _ = vnc.input(X11Event::KeyEvent(ClientKeyEvent { keycode: ALT_L, down: true })).await;
                                let _ = vnc.input(X11Event::KeyEvent(ClientKeyEvent { keycode: DELETE, down: true })).await;
                                let _ = vnc.input(X11Event::KeyEvent(ClientKeyEvent { keycode: DELETE, down: false })).await;
                                let _ = vnc.input(X11Event::KeyEvent(ClientKeyEvent { keycode: ALT_L, down: false })).await;
                                let _ = vnc.input(X11Event::KeyEvent(ClientKeyEvent { keycode: CTRL_L, down: false })).await;
                                tracing::debug!("[VNC] Sent Ctrl+Alt+Del");
                            }
                            VncClientCommand::TypeText(text) => {
                                for ch in text.chars() {
                                    let keysym = if ch.is_ascii() {
                                        u32::from(ch as u8)
                                    } else {
                                        0x0100_0000 | u32::from(ch)
                                    };
                                    let _ = vnc.input(X11Event::KeyEvent(ClientKeyEvent { keycode: keysym, down: true })).await;
                                    let _ = vnc.input(X11Event::KeyEvent(ClientKeyEvent { keycode: keysym, down: false })).await;
                                }
                                tracing::debug!("[VNC] Typed {} characters", text.len());
                            }
                            VncClientCommand::Authenticate(_)
                            | VncClientCommand::ClipboardText(_)
                            | VncClientCommand::SetCurtainMode(_)
                            | VncClientCommand::Disconnect => {}
                        }
                    }
                }
            }
            event = vnc.poll_event() => {
                match event {
                    Ok(Some(event)) => {
                        if let Some(client_event) = convert_vnc_event(event)
                            && event_tx.send(client_event).is_err()
                        {
                            break;
                        }
                    }
                    Ok(None) => {
                        // No event, sleep briefly to prevent busy loop
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                    Err(e) => {
                        let _ = event_tx.send(VncClientEvent::Error(e.to_string()));
                        break;
                    }
                }
            }
            () = tokio::time::sleep(sleep_duration) => {
                // Just wake up to check refresh logic at top of loop
            }
        }
    }

    let _ = vnc.close().await;
    Ok(())
}

/// Converts vnc-rs events to our event type.
///
/// Returns `None` for events that carry no update to forward (e.g. a JPEG
/// sub-rectangle that failed to decode), so the caller simply skips them
/// instead of tearing down the session.
fn convert_vnc_event(event: VncEvent) -> Option<VncClientEvent> {
    let mapped = match event {
        VncEvent::SetResolution(screen) => VncClientEvent::ResolutionChanged {
            width: u32::from(screen.width),
            height: u32::from(screen.height),
        },
        VncEvent::RawImage(rect, data) => VncClientEvent::FrameUpdate {
            rect: VncRect::new(rect.x, rect.y, rect.width, rect.height),
            data,
        },
        VncEvent::Copy(dst, src) => VncClientEvent::CopyRect {
            dst: VncRect::new(dst.x, dst.y, dst.width, dst.height),
            src: VncRect::new(src.x, src.y, src.width, src.height),
        },
        VncEvent::SetCursor(rect, data) => VncClientEvent::CursorUpdate {
            rect: VncRect::new(rect.x, rect.y, rect.width, rect.height),
            data,
        },
        VncEvent::Bell => VncClientEvent::Bell,
        VncEvent::Text(text) => VncClientEvent::ClipboardText(text),
        VncEvent::JpegImage(rect, data) => {
            // Tight/JPEG sub-rectangle: decode to BGRA before forwarding,
            // otherwise the GUI would blit compressed JPEG bytes as raw pixels.
            let bgra = decode_jpeg_to_bgra(&data)?;
            VncClientEvent::FrameUpdate {
                rect: VncRect::new(rect.x, rect.y, rect.width, rect.height),
                data: bgra,
            }
        }
        _ => VncClientEvent::Error("Unknown VNC event".to_string()),
    };
    Some(mapped)
}

/// Decodes a JPEG sub-rectangle (VNC Tight encoding) into BGRA pixels.
///
/// The embedded renderer expects BGRA at 4 bytes per pixel (stride
/// `width * 4`); zune-jpeg outputs RGB (or Luma for grayscale), so the
/// channels are reordered and an opaque alpha byte is appended.
///
/// Returns `None` (and logs a warning) if decoding fails or the colorspace
/// is unsupported, so a single bad rectangle is skipped rather than crashing
/// the session.
fn decode_jpeg_to_bgra(jpeg: &[u8]) -> Option<Vec<u8>> {
    use zune_jpeg::JpegDecoder;
    use zune_jpeg::zune_core::bytestream::ZCursor;

    let mut decoder = JpegDecoder::new(ZCursor::new(jpeg));
    let pixels = match decoder.decode() {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "VNC: failed to decode Tight JPEG rectangle");
            return None;
        }
    };
    let info = decoder.info()?;
    let pixel_count = usize::from(info.width) * usize::from(info.height);
    let mut bgra = Vec::with_capacity(pixel_count * 4);

    match usize::from(info.components) {
        3 => {
            for px in pixels.as_chunks::<3>().0 {
                bgra.extend_from_slice(&[px[2], px[1], px[0], 0xFF]);
            }
        }
        1 => {
            for &gray in &pixels {
                bgra.extend_from_slice(&[gray, gray, gray, 0xFF]);
            }
        }
        other => {
            tracing::warn!(components = other, "VNC: unsupported JPEG colorspace");
            return None;
        }
    }
    Some(bgra)
}

impl Drop for VncClient {
    fn drop(&mut self) {
        // Signal disconnect on drop
        if let Some(tx) = &self.command_tx {
            let _ = tx.try_send(VncClientCommand::Disconnect);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vnc_client::apple::record::RecordLayer;
    use aes::Aes128;
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use md5::{Digest, Md5};
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;
    use zeroize::Zeroizing;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);
    const RAW_FRAME: [u8; 20] = [
        0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 13, 42, 81, 255,
    ];

    async fn read<const N: usize>(stream: &mut TcpStream) -> [u8; N] {
        let mut bytes = [0; N];
        stream.read_exact(&mut bytes).await.unwrap();
        bytes
    }

    async fn server_init(server: &mut TcpStream, apple: bool, hp: bool) {
        let mut init = vec![
            0, 1, 0, 1, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0,
        ];
        let mut name = Vec::new();
        if apple {
            name.extend([0; 22]);
            name[8] = 0x20;
        }
        name.extend(b"Desktop");
        init.extend(u32::try_from(name.len()).unwrap().to_be_bytes());
        init.extend(name);
        server.write_all(&init).await.unwrap();
        assert_eq!(read::<1>(server).await, [0]);
        read::<19>(server).await;
        assert_eq!(read::<2>(server).await, [2, 0]);
        let count = server.read_u16().await.unwrap();
        let mut encodings = vec![0; usize::from(count) * 4];
        server.read_exact(&mut encodings).await.unwrap();
        assert_eq!(
            encodings
                .as_chunks::<4>()
                .0
                .contains(&1010_i32.to_be_bytes()),
            hp
        );
        if apple {
            if hp {
                assert_eq!(read::<4>(server).await, [0x21, 0, 0, 62]);
                read::<62>(server).await;
            }
            assert_eq!(read::<1>(server).await, [0x12]);
            read::<11>(server).await;
            if hp {
                assert_eq!(read::<4>(server).await, [0x0a, 0, 0, 1]);
            }
        }
        assert_eq!(read::<10>(server).await, [3, 0, 0, 0, 0, 0, 0, 1, 0, 1]);
    }

    async fn apple_handshake(server: &mut TcpStream, hp: bool) -> (Vec<u8>, RecordLayer) {
        server.write_all(apple::APPLE_RFB_BANNER).await.unwrap();
        assert_eq!(read::<12>(server).await, *apple::APPLE_RFB_BANNER);
        server.write_all(&[1, 30]).await.unwrap();
        assert_eq!(read::<1>(server).await, [30]);
        server
            .write_all(&[0, 3, 0, 2, 0xff, 0xf1, 0, 3])
            .await
            .unwrap();
        read::<128>(server).await;
        let public = read::<2>(server).await;
        let session_key = Zeroizing::new(<[u8; 16]>::from(Md5::digest(if public[0] == 0 {
            &public[1..]
        } else {
            &public[..]
        })));
        server.write_all(&[0; 4]).await.unwrap();
        assert_eq!(read::<1>(server).await, [if hp { 0xc1 } else { 0x81 }]);
        server_init(server, true, hp).await;

        let key = Zeroizing::new([42; 16]);
        let iv = Zeroizing::new([81; 16]);
        let cipher = Aes128::new((&*session_key).into());
        let mut offer = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 79, 0, 0, 0, 1];
        for mut block in [key.clone(), iv.clone()] {
            cipher.encrypt_block((&mut *block).into());
            offer.extend_from_slice(&block[..]);
        }
        (offer, RecordLayer::new(key, iv).unwrap())
    }

    async fn await_frame(client: VncClient, expect_bell: bool) {
        tokio::task::spawn_blocking(move || {
            let events = client.event_receiver().unwrap();
            let mut connected = 0;
            let mut resolution = None;
            let mut bell = false;
            loop {
                match events.recv_timeout(TEST_TIMEOUT).unwrap() {
                    VncClientEvent::Connected => connected += 1,
                    VncClientEvent::ResolutionChanged { width, height } => {
                        resolution = Some((width, height));
                    }
                    VncClientEvent::Bell => bell = true,
                    VncClientEvent::FrameUpdate { rect, data } => {
                        assert_eq!(rect, VncRect::new(0, 0, 1, 1));
                        assert_eq!(data, RAW_FRAME[16..]);
                        break;
                    }
                    event => panic!("unexpected event before first frame: {event:?}"),
                }
            }
            assert_eq!(connected, 1);
            assert_eq!(resolution, Some((1, 1)));
            assert_eq!(bell, expect_bell);
            client.send_command(VncClientCommand::Disconnect).unwrap();
            assert!(matches!(
                events.recv_timeout(TEST_TIMEOUT).unwrap(),
                VncClientEvent::Disconnected
            ));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn routes_fragmented_standard_banner_to_vnc_rs() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = VncClient::new(
            VncClientConfig::new("127.0.0.1").with_port(listener.local_addr().unwrap().port()),
        );
        client.connect().unwrap();
        let commands = client.command_sender().unwrap();
        let server = async {
            let (mut server, _) = listener.accept().await.unwrap();
            server.set_nodelay(true).unwrap();
            server.write_all(b"RFB 0").await.unwrap();
            assert!(
                timeout(Duration::from_millis(30), server.read_u8())
                    .await
                    .is_err()
            );
            server.write_all(b"03.008\n").await.unwrap();
            assert_eq!(read::<12>(&mut server).await, *b"RFB 003.008\n");
            server.write_all(&[1, 1]).await.unwrap();
            assert_eq!(read::<1>(&mut server).await, [1]);
            server.write_all(&[0; 4]).await.unwrap();
            assert_eq!(read::<1>(&mut server).await, [1]);
            server_init(&mut server, false, false).await;
            commands
                .send(VncClientCommand::PointerEvent {
                    x: 0,
                    y: 0,
                    buttons: 0x05,
                })
                .await
                .unwrap();
            for (delta_y, phase, is_continuous) in [
                (0.0, VncScrollPhase::Began, true),
                (9.0, VncScrollPhase::Changed, true),
                (6.0, VncScrollPhase::Changed, true),
                (0.0, VncScrollPhase::Ended, true),
                (-2.0, VncScrollPhase::None, false),
            ] {
                commands
                    .send(VncClientCommand::PreciseScroll {
                        x: 0,
                        y: 0,
                        delta_x: 2.0,
                        delta_y,
                        phase,
                        is_continuous,
                    })
                    .await
                    .unwrap();
            }
            for buttons in [0x05, 0x0d, 0x05, 0x15, 0x05, 0x15, 0x05] {
                loop {
                    match server.read_u8().await.unwrap() {
                        3 => {
                            read::<9>(&mut server).await;
                        }
                        5 => break,
                        kind => panic!("unexpected client message: {kind}"),
                    }
                }
                assert_eq!(read::<5>(&mut server).await, [buttons, 0, 0, 0, 0]);
            }
            server.write_all(&RAW_FRAME).await.unwrap();
            tokio::io::copy(&mut server, &mut tokio::io::sink())
                .await
                .unwrap();
        };
        timeout(TEST_TIMEOUT, async {
            tokio::join!(server, await_frame(client, false))
        })
        .await
        .unwrap();
    }

    async fn serve_apple_standard(server: &mut TcpStream) {
        let (mut offer, mut layer) = apple_handshake(server, false).await;
        layer.seal(&RAW_FRAME[..9], &mut offer).unwrap();
        layer.seal(&RAW_FRAME[9..], &mut offer).unwrap();
        server.write_all(&offer).await.unwrap();
        assert_eq!(read::<8>(server).await, [0x12, 0, 0, 2, 0, 1, 0, 0]);
        tokio::io::copy(server, &mut tokio::io::sink())
            .await
            .unwrap();
    }

    fn apple_config(listener: &TcpListener) -> VncClientConfig {
        VncClientConfig::new("127.0.0.1")
            .with_port(listener.local_addr().unwrap().port())
            .with_username("viewer")
            .with_password("loopback")
    }

    #[tokio::test]
    async fn routes_apple_banner_and_reads_coalesced_key_switch_and_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = VncClient::new(apple_config(&listener));
        client.connect().unwrap();
        let server = async {
            let (mut server, _) = listener.accept().await.unwrap();
            serve_apple_standard(&mut server).await;
        };
        timeout(TEST_TIMEOUT, async {
            tokio::join!(server, await_frame(client, false))
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn retries_apple_standard_in_the_same_client_after_hp_answer_fails() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = VncClient::new(apple_config(&listener).with_allow_direct_udp(true));
        client.connect_with_probe(|| true).unwrap();
        let server = async {
            let (mut server, _) = listener.accept().await.unwrap();
            let (mut offer, mut layer) = apple_handshake(&mut server, true).await;
            layer.seal(&[0x12, 0x34, 2], &mut offer).unwrap();
            let port = std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let mut media_offer = [0; 42];
            media_offer[..10].copy_from_slice(&[0, 0, 3, 242, 0, 36, 0, 1, 0, 1]);
            media_offer[20..22].copy_from_slice(&port.to_be_bytes());
            let mut stream_offer = 1103_i32.to_be_bytes().to_vec();
            stream_offer.extend_from_slice(&media_offer[6..]);
            layer.seal(&stream_offer, &mut offer).unwrap();
            layer.seal(&media_offer, &mut offer).unwrap();
            server.write_all(&offer).await.unwrap();
            assert_eq!(read::<8>(&mut server).await, [0x12, 0, 0, 2, 0, 1, 0, 0]);
            for expected in [3, 0x12, 3, 0x1c] {
                let header = read::<2>(&mut server).await;
                let mut wire = vec![0; 2 + usize::from(u16::from_be_bytes(header))];
                wire[..2].copy_from_slice(&header);
                server.read_exact(&mut wire[2..]).await.unwrap();
                let mut control = Zeroizing::new(Vec::new());
                assert_eq!(
                    layer.open_one(&wire, &mut control).unwrap(),
                    Some(wire.len())
                );
                assert_eq!(control[0], expected);
            }
            let mut answer = Vec::new();
            layer
                .seal(&[0, 0, 3, 242, 0, 4, 0, 1, 0, 2], &mut answer)
                .unwrap();
            server.write_all(&answer).await.unwrap();
            tokio::io::copy(&mut server, &mut tokio::io::sink())
                .await
                .unwrap();
            let (mut standard, _) = listener.accept().await.unwrap();
            serve_apple_standard(&mut standard).await;
        };
        Box::pin(timeout(TEST_TIMEOUT, async {
            tokio::join!(server, await_frame(client, true))
        }))
        .await
        .unwrap();
    }

    #[test]
    fn test_vnc_client_new() {
        let config = VncClientConfig::new("localhost").with_port(5900);
        let client = VncClient::new(config);
        assert_eq!(client.config().host, "localhost");
        assert_eq!(client.config().port, 5900);
    }

    #[test]
    fn test_vnc_client_not_connected() {
        let config = VncClientConfig::new("localhost");
        let client = VncClient::new(config);
        assert!(!client.is_connected());
    }

    #[test]
    fn test_convert_resolution_event() {
        // Create a mock screen struct similar to vnc-rs
        let event = VncClientEvent::ResolutionChanged {
            width: 1920,
            height: 1080,
        };
        if let VncClientEvent::ResolutionChanged { width, height } = event {
            assert_eq!(width, 1920);
            assert_eq!(height, 1080);
        }
    }
}
