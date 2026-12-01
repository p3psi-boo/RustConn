//! VNC client events and commands

use std::fmt;

use secrecy::SecretString;

/// Rectangle coordinates for VNC operations
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VncRect {
    /// X coordinate
    pub x: u16,
    /// Y coordinate
    pub y: u16,
    /// Width
    pub width: u16,
    /// Height
    pub height: u16,
}

impl VncRect {
    /// Creates a new rectangle
    #[must_use]
    pub const fn new(x: u16, y: u16, width: u16, height: u16) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
}

/// Events emitted by the VNC client to the GUI
#[derive(Debug, Clone)]
pub enum VncClientEvent {
    /// Connection established successfully
    Connected,

    /// Connection closed
    Disconnected,

    /// Resolution changed
    ResolutionChanged {
        /// New width in pixels
        width: u32,
        /// New height in pixels
        height: u32,
    },

    /// Raw framebuffer update (BGRA pixel data)
    FrameUpdate {
        /// Rectangle area being updated
        rect: VncRect,
        /// Pixel data in BGRA format
        data: Vec<u8>,
    },

    /// Interleaved 16-bit signed little-endian PCM.
    AudioData {
        /// Samples per second per channel.
        sample_rate: u32,
        /// Number of interleaved channels.
        channels: u16,
        /// PCM bytes.
        data: Vec<u8>,
    },

    /// Copy rectangle from source to destination
    CopyRect {
        /// Destination rectangle
        dst: VncRect,
        /// Source rectangle to copy from
        src: VncRect,
    },

    /// Cursor shape update
    CursorUpdate {
        /// Cursor hotspot and dimensions
        rect: VncRect,
        /// Cursor pixel data
        data: Vec<u8>,
    },

    /// Server sent bell notification
    Bell,

    /// Server clipboard text
    ClipboardText(String),

    /// Authentication required
    AuthRequired,

    /// Error occurred
    Error(String),
}

/// Phase of a scroll gesture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VncScrollPhase {
    /// No gesture phase, as with a discrete wheel.
    #[default]
    None,
    /// The gesture began.
    Began,
    /// The gesture moved.
    Changed,
    /// The gesture ended.
    Ended,
}

/// Commands sent from GUI to VNC client
#[derive(Clone)]
pub enum VncClientCommand {
    /// Disconnect from server
    Disconnect,

    /// Send keyboard event
    KeyEvent {
        /// X11 keysym code
        keysym: u32,
        /// True if key pressed, false if released
        pressed: bool,
    },

    /// Send pointer/mouse event
    PointerEvent {
        /// X coordinate
        x: u16,
        /// Y coordinate
        y: u16,
        /// Button mask (bit 0 = left, bit 1 = middle, bit 2 = right)
        buttons: u8,
    },

    /// Send clipboard text to server
    ClipboardText(String),

    /// Request full framebuffer refresh
    RefreshScreen,

    /// Provide authentication password
    Authenticate(SecretString),

    /// Scroll by signed deltas at the specified framebuffer position.
    PreciseScroll {
        /// Horizontal framebuffer coordinate.
        x: u16,
        /// Vertical framebuffer coordinate.
        y: u16,
        /// Horizontal scroll delta, positive to the right.
        delta_x: f64,
        /// Vertical scroll delta, positive upward.
        delta_y: f64,
        /// Phase of the scroll gesture.
        phase: VncScrollPhase,
        /// True for surface points, false for discrete wheel steps.
        is_continuous: bool,
    },

    /// Toggle the Apple remote display curtain.
    SetCurtainMode(bool),

    /// Request desktop size change (requires server support for `ExtendedDesktopSize`)
    SetDesktopSize {
        /// Requested width in pixels
        width: u16,
        /// Requested height in pixels
        height: u16,
    },

    /// Send Ctrl+Alt+Del key sequence (for Windows login screens)
    SendCtrlAltDel,

    /// Type text by emulating key presses (for paste functionality)
    TypeText(String),
}

impl fmt::Debug for VncClientCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disconnect => f.write_str("Disconnect"),
            Self::KeyEvent { keysym, pressed } => f
                .debug_struct("KeyEvent")
                .field("keysym", keysym)
                .field("pressed", pressed)
                .finish(),
            Self::PointerEvent { x, y, buttons } => f
                .debug_struct("PointerEvent")
                .field("x", x)
                .field("y", y)
                .field("buttons", buttons)
                .finish(),
            Self::ClipboardText(text) => f.debug_tuple("ClipboardText").field(text).finish(),
            Self::RefreshScreen => f.write_str("RefreshScreen"),
            Self::Authenticate(_) => f.write_str("Authenticate([REDACTED])"),
            Self::PreciseScroll {
                x,
                y,
                delta_x,
                delta_y,
                phase,
                is_continuous,
            } => f
                .debug_struct("PreciseScroll")
                .field("x", x)
                .field("y", y)
                .field("delta_x", delta_x)
                .field("delta_y", delta_y)
                .field("phase", phase)
                .field("is_continuous", is_continuous)
                .finish(),
            Self::SetCurtainMode(enabled) => {
                f.debug_tuple("SetCurtainMode").field(enabled).finish()
            }
            Self::SetDesktopSize { width, height } => f
                .debug_struct("SetDesktopSize")
                .field("width", width)
                .field("height", height)
                .finish(),
            Self::SendCtrlAltDel => f.write_str("SendCtrlAltDel"),
            Self::TypeText(text) => f.debug_tuple("TypeText").field(text).finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vnc_rect() {
        let rect = VncRect::new(10, 20, 100, 200);
        assert_eq!(rect.x, 10);
        assert_eq!(rect.y, 20);
        assert_eq!(rect.width, 100);
        assert_eq!(rect.height, 200);
    }

    #[test]
    fn test_event_variants() {
        let event = VncClientEvent::Connected;
        assert!(matches!(event, VncClientEvent::Connected));

        let event = VncClientEvent::ResolutionChanged {
            width: 1920,
            height: 1080,
        };
        if let VncClientEvent::ResolutionChanged { width, height } = event {
            assert_eq!(width, 1920);
            assert_eq!(height, 1080);
        }
    }

    #[test]
    fn test_command_variants() {
        let cmd = VncClientCommand::KeyEvent {
            keysym: 0x61,
            pressed: true,
        };
        if let VncClientCommand::KeyEvent { keysym, pressed } = cmd {
            assert_eq!(keysym, 0x61);
            assert!(pressed);
        }
        let auth = VncClientCommand::Authenticate(SecretString::from("untellable"));
        assert_eq!(format!("{auth:?}"), "Authenticate([REDACTED])");
    }
}
