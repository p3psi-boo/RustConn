pub(crate) mod adaptive_dct;
pub(crate) mod auth;
pub(crate) mod control;
pub(crate) mod media;
pub(crate) mod record;
pub(crate) mod rect;
pub(crate) mod session;
pub(crate) mod srp;

pub(crate) use session::run;

pub(crate) const APPLE_RFB_BANNER: &[u8; 12] = b"RFB 003.889\n";

pub(crate) enum AppleSessionExit {
    Closed,
    RetryStandard,
}
