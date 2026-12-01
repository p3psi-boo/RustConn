use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{FromSample, SizedSample, Stream, StreamConfig};
#[cfg(feature = "rdp-audio")]
use rustconn_core::rdp_client::AudioFormatInfo;
use thiserror::Error;

/// Error type for audio operations
#[derive(Debug, Error)]
pub enum AudioError {
    /// No audio output device available
    #[error("No audio output device available")]
    NoDevice,

    /// No audio input (microphone) device available
    #[cfg(feature = "rdp-audio")]
    #[error("No audio input device available")]
    NoInputDevice,

    /// Unsupported audio format
    #[error("Unsupported audio format: {0}")]
    UnsupportedFormat(String),

    /// Stream creation failed
    #[error("Failed to create audio stream: {0}")]
    StreamCreation(String),

    /// Playback error
    #[error("Audio playback error: {0}")]
    Playback(String),
}

/// Cuts captured audio into the fixed-size 16-bit PCM packets that MS-RDPEAI
/// Data PDUs carry, and hands each one to `send`.
#[cfg(feature = "rdp-audio")]
struct PacketBuilder {
    pending: Vec<u8>,
    packet_size: usize,
    send: Box<dyn FnMut(Vec<u8>) + Send>,
}

#[cfg(feature = "rdp-audio")]
impl PacketBuilder {
    fn new(packet_size: usize, send: Box<dyn FnMut(Vec<u8>) + Send>) -> Self {
        // A zero size would never complete a packet; one sample is the floor.
        let packet_size = packet_size.max(2);
        Self {
            pending: Vec::with_capacity(packet_size * 2),
            packet_size,
            send,
        }
    }

    fn push_i16(&mut self, samples: impl IntoIterator<Item = i16>) {
        for sample in samples {
            self.pending.extend_from_slice(&sample.to_le_bytes());
        }
        while self.pending.len() >= self.packet_size {
            let rest = self.pending.split_off(self.packet_size);
            let packet = std::mem::replace(&mut self.pending, rest);
            (self.send)(packet);
        }
    }
}

/// Converts an `f32` sample in `[-1.0, 1.0]` to 16-bit PCM.
#[cfg(feature = "rdp-audio")]
fn f32_to_i16(sample: f32) -> i16 {
    (sample.clamp(-1.0, 1.0) * f32::from(i16::MAX)) as i16
}

/// Captures the default microphone for the RDP `AUDIO_INPUT` channel.
///
/// The device is asked for the server's channel count and sample rate
/// directly — PipeWire and PulseAudio convert — as 16-bit samples, or as
/// `f32` converted here when the device offers only that. Capture stops when
/// this is dropped.
#[cfg(feature = "rdp-audio")]
pub struct RdpMicrophone {
    _stream: Stream,
}

#[cfg(feature = "rdp-audio")]
impl RdpMicrophone {
    /// Starts capturing, handing `send` packets of exactly `packet_size` bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no input device or it cannot capture in
    /// the requested format.
    pub fn start(
        channels: u16,
        sample_rate: u32,
        packet_size: usize,
        send: impl FnMut(Vec<u8>) + Send + 'static,
    ) -> Result<Self, AudioError> {
        let host = cpal::default_host();
        let device = host
            .default_input_device()
            .ok_or(AudioError::NoInputDevice)?;
        let config = StreamConfig {
            channels,
            sample_rate,
            buffer_size: cpal::BufferSize::Default,
        };
        let packets = Arc::new(Mutex::new(PacketBuilder::new(packet_size, Box::new(send))));

        let i16_packets = Arc::clone(&packets);
        let stream = device
            .build_input_stream(
                config,
                move |data: &[i16], _: &cpal::InputCallbackInfo| {
                    if let Ok(mut packets) = i16_packets.lock() {
                        packets.push_i16(data.iter().copied());
                    }
                },
                |err| tracing::error!("[Audio] Microphone stream error: {}", err),
                None,
            )
            .or_else(|_| {
                device.build_input_stream(
                    config,
                    move |data: &[f32], _: &cpal::InputCallbackInfo| {
                        if let Ok(mut packets) = packets.lock() {
                            packets.push_i16(data.iter().copied().map(f32_to_i16));
                        }
                    },
                    |err| tracing::error!("[Audio] Microphone stream error: {}", err),
                    None,
                )
            })
            .map_err(|e| AudioError::StreamCreation(e.to_string()))?;
        stream
            .play()
            .map_err(|e| AudioError::Playback(e.to_string()))?;

        tracing::debug!(
            channels,
            sample_rate,
            packet_size,
            "[Audio] Microphone capture started"
        );
        Ok(Self { _stream: stream })
    }
}

const MAX_BUFFER_SAMPLES: usize = 48_000 * 2 * 4;
const PCM_BUFFER_MILLIS: usize = 200;

struct AudioBuffer {
    samples: VecDeque<i16>,
    max_size: usize,
}

impl AudioBuffer {
    fn new() -> Self {
        Self {
            samples: VecDeque::new(),
            max_size: MAX_BUFFER_SAMPLES,
        }
    }

    fn push_s16le(&mut self, data: &[u8]) {
        self.push_samples(
            data.as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(i16::from_le_bytes),
        );
    }

    fn push_samples(&mut self, samples: impl ExactSizeIterator<Item = i16>) {
        let skip = samples.len().saturating_sub(self.max_size);
        let keep = samples.len() - skip;
        let overflow = (self.samples.len() + keep).saturating_sub(self.max_size);
        drop(self.samples.drain(..overflow));
        self.samples.extend(samples.skip(skip));
    }

    fn pop_samples(&mut self, count: usize) -> impl ExactSizeIterator<Item = i16> + '_ {
        self.samples.drain(..count.min(self.samples.len()))
    }
}

pub struct PcmAudioPlayer {
    buffer: Arc<Mutex<AudioBuffer>>,
    output: Option<(Stream, StreamConfig)>,
    volume: Arc<AtomicU32>,
}

impl PcmAudioPlayer {
    pub fn new() -> Self {
        Self {
            buffer: Arc::new(Mutex::new(AudioBuffer::new())),
            output: None,
            volume: Arc::new(AtomicU32::new(u32::from(u16::MAX))),
        }
    }

    pub fn configure_pcm(&mut self, sample_rate: u32, channels: u16) -> Result<(), AudioError> {
        let config = StreamConfig {
            channels,
            sample_rate,
            buffer_size: cpal::BufferSize::Default,
        };
        if self
            .output
            .as_ref()
            .is_some_and(|(_, active)| *active == config)
        {
            return Ok(());
        }
        self.stop();
        if sample_rate == 0 || channels == 0 {
            return Err(AudioError::UnsupportedFormat(format!(
                "{sample_rate} Hz, {channels} channels"
            )));
        }

        if let Ok(mut buffer) = self.buffer.lock() {
            let channels = usize::from(channels);
            let frames = (sample_rate as usize).saturating_mul(PCM_BUFFER_MILLIS) / 1000;
            let max_size = frames.max(1).min(MAX_BUFFER_SAMPLES / channels) * channels;
            buffer.max_size = max_size;
            buffer.samples.reserve_exact(max_size);
        }

        self.start_stream(config)
    }

    pub fn write_s16le(&self, pcm_bytes: &[u8]) {
        if self.output.is_some()
            && let Ok(mut buffer) = self.buffer.lock()
        {
            buffer.push_s16le(pcm_bytes);
        }
    }

    pub fn stop(&mut self) {
        if let Some((stream, _)) = self.output.take() {
            drop(stream);
            tracing::debug!("[Audio] Stream stopped");
        }
        if let Ok(mut buffer) = self.buffer.lock() {
            buffer.samples.clear();
        }
    }

    fn start_stream(&mut self, config: StreamConfig) -> Result<(), AudioError> {
        let host = cpal::default_host();
        let device = host.default_output_device().ok_or(AudioError::NoDevice)?;
        let stream = self
            .build_output_stream::<i16>(&device, config)
            .or_else(|_| self.build_output_stream::<f32>(&device, config))
            .or_else(|_| self.build_output_stream::<u16>(&device, config))
            .map_err(|error| AudioError::StreamCreation(error.to_string()))?;
        stream
            .play()
            .map_err(|error| AudioError::Playback(error.to_string()))?;
        self.output = Some((stream, config));
        tracing::debug!("[Audio] Stream started");
        Ok(())
    }

    fn build_output_stream<T: SizedSample + FromSample<i16>>(
        &self,
        device: &cpal::Device,
        config: StreamConfig,
    ) -> Result<Stream, cpal::Error> {
        let buffer = Arc::clone(&self.buffer);
        let volume = Arc::clone(&self.volume);
        device.build_output_stream(
            config,
            move |data: &mut [T], _: &cpal::OutputCallbackInfo| {
                let Ok(mut buffer) = buffer.try_lock() else {
                    data.fill(T::EQUILIBRIUM);
                    return;
                };
                let volume = volume.load(Ordering::Relaxed) as f32 / f32::from(u16::MAX);
                let mut samples = buffer.pop_samples(data.len());
                for sample in data {
                    let scaled = (f32::from(samples.next().unwrap_or(0)) * volume) as i16;
                    *sample = T::from_sample(scaled);
                }
            },
            |error| tracing::error!("[Audio] Stream error: {}", error),
            None,
        )
    }
}

impl Default for PcmAudioPlayer {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PcmAudioPlayer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Audio player for RDP sessions
#[cfg(feature = "rdp-audio")]
pub struct RdpAudioPlayer {
    player: PcmAudioPlayer,
    format: Option<AudioFormatInfo>,
    eight_bit: bool,
}

#[cfg(feature = "rdp-audio")]
impl RdpAudioPlayer {
    /// Creates a new audio player
    #[must_use]
    pub fn new() -> Self {
        Self {
            player: PcmAudioPlayer::new(),
            format: None,
            eight_bit: false,
        }
    }

    /// Configures the audio stream for the given format
    ///
    /// # Errors
    ///
    /// Returns error if audio device is not available or format is unsupported.
    pub fn configure(&mut self, format: AudioFormatInfo) -> Result<(), AudioError> {
        self.stop();

        if !format.is_pcm() {
            return Err(AudioError::UnsupportedFormat(format!(
                "Only PCM format supported, got tag {}",
                format.format_tag
            )));
        }

        tracing::debug!(
            "[Audio] Configuring: {} Hz, {} ch, {} bit",
            format.samples_per_sec,
            format.channels,
            format.bits_per_sample
        );

        match format.bits_per_sample {
            8 | 16 => self.eight_bit = format.bits_per_sample == 8,
            _ => {
                return Err(AudioError::UnsupportedFormat(format!(
                    "Unsupported bits per sample: {}",
                    format.bits_per_sample
                )));
            }
        }

        self.player.start_stream(StreamConfig {
            channels: format.channels,
            sample_rate: format.samples_per_sec,
            buffer_size: cpal::BufferSize::Default,
        })?;
        self.format = Some(format);
        Ok(())
    }

    pub fn queue_data(&self, data: &[u8]) {
        if let Ok(mut buffer) = self.player.buffer.lock() {
            if self.eight_bit {
                buffer.push_samples(data.iter().map(|&byte| (i16::from(byte) - 128) << 8));
            } else {
                buffer.push_s16le(data);
            }
        }
    }

    /// Sets the playback volume
    ///
    /// # Arguments
    ///
    /// * `left` - Left channel volume (0-65535)
    /// * `right` - Right channel volume (0-65535)
    pub fn set_volume(&self, left: u16, right: u16) {
        let avg = u32::midpoint(u32::from(left), u32::from(right));
        self.player.volume.store(avg, Ordering::Relaxed);
        tracing::debug!("[Audio] Volume set to {:.1}%", avg as f32 / 65535.0 * 100.0);
    }

    /// Stops audio playback
    pub fn stop(&mut self) {
        self.player.stop();
        self.format = None;
    }

    /// Returns true if audio is currently playing
    #[must_use]
    pub fn is_playing(&self) -> bool {
        self.player.output.is_some()
    }

    /// Returns the current audio format
    #[must_use]
    pub fn format(&self) -> Option<&AudioFormatInfo> {
        self.format.as_ref()
    }

    /// Returns the buffer fill level (0.0 - 1.0)
    #[must_use]
    pub fn buffer_level(&self) -> f32 {
        if let Ok(buffer) = self.player.buffer.lock() {
            return buffer.samples.len() as f32 / buffer.max_size as f32;
        }
        0.0
    }
}

#[cfg(feature = "rdp-audio")]
impl Default for RdpAudioPlayer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "rdp-audio")]
    #[test]
    fn microphone_packets_are_cut_to_the_requested_size() {
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let sink = std::sync::Arc::clone(&sent);
        let mut packets =
            super::PacketBuilder::new(6, Box::new(move |packet| sink.lock().unwrap().push(packet)));
        // Five samples are ten bytes: one six-byte packet, four bytes pending.
        packets.push_i16([1, -1, 2, -2, 3]);
        assert_eq!(*sent.lock().unwrap(), vec![vec![1, 0, 255, 255, 2, 0]]);
        packets.push_i16([-3]);
        assert_eq!(sent.lock().unwrap().len(), 2);
        assert_eq!(sent.lock().unwrap()[1], vec![254, 255, 3, 0, 253, 255]);
    }

    #[cfg(feature = "rdp-audio")]
    #[test]
    fn f32_samples_are_clamped_to_pcm() {
        assert_eq!(super::f32_to_i16(0.0), 0);
        assert_eq!(super::f32_to_i16(1.0), i16::MAX);
        assert_eq!(super::f32_to_i16(2.0), i16::MAX);
        assert_eq!(super::f32_to_i16(-2.0), -i16::MAX);
    }

    use super::*;

    #[test]
    fn test_audio_buffer_push_pop() {
        let mut buffer = AudioBuffer::new();

        // Push some PCM data (4 samples = 8 bytes)
        let data = [0x00, 0x10, 0x00, 0x20, 0x00, 0x30, 0x00, 0x40];
        buffer.push_s16le(&data);

        assert_eq!(buffer.samples.len(), 4);

        let samples: Vec<_> = buffer.pop_samples(2).collect();
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0], 0x1000); // Little-endian
        assert_eq!(samples[1], 0x2000);

        assert_eq!(buffer.samples.len(), 2);
    }

    #[test]
    fn test_audio_buffer_overflow() {
        let mut buffer = AudioBuffer::new();
        buffer.max_size = 10;

        // Push more than max
        for i in 0..20i16 {
            let bytes = i.to_le_bytes();
            buffer.push_s16le(&bytes);
        }

        // Should be trimmed to max_size
        assert!(buffer.samples.len() <= buffer.max_size);
    }

    #[cfg(feature = "rdp-audio")]
    #[test]
    fn test_audio_player_creation() {
        let player = RdpAudioPlayer::new();
        assert!(!player.is_playing());
        assert!(player.format().is_none());
    }
}
