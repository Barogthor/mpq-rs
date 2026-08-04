//! MPQ IMA ADPCM decoder (mask `0x40` mono, `0x80` stereo).
//!
//! Vendored from `stormlib-rs` 0.0.3 (MIT), which reimplements StormLib's
//! `DecompressADPCM` (`StormLib-master/src/adpcm/adpcm.cpp`). The upstream
//! licence text is reproduced in `LICENSE.stormlib-rs` at the crate root;
//! upstream repository: <https://crates.io/crates/stormlib-rs>.
//!
//! Only the decoding half is vendored: this crate never compresses audio, so
//! the upstream encoder was dropped rather than carried as dead code.
//!
//! This is **not** standard IMA ADPCM. The stream begins with two bytes
//! (`0x00`, `bit_shift`), the initial sample of each channel is written
//! verbatim, one byte encodes one sample (no packed nibbles), and `0x80` /
//! `0x81` are escapes:
//!
//! * `0x80` repeats the predicted sample and decrements the step index;
//! * `0x81` raises the step index by 8 (capped at `0x58`) and yields no
//!   output, skipping to the next channel.
//!
//! Input and output PCM are 16-bit little-endian.

use crate::core::error::MpqError;

const INITIAL_ADPCM_STEP_INDEX: i32 = 0x2C;

const NEXT_STEP_TABLE: [i32; 32] = [
    -1, 0, -1, 4, -1, 2, -1, 6, -1, 1, -1, 5, -1, 3, -1, 7, -1, 1, -1, 5, -1, 3, -1, 7, -1, 2, -1,
    4, -1, 6, -1, 8,
];

const STEP_SIZE_TABLE: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

#[inline]
fn get_next_step_index(step_index: i32, encoded: u8) -> i32 {
    let idx = step_index + NEXT_STEP_TABLE[(encoded & 0x1F) as usize];
    idx.clamp(0, 88)
}

#[inline]
fn update_predicted_sample(predicted: i32, encoded: u8, diff: i32, bitmask: u8) -> i32 {
    if (encoded & bitmask) != 0 {
        let mut v = predicted - diff;
        if v <= -32768 {
            v = -32768;
        }
        v
    } else {
        let mut v = predicted + diff;
        if v >= 32767 {
            v = 32767;
        }
        v
    }
}

#[inline]
fn decode_sample(predicted: i32, encoded: u8, step_size: i32, mut diff: i32) -> i32 {
    if (encoded & 0x01) != 0 {
        diff += step_size;
    }
    if (encoded & 0x02) != 0 {
        diff += step_size >> 1;
    }
    if (encoded & 0x04) != 0 {
        diff += step_size >> 2;
    }
    if (encoded & 0x08) != 0 {
        diff += step_size >> 3;
    }
    if (encoded & 0x10) != 0 {
        diff += step_size >> 4;
    }
    if (encoded & 0x20) != 0 {
        diff += step_size >> 5;
    }
    update_predicted_sample(predicted, encoded, diff, 0x40)
}

#[inline]
fn read_i16_le(input: &[u8], pos: &mut usize) -> Option<i16> {
    if *pos + 2 > input.len() {
        return None;
    }
    let v = i16::from_le_bytes([input[*pos], input[*pos + 1]]);
    *pos += 2;
    Some(v)
}

#[inline]
fn write_i16_le(out: &mut Vec<u8>, v: i16) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Decode one ADPCM stream into 16-bit little-endian PCM.
///
/// `channels` is 1 for mask `0x40` and 2 for mask `0x80`; `expected_out_len` is
/// the sector's uncompressed size. Falling short of it by more than the single
/// trailing byte an odd length leaves unrepresentable is reported as
/// [`MpqError::Corrupted`] rather than returned silently.
///
/// ```text
/// let pcm = decompress_adpcm(stream, 1, 4096)?;
/// ```
pub(crate) fn decompress_adpcm(
    input: &[u8],
    channels: usize,
    expected_out_len: usize,
) -> Result<Vec<u8>, MpqError> {
    if channels == 0 || channels > 2 {
        return Err(MpqError::UnsupportedCompression {
            kind: format!("IMA ADPCM with {channels} channels"),
        });
    }
    if input.len() < 2 {
        return Err(MpqError::Corrupted);
    }

    let mut out = Vec::with_capacity(expected_out_len);
    let mut predicted: [i32; 2] = [0, 0];
    let mut step_idx: [i32; 2] = [INITIAL_ADPCM_STEP_INDEX, INITIAL_ADPCM_STEP_INDEX];

    let mut pos = 0usize;
    // skip first byte (always 0)
    pos += 1;
    let bit_shift = input[pos];
    pos += 1;

    for item in predicted.iter_mut().take(channels) {
        let s = read_i16_le(input, &mut pos).ok_or(MpqError::Corrupted)?;
        *item = s as i32;
        write_i16_le(&mut out, s);
    }

    let mut channel_index = channels - 1;
    while pos < input.len() {
        let encoded = input[pos];
        pos += 1;
        channel_index = (channel_index + 1) % channels;

        if encoded == 0x80 {
            if step_idx[channel_index] != 0 {
                step_idx[channel_index] -= 1;
            }
            write_i16_le(&mut out, predicted[channel_index] as i16);
        } else if encoded == 0x81 {
            step_idx[channel_index] += 8;
            if step_idx[channel_index] > 0x58 {
                step_idx[channel_index] = 0x58;
            }
            // Next pass should continue on the same channel
            channel_index = (channel_index + 1) % channels;
        } else {
            let step_index = step_idx[channel_index];
            let step_size = STEP_SIZE_TABLE[step_index as usize];
            let predicted_new = decode_sample(
                predicted[channel_index],
                encoded,
                step_size,
                step_size >> (bit_shift as i32),
            );
            predicted[channel_index] = predicted_new;
            write_i16_le(&mut out, predicted_new as i16);
            step_idx[channel_index] = get_next_step_index(step_index, encoded);
        }

        if out.len() >= expected_out_len {
            break;
        }
    }

    // A sector's uncompressed length can be ODD, and this loop only ever
    // appends whole 16-bit samples, so it lands one byte short of it. The
    // missing byte is half a sample: the encoder never stored it, and no
    // decoder can recover it from the stream.
    //
    // Measured against StormLib on the six entries of
    // `Maps\Download\Protect the House_ v2.0.w3m` whose last sector is odd
    // (3305, 3649, 2193, 3887, 1785, 3649 bytes): every one of them is
    // byte-identical to its extraction **except that final byte**, which
    // StormLib returns as whatever its output buffer happened to hold -- and
    // on `scout_domination19.wav` that value is `0x00`, matching the zero
    // written here. Padding is therefore the deterministic reading of a byte
    // StormLib itself does not decode.
    //
    // The tolerance is exactly one byte on an odd length. Any larger shortfall
    // is a real decode failure and stays an error. Deviation from the upstream
    // `stormlib-rs`, whose strict equality rejects these sectors outright.
    let short_by = expected_out_len.saturating_sub(out.len());
    if short_by > 1 || (short_by == 1 && expected_out_len % 2 == 0) {
        return Err(MpqError::Corrupted);
    }
    out.resize(expected_out_len, 0);
    Ok(out)
}
