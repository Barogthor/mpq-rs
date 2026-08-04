use std::borrow::Cow;

use byte_slice_cast::AsMutSliceOf;

use lazy_static::lazy_static;

use crate::core::consts::*;
use crate::core::error::*;
use crate::core::{adpcm, huffman};

lazy_static! {
    static ref CRYPTO_TABLE: [u32; 0x500] = generate_crypto_table();
}

fn generate_crypto_table() -> [u32; 0x500] {
    let mut crypto_table = [0u32; 0x500];
    let mut seed: u32 = 0x0010_0001;

    for i in 0..0x100 {
        for j in 0..5 {
            let index = i + j * 0x100;
            seed = (seed * 125 + 3) % 0x002A_AAAB;
            let t1 = (seed & 0xFFFF) << 0x10;
            seed = (seed * 125 + 3) % 0x002A_AAAB;
            let t2 = seed & 0xFFFF;

            crypto_table[index] = t1 | t2;
        }
    }

    crypto_table
}

fn hash_string_with_table(source: &[u8], hash_type: u32, lookup: &[u8]) -> u32 {
    let mut seed1: u32 = 0x7FED_7FED;
    let mut seed2: u32 = 0xEEEE_EEEE;

    for byte in source {
        let upper = u32::from(lookup[*byte as usize]);

        seed1 = CRYPTO_TABLE[(hash_type + upper) as usize] ^ seed1.overflowing_add(seed2).0;
        seed2 = upper
            .overflowing_add(seed1)
            .0
            .overflowing_add(seed2)
            .0
            .overflowing_add(seed2 << 5)
            .0
            .overflowing_add(3)
            .0;
    }

    seed1
}

pub fn hash_string(source: &[u8], hash_type: u32) -> u32 {
    hash_string_with_table(source, hash_type, &ASCII_UPPER_LOOKUP_SLASH_SENSITIVE)
}

//pub fn hash_string_slash_sensitive(source: &[u8], hash_type: u32) -> u32 {
//    hash_string_with_table(source, hash_type, &ASCII_UPPER_LOOKUP_SLASH_SENSITIVE)
//}

pub fn decrypt_mpq_block(data: &mut [u8], mut key: u32) {
    let iterations = data.len() >> 2;

    let mut key_secondary: u32 = 0xEEEE_EEEE;
    let mut temp: u32;

    // if the buffer is not aligned to u32s we need to truncate it
    // this is ok because the last bytes that don't fit into the
    // aligned slice are not encrypted
    let u32_data = &mut data[..iterations * 4].as_mut_slice_of::<u32>().unwrap();

    for i in 0..iterations {
        key_secondary = key_secondary
            .overflowing_add(CRYPTO_TABLE[(MPQ_HASH_KEY2_MIX + (key & 0xFF)) as usize])
            .0;

        u32_data[i] ^= key.overflowing_add(key_secondary).0;
        temp = u32_data[i];

        key = ((!key << 0x15).overflowing_add(0x1111_1111).0) | (key >> 0x0B);
        key_secondary = temp
            .overflowing_add(key_secondary)
            .0
            .overflowing_add(key_secondary << 5)
            .0
            .overflowing_add(3)
            .0;
    }
}

pub fn encrypt_mpq_block(data: &mut [u8], mut key: u32) {
    let iterations = data.len() >> 2;

    let mut key_secondary: u32 = 0xEEEE_EEEE;
    let mut temp: u32;

    // if the buffer is not aligned to u32s we need to truncate it
    // this is ok because the last bytes that don't fit into the
    // aligned slice are not encrypted
    let u32_data = &mut data[..iterations * 4].as_mut_slice_of::<u32>().unwrap();

    for i in 0..iterations {
        key_secondary = key_secondary
            .overflowing_add(CRYPTO_TABLE[(MPQ_HASH_KEY2_MIX + (key & 0xFF)) as usize])
            .0;

        temp = u32_data[i];
        u32_data[i] ^= key.overflowing_add(key_secondary).0;

        key = ((!key << 0x15).overflowing_add(0x1111_1111).0) | (key >> 0x0B);
        key_secondary = temp
            .overflowing_add(key_secondary)
            .0
            .overflowing_add(key_secondary << 5)
            .0
            .overflowing_add(3)
            .0;
    }
}

pub fn get_plain_name(input: &str) -> &[u8] {
    let bytes = input.as_bytes();
    let mut out = input.as_bytes();

    for i in 0..bytes.len() {
        if bytes[i] == b'\\' || bytes[i] == b'/' {
            out = &bytes[(i + 1)..];
        }
    }

    out
}

pub fn calculate_file_key(
    file_name: &str,
    file_offset: u32,
    file_size: u32,
    adjusted: bool,
) -> u32 {
    let plain_name = get_plain_name(file_name);
    let mut key = hash_string(plain_name, MPQ_HASH_FILE_KEY);

    if adjusted {
        // The sum really does cross `u32::MAX` on shipped archives, so it has
        // to wrap the way StormLib's does: a plain `+` panicked in debug and
        // wrapped silently in release.
        key = key.wrapping_add(file_offset) ^ file_size
    }

    key
}

/// This will try to perform the following two operations:
/// 1) If `encryption_key` is specified, it will decrypt the block using
/// that encryption key.
/// 2) If `input.len()` < `uncompressed_size`, it will try to decompress
/// the block. MPQ supports multiple compression types, and the compression
/// type used for a particular block is specified in the first byte of the block
/// as a set of bitflags.
///
/// Old-style imploded blocks (`MPQ_FILE_IMPLODE`) carry no method byte: the
/// whole block is a raw PKWare DCL stream. `imploded` threads that flag in from
/// the caller so the block is decompressed accordingly.
///
/// Compressed blocks name their methods in a single leading byte, which is a
/// set of bitflags and may name several. That byte is consumed **once**, and
/// the stages it selects are then applied in StormLib's `dcmp_table` order:
///
/// ```text
/// BZIP2, PKWARE, ZLIB, HUFFMAN, ADPCM_STEREO, ADPCM_MONO
/// ```
///
/// Sparse (`0x20`), LZMA (`0x12`), the empty mask and any unknown bit are
/// refused rather than guessed at.
pub fn decode_mpq_block(
    input: &'_ [u8],
    uncompressed_size: u64,
    encryption_key: Option<u32>,
    imploded: bool,
) -> Result<Cow<'_, [u8]>, MpqError> {
    let compressed_size = input.len() as u64;
    let mut buf = Cow::Borrowed(input);

    if let Some(encryption_key) = encryption_key {
        decrypt_mpq_block(buf.to_mut(), encryption_key);
    }

    if compressed_size >= uncompressed_size {
        // The sector did not shrink: it is stored verbatim, method byte
        // included -- there is none.
        return Ok(buf);
    }

    // Imploded blocks have no method byte: the entire block is a raw
    // PKWare DCL stream.
    if imploded {
        return Ok(Cow::Owned(
            explode::explode(&buf).map_err(|_| MpqError::Corrupted)?,
        ));
    }

    // A sector that announces itself as compressed but carries nothing cannot
    // name a method; indexing it would panic.
    if buf.is_empty() {
        return Err(MpqError::Corrupted);
    }

    let compression_type = buf[0];

    // The refusals come first, and each one is explicit: a mask this crate
    // does not implement has to be loud, because the alternative is handing
    // back bytes that are still compressed.
    if compression_type == 0 {
        // Nothing to apply, yet the sector shrank. Falling through would
        // return the payload as if it were plain data.
        return Err(MpqError::Corrupted);
    }
    if compression_type == COMPRESSION_LZMA {
        return Err(MpqError::UnsupportedCompression {
            kind: "LZMA".to_string(),
        });
    }
    if compression_type & COMPRESSION_SPARSE != 0 {
        return Err(MpqError::UnsupportedCompression {
            kind: "SPARSE".to_string(),
        });
    }
    if compression_type & (COMPRESSION_IMA_ADPCM_MONO_MONO | COMPRESSION_IMA_ADPCM_MONO_STEREO)
        == (COMPRESSION_IMA_ADPCM_MONO_MONO | COMPRESSION_IMA_ADPCM_MONO_STEREO)
    {
        // Never observed. Which of the two StormLib would run is not something
        // to guess: the refusal is on both bits being present, not on the
        // exact value 0xC0.
        return Err(MpqError::UnsupportedCompression {
            kind: "IMA ADPCM mono and stereo at once".to_string(),
        });
    }
    if compression_type & !COMPRESSION_KNOWN_BITS != 0 {
        return Err(MpqError::UnsupportedCompression {
            kind: format!("unknown method byte 0x{compression_type:02X}"),
        });
    }

    let mut data: Cow<'_, [u8]> = Cow::Borrowed(&buf[1..]);

    if compression_type & COMPRESSION_BZIP2 != 0 {
        let mut decompressed = vec![0u8; uncompressed_size as usize];
        let mut decompressor = bzip2::Decompress::new(false);
        let status = decompressor.decompress(&data, &mut decompressed);

        if !(status.is_ok() && status.unwrap() == bzip2::Status::Ok) {
            return Err(MpqError::Corrupted);
        }

        decompressed.resize(decompressor.total_out() as usize, 0);
        data = Cow::Owned(decompressed);
    }

    if compression_type & COMPRESSION_PKWARE != 0 {
        data = Cow::Owned(explode::explode(&data).map_err(|_| MpqError::Corrupted)?);
    }

    if compression_type & COMPRESSION_ZLIB != 0 {
        let mut decompressed = vec![0u8; uncompressed_size as usize];
        let mut decompressor = flate2::Decompress::new(true);
        let status = decompressor.decompress(
            &data,
            &mut decompressed,
            flate2::FlushDecompress::Finish,
        );

        if !(status.is_ok() && status.unwrap() != flate2::Status::BufError) {
            return Err(MpqError::Corrupted);
        }

        decompressed.resize(decompressor.total_out() as usize, 0);
        data = Cow::Owned(decompressed);
    }

    if compression_type & COMPRESSION_HUFFMAN != 0 {
        // The Huffman stream does not carry its output length. The sector's
        // uncompressed size is a safe upper bound: what Huffman produces here
        // is the ADPCM stream, which is smaller than the PCM it expands to.
        data = Cow::Owned(huffman::decompress_huffman_len(
            &data,
            Some(uncompressed_size as usize),
        )?);
    }

    // Stereo precedes mono in `dcmp_table`, and the two together were refused
    // above, so at most one of these runs -- always last, which is why it can
    // be held to the exact expected length.
    if compression_type & COMPRESSION_IMA_ADPCM_MONO_STEREO != 0 {
        data = Cow::Owned(adpcm::decompress_adpcm(
            &data,
            2,
            uncompressed_size as usize,
        )?);
    }

    if compression_type & COMPRESSION_IMA_ADPCM_MONO_MONO != 0 {
        data = Cow::Owned(adpcm::decompress_adpcm(
            &data,
            1,
            uncompressed_size as usize,
        )?);
    }

    Ok(Cow::Owned(data.into_owned()))
}

/// This will try to compress the block using zlib compression.
/// If the compression succeeded, the block will be prepended by a single
/// byte indicating which compression method was used.
/// The compression can fail if the compressed buffer turns out to be
/// larger than the uncompressed one, in which case it will simply
/// return the uncompressed buffer.
// TODO: Add support for multiple compression types
pub fn compress_mpq_block(input: &'_ [u8]) -> Cow<'_, [u8]> {
    let mut compressed: Vec<u8> = vec![0u8; input.len() + 1];

    let mut compressor = flate2::Compress::new(flate2::Compression::best(), true);
    compressor
        .compress(input, &mut compressed[1..], flate2::FlushCompress::Finish)
        .expect("compression failed");

    compressed[0] = COMPRESSION_ZLIB;

    if (compressor.total_out() + 1) as usize >= input.len() {
        Cow::Borrowed(input)
    } else {
        compressed.truncate((compressor.total_out() + 1) as usize);
        Cow::Owned(compressed)
    }
}

pub fn sector_count_from_size(size: u64, sector_count: u64) -> u64 {
    if size == 0 {
        1
    } else {
        ((size - 1) / sector_count) + 1
    }
}
