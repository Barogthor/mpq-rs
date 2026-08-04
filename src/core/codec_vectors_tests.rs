//! Frozen codec vectors, and the refusals of the decode chain.
//!
//! A vector is a pair: `<name>.in` is one raw decrypted sector, method byte
//! included, and `<name>.out` is what that sector must expand to. The expected
//! output was cut from a StormLib extraction of the same entry, never from
//! this crate's own output, so the pair is an oracle and not a snapshot of
//! current behaviour.
//!
//! These tests live inside the crate because the codecs are `pub(crate)`: a
//! file under `tests/` is compiled as a separate crate and could only reach
//! `decode_mpq_block`, which is the *second* of the two things to prove.
//!
//! A missing vector fails the test. It never skips: `tests/pkware_dcl.rs`
//! shows the other model, where an absent fixture prints `skipping: ...` and
//! returns green, which would measure this whole slice at zero.

use std::path::PathBuf;

use crate::core::error::MpqError;
use crate::core::util::decode_mpq_block;
use crate::core::{adpcm, huffman};

/// `(name, method byte, uncompressed length)`.
///
/// The lengths are measured, not assumed: `adpcm_sans_huffman` is the last
/// sector of its file and holds 44 bytes, not a full 4096 one. Across the
/// corpus every `0x40` sector is a last sector, 17 times out of 17.
const VECTORS: &[(&str, u8, usize)] = &[
    ("zlib_temoin", 0x02, 4096),
    ("adpcm_sans_huffman", 0x40, 44),
    ("mono_huffman_adpcm", 0x41, 4096),
    ("stereo_huffman_adpcm", 0x81, 4096),
];

fn vector_path(name: &str, extension: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(format!("{name}.{extension}"))
}

/// Reads one vector and checks its declared shape before anything decodes it.
///
/// Without the method-byte assertion, "this vector covers `0x40`" would be a
/// claim about a file name rather than about its contents.
fn read_vector(name: &str, method: u8, uncompressed_len: usize) -> (Vec<u8>, Vec<u8>) {
    let in_path = vector_path(name, "in");
    let out_path = vector_path(name, "out");
    let raw = std::fs::read(&in_path)
        .unwrap_or_else(|e| panic!("vector {} is missing: {e}", in_path.display()));
    let expected = std::fs::read(&out_path)
        .unwrap_or_else(|e| panic!("vector {} is missing: {e}", out_path.display()));

    assert!(!raw.is_empty(), "vector {name} is empty");
    assert_eq!(
        raw[0], method,
        "vector {name} announces method 0x{:02X}, not the declared 0x{method:02X}",
        raw[0]
    );
    assert_eq!(
        expected.len(),
        uncompressed_len,
        "vector {name} expects {} bytes, the table declares {uncompressed_len}",
        expected.len()
    );
    (raw, expected)
}

fn inflate(payload: &[u8], uncompressed_len: usize) -> Result<Vec<u8>, MpqError> {
    let mut out = vec![0u8; uncompressed_len];
    let mut decompressor = flate2::Decompress::new(true);
    decompressor
        .decompress(payload, &mut out, flate2::FlushDecompress::Finish)
        .map_err(|_| MpqError::Corrupted)?;
    out.resize(decompressor.total_out() as usize, 0);
    Ok(out)
}

/// Gate 2 of the spec: the vendored codecs decode to the byte, called
/// directly, before the chain is involved at all.
#[test]
fn the_four_vectors_decode_through_the_codecs() {
    for &(name, method, uncompressed_len) in VECTORS {
        let (raw, expected) = read_vector(name, method, uncompressed_len);
        let payload = &raw[1..];

        let decoded = match method {
            0x02 => inflate(payload, uncompressed_len),
            0x40 => adpcm::decompress_adpcm(payload, 1, uncompressed_len),
            0x41 => {
                let stream = huffman::decompress_huffman_len(payload, Some(uncompressed_len))
                    .expect("huffman stage");
                adpcm::decompress_adpcm(&stream, 1, uncompressed_len)
            }
            0x81 => {
                let stream = huffman::decompress_huffman_len(payload, Some(uncompressed_len))
                    .expect("huffman stage");
                adpcm::decompress_adpcm(&stream, 2, uncompressed_len)
            }
            other => panic!("no codec wired for method 0x{other:02X}"),
        }
        .unwrap_or_else(|e| panic!("vector {name} failed to decode: {e:?}"));

        assert_eq!(decoded, expected, "vector {name} decoded differently");
    }
}

/// "Every vector passes" is only worth something if the set is complete: the
/// four distinct method bytes have to be present, or the loop above could be
/// green over three of them -- or over none.
#[test]
fn the_vector_table_covers_the_four_method_bytes() {
    let mut methods: Vec<u8> = VECTORS.iter().map(|(_, m, _)| *m).collect();
    methods.sort_unstable();
    assert_eq!(methods, vec![0x02, 0x40, 0x41, 0x81]);
}

/// Gate 3 of the spec: the same four vectors, now through
/// `decode_mpq_block`. `0x41` and `0x81` are the only multi-stage cases, and
/// they are what wakes the `&buf[1..]`-per-stage defect the old chain carried.
#[test]
fn the_four_vectors_decode_through_the_chain() {
    for &(name, method, uncompressed_len) in VECTORS {
        let (raw, expected) = read_vector(name, method, uncompressed_len);
        let decoded = decode_mpq_block(&raw, uncompressed_len as u64, None, false)
            .unwrap_or_else(|e| panic!("vector {name} failed through the chain: {e:?}"));
        assert_eq!(
            decoded.as_ref(),
            expected.as_slice(),
            "vector {name} decoded differently through the chain"
        );
    }
}

/// The one measured divergence from StormLib, pinned so it cannot drift.
///
/// This sector is the last of `war3mapImported\scout_domination06.wav` and its
/// uncompressed length is **odd** (3305). ADPCM emits whole 16-bit samples, so
/// the trailing half-sample was never stored by the encoder and no decoder can
/// recover it. StormLib returns whatever its output buffer held there -- `0x9F`
/// for this entry, `0x00` for `scout_domination19.wav`, whose extraction is
/// byte-identical to ours. We pad deterministically with zero.
///
/// Everything before that byte must match exactly; the assertions below say so
/// on both sides, so a decoder change that shifted any earlier sample would
/// still be caught.
#[test]
fn an_odd_sector_matches_except_the_byte_that_was_never_stored() {
    let (raw, expected) = read_vector("stereo_dernier_secteur_impair", 0x81, 3305);
    assert_eq!(expected.len() % 2, 1, "this vector is meant to be odd-length");

    let decoded = decode_mpq_block(&raw, expected.len() as u64, None, false).expect("odd sector");
    let last = expected.len() - 1;

    assert_eq!(decoded.len(), expected.len());
    assert_eq!(
        &decoded[..last],
        &expected[..last],
        "every byte before the unstorable one must match StormLib"
    );
    assert_eq!(decoded[last], 0x00, "our padding is deterministic");
    assert_eq!(
        expected[last], 0x9F,
        "StormLib's buffer leftover for this entry"
    );
}

/// A compressed sector announcing no method at all. Falling through the chain
/// would hand back the payload as if it were plain data.
#[test]
fn the_chain_refuses_the_empty_mask() {
    let sector = [0x00u8, 1, 2, 3];
    assert!(matches!(
        decode_mpq_block(&sector, 4096, None, false),
        Err(MpqError::Corrupted)
    ));
}

/// `0x12` is StormLib's LZMA marker, not `ZLIB | BZIP2`. Every one of its bits
/// is known, so a check for unknown bits would let it through and then try to
/// inflate an LZMA stream.
#[test]
fn the_chain_refuses_lzma() {
    let sector = [0x12u8, 1, 2, 3];
    match decode_mpq_block(&sector, 4096, None, false) {
        Err(MpqError::UnsupportedCompression { kind }) => assert_eq!(kind, "LZMA"),
        other => panic!("expected an LZMA refusal, got {other:?}"),
    }
}

#[test]
fn the_chain_refuses_sparse() {
    let sector = [0x20u8, 1, 2, 3];
    match decode_mpq_block(&sector, 4096, None, false) {
        Err(MpqError::UnsupportedCompression { kind }) => assert_eq!(kind, "SPARSE"),
        other => panic!("expected a SPARSE refusal, got {other:?}"),
    }
}

/// Never observed in the corpus. Which of the two stages StormLib would run is
/// not something to guess, so the refusal is on both bits being set rather
/// than on the exact value `0xC0`.
#[test]
fn the_chain_refuses_both_adpcm_bits_at_once() {
    for mask in [0xC0u8, 0xC1, 0xC2] {
        let sector = [mask, 1, 2, 3];
        assert!(
            matches!(
                decode_mpq_block(&sector, 4096, None, false),
                Err(MpqError::UnsupportedCompression { .. })
            ),
            "mask 0x{mask:02X} should have been refused"
        );
    }
}

/// Anything outside the known bits, with the offending byte named: a method we
/// have never seen must be loud, not silently passed through.
#[test]
fn the_chain_refuses_unknown_bits() {
    let sector = [0x04u8, 1, 2, 3];
    match decode_mpq_block(&sector, 4096, None, false) {
        Err(MpqError::UnsupportedCompression { kind }) => {
            assert!(kind.contains("0x04"), "the mask is missing from `{kind}`")
        }
        other => panic!("expected an unknown-bit refusal, got {other:?}"),
    }
}

/// A sector that claims to be compressed but carries nothing at all: reading
/// its method byte would index an empty slice.
#[test]
fn the_chain_refuses_an_empty_sector() {
    assert!(matches!(
        decode_mpq_block(&[], 4096, None, false),
        Err(MpqError::Corrupted)
    ));
}
