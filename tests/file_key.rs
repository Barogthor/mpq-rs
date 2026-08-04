//! Arithmetic tests for the per-file encryption key.
//!
//! `calculate_file_key` derives the key from the plain file name and, for
//! entries flagged `MPQ_FILE_ADJUST_KEY`, folds in the block's offset and
//! size. The fold is an addition that really does cross `u32::MAX` on shipped
//! Blizzard archives, so it has to wrap the way StormLib's does; a plain `+`
//! panicked in every debug build and silently wrapped in release.
//!
//! The witness below is arithmetic, not archivistic: no fixture is needed, and
//! none of the crate's own maps exhibits the overflow anyway.

use mpq_rs::core::consts::MPQ_HASH_FILE_KEY;
use mpq_rs::core::util::{calculate_file_key, hash_string};

/// The name and offset of `Sound\Ambient\DoodadEffects\BlueFireBurstLoop.wav`
/// in `War3x.mpq`, the one entry of the audit corpus whose adjusted key
/// overflows.
const PLAIN_NAME: &str = "BlueFireBurstLoop.wav";
const FULL_NAME: &str = r"Sound\Ambient\DoodadEffects\BlueFireBurstLoop.wav";
const NAME_HASH: u32 = 0xF765_A9F9;
const FILE_POS: u32 = 0x09AA_2598;
/// `0xF765A9F9 + 0x09AA2598 = 0x1_010F_CF91`, which keeps its low 32 bits.
const WRAPPED_SUM: u32 = 0x010F_CF91;

#[test]
fn the_witness_still_overflows() {
    assert_eq!(
        hash_string(PLAIN_NAME.as_bytes(), MPQ_HASH_FILE_KEY),
        NAME_HASH,
        "the plain-name hash moved; the witness below no longer describes it"
    );
    assert!(
        NAME_HASH.checked_add(FILE_POS).is_none(),
        "this witness no longer overflows, so it proves nothing"
    );
}

#[test]
fn adjusted_key_wraps_rather_than_overflowing() {
    // Picked so the XOR cannot mask a wrong sum: every nibble of the wrapped
    // value is visible in the expectation.
    const FILE_SIZE: u32 = 0x0001_2345;

    assert_eq!(
        calculate_file_key(FULL_NAME, FILE_POS, FILE_SIZE, true),
        WRAPPED_SUM ^ FILE_SIZE,
    );
}

#[test]
fn unadjusted_key_is_the_plain_name_hash() {
    // The offset and the size must not reach the key at all when the entry is
    // not flagged `MPQ_FILE_ADJUST_KEY`.
    assert_eq!(
        calculate_file_key(FULL_NAME, FILE_POS, 0xDEAD_BEEF, false),
        NAME_HASH,
    );
}
