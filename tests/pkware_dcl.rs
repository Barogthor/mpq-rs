//! Integration tests for PKWare DCL (implode) decompression.
//!
//! Two distinct code paths are exercised, each with a real Blizzard/community
//! map fixture (copyrighted, so `test-data/maps/` is gitignored and the
//! fixtures are never committed). If a fixture is absent the test skips
//! gracefully so contributors without the maps still pass.
//!
//! * **Hole 1 — `COMPRESSION_PKWARE` method byte (0x08).** In the
//!   multi-compression scheme every sector is prefixed with a method byte; a
//!   `0x08` byte means the remaining payload is a PKWare DCL stream. The
//!   `war3map.wts` string table of `(2)Harrow.w3m` is stored this way.
//! * **Hole 2 — `MPQ_FILE_IMPLODE` flag (0x0100).** Old-style imploded files
//!   carry no method byte: each sector is a raw PKWare DCL stream. The
//!   `war3map.j` script of `Survival 1.384 Beta 6.0.w3x` is a multi-sector
//!   imploded file.

use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use mpq_rs::Archive;

/// Hole 1: a sector whose method byte is `COMPRESSION_PKWARE` (0x08).
#[test]
fn reads_pkware_method_byte_sector() {
    let path = Path::new("test-data/maps/harrow.w3m");
    if !path.exists() {
        eprintln!("skipping: fixture {} is absent", path.display());
        return;
    }

    let file = File::open(path).expect("failed to open harrow.w3m");
    let mut archive =
        Archive::open(BufReader::new(file)).expect("failed to parse harrow.w3m as MPQ archive");

    // war3map.wts is compressed with the PKWare DCL method byte. Before the
    // fix this returned Err(UnsupportedCompression { kind: "PKWare DCL" }).
    let data = archive
        .read_file("war3map.wts")
        .expect("war3map.wts should decompress via PKWare DCL");

    assert!(!data.is_empty(), "decoded war3map.wts must be non-empty");
    // A WTS string table always starts with the ASCII keyword "STRING".
    assert!(
        data.starts_with(b"STRING"),
        "decoded war3map.wts should start with \"STRING\", got {:?}",
        &data[..data.len().min(16)]
    );
}

/// Hole 2: a file carrying the `MPQ_FILE_IMPLODE` flag (raw DCL sectors, no
/// method byte).
#[test]
fn reads_imploded_file() {
    let path = Path::new("test-data/maps/survival_imploded.w3x");
    if !path.exists() {
        eprintln!("skipping: fixture {} is absent", path.display());
        return;
    }

    let file = File::open(path).expect("failed to open survival_imploded.w3x");
    let mut archive = Archive::open(BufReader::new(file))
        .expect("failed to parse survival_imploded.w3x as MPQ archive");

    // war3map.j has the IMPLODE flag set: every sector is a raw DCL stream.
    // Before the fix decode_mpq_block misread the first DCL byte as a method
    // byte and returned the still-compressed bytes, so the result was garbage.
    let data = archive
        .read_file("war3map.j")
        .expect("imploded war3map.j should decompress");

    assert!(!data.is_empty(), "decoded war3map.j must be non-empty");
    // A decompressed JASS script contains readable source; the garbage the
    // pre-fix code produced does not.
    assert!(
        data.windows(8).any(|w| w == b"function"),
        "decoded war3map.j should contain JASS source (the keyword \"function\")"
    );
    assert!(
        data.windows(11).any(|w| w == b"endfunction"),
        "decoded war3map.j should contain the JASS keyword \"endfunction\""
    );
}
