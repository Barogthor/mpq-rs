//! Round-trip tests covering files that have no sector offset table.
//!
//! Stored (uncompressed) files and single-unit files are laid out without a
//! sector offset table. Reading them as if they had one interprets file bytes
//! as sector offsets, which previously overflowed in debug builds. These tests
//! write such files with `Creator` and read them back through `Archive`.

use std::io::{Cursor, Seek, SeekFrom};

use mpq_rs::{Archive, Creator, FileOptions};

fn roundtrip(files: &[(&str, Vec<u8>, FileOptions)]) {
    let mut cursor = Cursor::new(Vec::new());

    let mut creator = Creator::default();
    for (name, contents, options) in files {
        creator.add_file(name, contents.clone(), *options);
    }
    creator.write(&mut cursor).expect("write archive");

    cursor.seek(SeekFrom::Start(0)).unwrap();
    let mut archive = Archive::open(&mut cursor).expect("open archive");

    for (name, contents, _) in files {
        let read = archive.read_file(name).expect("read file");
        assert_eq!(&read, contents, "contents mismatch for {name}");
    }
}

#[test]
fn stored_uncompressed_plain() {
    roundtrip(&[(
        "war3map.imp",
        b"stored, not compressed, not encrypted".to_vec(),
        FileOptions {
            encrypt: false,
            compress: false,
            adjust_key: false,
        },
    )]);
}

#[test]
fn stored_uncompressed_encrypted() {
    // This mirrors the stub `(listfile)` found in protected WC3 maps:
    // stored + encrypted, which triggered the offset-table overflow.
    roundtrip(&[(
        "test\\encrypted.txt",
        b"stored and encrypted contents".to_vec(),
        FileOptions {
            encrypt: true,
            compress: false,
            adjust_key: false,
        },
    )]);
}

#[test]
fn stored_multi_sector() {
    // Larger than the default 0x10000 sector size so the stored read path has
    // to walk several sectors, each encrypted with `key + sector_index`.
    let contents: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    roundtrip(&[(
        "big.bin",
        contents,
        FileOptions {
            encrypt: true,
            compress: false,
            adjust_key: false,
        },
    )]);
}

#[test]
fn mixed_stored_and_compressed() {
    roundtrip(&[
        (
            "stored.txt",
            b"i am stored".to_vec(),
            FileOptions {
                encrypt: false,
                compress: false,
                adjust_key: false,
            },
        ),
        (
            "compressed.txt",
            b"i am compressed ".repeat(4096),
            FileOptions {
                encrypt: true,
                compress: true,
                adjust_key: false,
            },
        ),
    ]);
}
