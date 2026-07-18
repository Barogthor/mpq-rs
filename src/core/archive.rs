use std::io::{Read, Seek};

use crate::core::error::*;
use crate::core::seeker::*;
use crate::core::table::*;
use crate::core::util::*;

#[derive(Debug)]
/// Implementation of a MoPaQ archive viewer.
///
/// Refer to top-level documentation to see which features are supported.
///
/// Will work on any reader that implements `Read + Seek`.
pub struct Archive<R: Read + Seek> {
    seeker: Seeker<R>,
    hash_table: FileHashTable,
    block_table: FileBlockTable,
}

impl<R: Read + Seek> Archive<R> {
    /// Try to open an MPQ archive from the specified `reader`.
    ///
    /// Immediately, this will perform the following:
    ///
    /// 1. Locate an MPQ header.
    /// 2. Locate and read the Hash Table.
    /// 3. Locate and read the Block Table.
    ///
    /// If any of these steps fail, the archive is deemed corrupted and
    /// an appropriate error is returned.
    ///
    /// No other operations will be performed.
    pub fn open(reader: R) -> Result<Archive<R>, MpqError> {
        let mut seeker = Seeker::new(reader)?;

        let hash_table = FileHashTable::from_seeker(&mut seeker)?;
        let block_table = FileBlockTable::from_seeker(&mut seeker)?;

        Ok(Archive {
            seeker,
            hash_table,
            block_table,
        })
    }

    /// Read a file's contents.
    ///
    /// Notably, the filename resolution algorithm
    /// is case, and will treat backslashes (`\`) and forward slashes (`/`)
    /// as different characters.
    ///
    /// Does not support single-unit files or uncompressed files.
    pub fn read_file(&mut self, name: &str) -> Result<Vec<u8>, MpqError> {
        // find the hash entry and use it to find the block entry
        let hash_entry = self
            .hash_table
            .find_entry(name)
            .ok_or(MpqError::FileNotFound)?;
        // copy out the block entry so the immutable borrow on `block_table` is
        // released before we take a mutable borrow on `seeker` below
        let block_entry = *self
            .block_table
            .get(hash_entry.block_index as usize)
            .ok_or(MpqError::FileNotFound)?;

        // calculate the file key
        let encryption_key = if block_entry.is_encrypted() {
            Some(calculate_file_key(
                name,
                block_entry.file_pos as u32,
                block_entry.uncompressed_size as u32,
                block_entry.is_key_adjusted(),
            ))
        } else {
            None
        };

        // Stored (uncompressed) and single-unit files carry no sector offset
        // table; their sectors are laid out back-to-back with no header.
        if !block_entry.has_sector_offset_table() {
            return self.read_file_without_offset_table(&block_entry, encryption_key);
        }

        // read the sector offsets
        let sector_offsets = SectorOffsets::from_reader(
            &mut self.seeker,
            &block_entry,
            encryption_key.map(|k| k - 1),
        )?;

        // read out all the sectors
        let sector_range = sector_offsets.all();
        let raw_data = self.seeker.read(
            block_entry.file_pos + u64::from(sector_range.0),
            u64::from(sector_range.1),
        )?;

        let mut result = Vec::with_capacity(block_entry.uncompressed_size as usize);

        let sector_size = self.seeker.info().sector_size;
        let sector_count = sector_offsets.count();
        let first_sector_offset = sector_offsets.one(0).unwrap().0;
        for i in 0..sector_count {
            let sector_offset = sector_offsets.one(i).unwrap();
            let slice_start = (sector_offset.0 - first_sector_offset) as usize;
            let slice_end = slice_start + sector_offset.1 as usize;

            // if this is the last sector, then its size will be less than
            // one archive sector size, so account for that
            let uncompressed_size = if (i + 1) == sector_count {
                let size = block_entry.uncompressed_size % sector_size;

                if size == 0 {
                    sector_size
                } else {
                    size
                }
            } else {
                sector_size
            };

            // decode the block and append it to the final result buffer
            let decoded_sector = decode_mpq_block(
                &raw_data[slice_start..slice_end],
                uncompressed_size,
                encryption_key.map(|k| k + i as u32),
                block_entry.is_imploded(),
            )?;

            result.extend(decoded_sector.iter());
        }

        Ok(result)
    }

    /// Read a file that has no sector offset table.
    ///
    /// Two kinds of files fall in this category:
    /// * **single-unit** files, whose entire contents form one indivisible
    ///   block, and
    /// * **stored** (uncompressed, non-imploded) files, whose payload is the
    ///   raw sectors laid out back-to-back.
    ///
    /// In both cases the on-disk payload is `compressed_size` bytes and, when
    /// the file is encrypted, sector `i` is encrypted with `key + i`.
    fn read_file_without_offset_table(
        &mut self,
        block_entry: &BlockEntry,
        encryption_key: Option<u32>,
    ) -> Result<Vec<u8>, MpqError> {
        let raw = self
            .seeker
            .read(block_entry.file_pos, block_entry.compressed_size)?;

        if block_entry.is_single_unit() {
            // one block, sector index 0 -> key is used unchanged
            let decoded = decode_mpq_block(
                &raw,
                block_entry.uncompressed_size,
                encryption_key,
                block_entry.is_imploded(),
            )?;
            return Ok(decoded.into_owned());
        }

        // Stored multi-sector file: `compressed_size == uncompressed_size`, so
        // each sector's compressed length equals its uncompressed length and
        // `decode_mpq_block` only decrypts (no decompression).
        let sector_size = self.seeker.info().sector_size;
        let mut result = Vec::with_capacity(block_entry.uncompressed_size as usize);
        let mut offset = 0usize;
        let mut remaining = block_entry.uncompressed_size;
        let mut index = 0u32;
        while remaining > 0 {
            let this = remaining.min(sector_size);
            let end = offset + this as usize;
            let decoded = decode_mpq_block(
                &raw[offset..end],
                this,
                encryption_key.map(|k| k + index),
                block_entry.is_imploded(),
            )?;
            result.extend(decoded.iter());

            offset = end;
            remaining -= this;
            index += 1;
        }

        Ok(result)
    }

    /// If the archive contains a `(listfile)`, this will method
    /// parse it and return a `Vec` containing all known filenames.
    pub fn files(&mut self) -> Option<Vec<String>> {
        let listfile = self.read_file("(listfile)").ok()?;

        let mut list = Vec::new();
        let mut line_start = 0;
        for i in 0..listfile.len() {
            let byte = listfile[i];

            if byte == b'\r' || byte == b'\n' {
                if i - line_start > 0 {
                    let line = &listfile[line_start..i];
                    let line = std::str::from_utf8(line);

                    if let Ok(line) = line {
                        list.push(line.to_string());
                    }
                }

                line_start = i + 1;
            }
        }

        Some(list)
    }

    // Returns the start of the archive in the reader, which is the MPQ header,
    // relative to the beginning of the reader.
    pub fn start(&self) -> u64 {
        self.seeker.info().header_offset
    }

    // Returns the end of the archive in the reader, relative to the beginning of the reader.
    pub fn end(&self) -> u64 {
        self.seeker.info().header_offset + self.seeker.info().archive_size
    }

    // Returns the size of the archive as specified in the MPQ header.
    pub fn size(&self) -> u64 {
        self.seeker.info().archive_size
    }

    // Returns a mutable reference to the underlying reader.
    pub fn reader(&mut self) -> &mut R {
        self.seeker.reader()
    }
}
