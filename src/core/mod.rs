/// IMA ADPCM and Huffman are decoding details of `decode_mpq_block`, not part
/// of this crate's surface: they stay internal so the chain in `util` remains
/// the single entry point.
pub(crate) mod adpcm;
pub mod archive;
/// The codec vectors reach `pub(crate)` codecs, so their tests cannot live
/// under `tests/`, which is compiled as a separate crate.
#[cfg(test)]
mod codec_vectors_tests;
pub mod consts;
pub(crate) mod huffman;
pub(crate) mod huffman_tables;
pub mod creator;
pub mod error;
pub mod header;
pub mod seeker;
pub mod table;
pub mod util;
