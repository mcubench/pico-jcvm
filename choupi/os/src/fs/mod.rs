// The MIT License (MIT)
//
// Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
// THE SOFTWARE.

//! Persistent pseudo-hashmap on top of the Flash interface
//!
//! # High-level overview of the file system
//!
//! The file system can be viewed as a persistent hash map on top of the flash.
//! It acts as much as possible without erasing any sector, as an erase is really slow.
//! In order to do so, it doesn't store a hashmap directly on disk, rather it just stores tag-data
//! blocks, and rebuilds the hashmap in RAM on each boot.
//!
//! When modifying the value of a tag, it just adds a new tag block in some free space, and marks
//! the previous block as invalid so that it is not picked up by loader at the next reset.
//!
//! For performance reasons, the blocks are concatenated one after the other, so that scanning can
//! be linear.
//!
//! ## Atomicity and timeline
//!
//! In order to ensure maximal atomicity, a tag is written while being marked as not-yet-valid, and
//! only once it is completely written, it is marked as now-valid.
//!
//! In order to not risk having invalid blocks made valid by an interrupted erase operation, a
//! CRC-8 is appended to each block, checksumming it (except the validity part of the header, which
//! naturally changes when marking a file as invalid) to ensure the file has not been half-erased.
//!
//! ## Defragmentation
//!
//! However, one issue of such an append-only filesystem is that eventually sectors will get full,
//! even when only changing a single low-size value multiple times: old values are never removed.
//!
//! In order to work around this, a "defragmentation" is performed: it is based on copying all the
//! valid blocks of a sector to another sector, then erasing it, and copying all the blocks back to
//! the previous sector.
//! This way, all blocks marked as invalid are erased, and space is recovered.
//!
//! This means there is a need to always have enough free space to be able to defragment any
//! sector.
//! In order to ensure this, a sector is designated as "defragmentation sector", and is reserved
//! for only holding temporary data during defragmentation.
//!
//! # Block layout
//!
//! ## Header (1 byte)
//!
//! ```none
//! +-+-+---------+-+
//! |A|B|    C    |D|
//! +-+-+---------+-+
//! ```
//!
//! `A`: `1` if the block is not valid yet, `0` otherwise
//!
//! `B`: `0` if the block is no longer valid, `1` otherwise
//!
//! `C`: Length of the tag field (`F`), `11111` being reserved for the case when hte block is not
//!      actually written yet (ie. the full header byte is `0xFF`), and `00000` being reserved for
//!      an erased block (ie. a `0x00`-full block), which then ends at the first non-`0x00` octet.
//!
//! `D`: `1` if the data length field (`E`) is a long field (4 bytes), `0` if `E` is a short field
//!      (1 byte)
//!
//! ## Data length field
//!
//! ```none
//! +---------------+
//! |       E       |
//! +---------------+
//! ```
//!
//! `E`: Length of the data field (`G`). If in short form (ie. `D == 0`), it is stored on one byte.
//!      If in long form (ie. `D == 1`), it is stored on four bytes, most significant byte first.
//!
//! ## Data field
//!
//! ```none
//! +---------------+---------------+
//! |       F       |       G       |
//! +---------------+---------------+
//! ```
//!
//! `F`: Tag field, whose length is given by field `C`
//!
//! `G`: Data field, whose length is given by field `E`
//!
//! ## Checksum
//!
//! ```none
//! +---------------+
//! |       H       |
//! +---------------+
//! ```
//!
//! `H`: Checksum (CRC-8) over the following data:
//! ```none
//! +---+---------+-+---------------+---------------+---------------+
//! | 0 |    C    |D|       E       |       F       |       G       |
//! +---+---------+-+---------------+---------------+---------------+
//! ```
//! The `A` and `B` fields are set to zero before checksumming in order to have the checksum
//! consistent independently of the validity state of the block.

mod tests;

use alloc::vec;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::hash::{Hash, Hasher};
use core::usize;
use flash::IOError as FlashIOError;
use flash::{Flash, FlashBlock, Sector};
use hashset::HashSet;

/// An error that can happen during a filesystem operation
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Error {
    /// There is not enough flash available to both guarantee mutability of the currently set data
    /// and add the requested data
    OutOfFlash,

    /// Trying to read a non-existing tag
    NoSuchTag,

    /// Tag has an invalid length (see [`File`] for more details)
    ///
    /// [`File`]: struct.File.html
    InvalidLengthForTag,

    /// A flash IO error occured during the requested operation
    IO(FlashIOError),
}

impl From<FlashIOError> for Error {
    fn from(e: FlashIOError) -> Error {
        Error::IO(e)
    }
}

/// A file on flash
///
/// File is considered a Borrow of its tag, for set hashing reasons
struct File<'a> {
    /// Tag this file can be referred as ("filename")
    tag: FlashBlock<'a>,

    /// Data contained in the file ("file contents")
    data: FlashBlock<'a>,

    /// Sector number on which the file is
    sector: SectorID,

    /// Total size of the file block
    size: usize,
}

/// Offset in the `sectors` array of a [`FileSystem`] (do not make a mistake between this one and
/// [`flash::SectorID`]!)
///
/// [`FileSystem`]: struct.FileSystem.html
/// [`flash::SectorID`]: ../flash/struct.SectorID.html
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SectorID(pub usize);

/// Persistent pseudo-hashmap on top of the flash
pub struct FileSystem<'a> {
    /// Reference towards the flash
    flash: &'a Flash,

    /// List of sectors to be used by the filesystem
    sectors: &'a [&'a Sector],

    /// Identifier of the sector reserved for defragmenting
    defragsector: SectorID,

    /// Identifier of the sector reserved for applets
    appletsector: SectorID,

    /// Set of the files found
    files: HashSet<File<'a>>,

    /// Pointers to the location of the first bytes to be put for new blocks on each sector
    next_blocks: Vec<usize>,

    /// Size of blocks that are actually useful on each sector
    valid_sizes: Vec<usize>,
}

/// Mask for the `validity` bits in a header block
const VALIDITY_MASK: u8 = 0b11000000;
/// Value for the `validity` bits in a header block when the block is not yet valid
const VALIDITY_NOTYET: u8 = 0b11000000;
/// Value for the `validity` bits in a header block when the block is now valid
const VALIDITY_VALID: u8 = 0b01000000;
/// Value for the `validity` bits in a header block when the block is no longer valid
const VALIDITY_NOLONGER: u8 = 0b00000000;
/// Mask for the `taglen` bits in a header block
const TAGLEN_MASK: u8 = 0b00111110;
/// Shift required for inputting the `taglen` value
const TAGLEN_SHIFT: u8 = 1;
/// Tag length code reserved for records with a one-byte extended tag length.
const TAGLEN_EXTENDED: usize = 30;
/// Largest tag length shared with the Pico filesystem backend.
const MAX_TAG_LENGTH: usize = 128;
/// Mask for the `lenlen` bits in a header block
const LENLEN_MASK: u8 = 0b00000001;
/// Value for the `lenlen` bits in a header block when the `len` field is 4 bytes long
const LENLEN_LONG: u8 = 0b00000001;
/// Value for the `lenlen` bits in a header block when the `len` field is 1 byte long
const LENLEN_SHORT: u8 = 0b00000000;

/// Number of buckets for the hashmap internally used by [`FileSystem`]
///
/// [`FileSystem`]: struct.FileSystem.html
const FS_FILES_BUCKETS: usize = 32;

/// CRC table for CRC-8.
///
/// This table could have been generated using `const fn`'s if these were more powerful.
/// As they are not, it has been generated using the following code (see [this
/// example](https://github.com/mkopa/rust-crc8/blob/master/src/lib.rs) for reference):
/// ```
/// fn init_crc_table() -> [u8; 256] {
///     let polynomial = 0xD5; // MSB representation for CRC-8
///     let msb = 0b10000000;
///     let mut t = msb;
///     let mut tmp;
///     let mut i = 1;
///     let mut idx;
///     let mut table: [u8; 256] = [0; 256];
///     while i < 256 {
///         tmp = if t & msb != 0 { polynomial } else { 0 };
///         t = (t << 1) ^ tmp;
///         for j in 0..i {
///             idx = (i + j) as u8;
///             table[idx as usize] = table[j as usize] ^ t;
///         }
///         i *= 2;
///     }
///     table
/// }
/// fn main() {
///     let table = init_crc_table();
///     println!("{:?}", &table[..]);
/// }
/// ```
const CRC_TABLE: [u8; 256] = [
    0, 213, 127, 170, 254, 43, 129, 84, 41, 252, 86, 131, 215, 2, 168, 125, 82, 135, 45, 248, 172,
    121, 211, 6, 123, 174, 4, 209, 133, 80, 250, 47, 164, 113, 219, 14, 90, 143, 37, 240, 141, 88,
    242, 39, 115, 166, 12, 217, 246, 35, 137, 92, 8, 221, 119, 162, 223, 10, 160, 117, 33, 244, 94,
    139, 157, 72, 226, 55, 99, 182, 28, 201, 180, 97, 203, 30, 74, 159, 53, 224, 207, 26, 176, 101,
    49, 228, 78, 155, 230, 51, 153, 76, 24, 205, 103, 178, 57, 236, 70, 147, 199, 18, 184, 109, 16,
    197, 111, 186, 238, 59, 145, 68, 107, 190, 20, 193, 149, 64, 234, 63, 66, 151, 61, 232, 188,
    105, 195, 22, 239, 58, 144, 69, 17, 196, 110, 187, 198, 19, 185, 108, 56, 237, 71, 146, 189,
    104, 194, 23, 67, 150, 60, 233, 148, 65, 235, 62, 106, 191, 21, 192, 75, 158, 52, 225, 181, 96,
    202, 31, 98, 183, 29, 200, 156, 73, 227, 54, 25, 204, 102, 179, 231, 50, 152, 77, 48, 229, 79,
    154, 206, 27, 177, 100, 114, 167, 13, 216, 140, 89, 243, 38, 91, 142, 36, 241, 165, 112, 218,
    15, 32, 245, 95, 138, 222, 11, 161, 116, 9, 220, 118, 163, 247, 34, 136, 93, 214, 3, 169, 124,
    40, 253, 87, 130, 255, 42, 128, 85, 1, 212, 126, 171, 132, 81, 251, 46, 122, 175, 5, 208, 173,
    120, 210, 7, 83, 134, 44, 249,
];

/// Computes the CRC-8 of the concatenation of `firstbyte` with `bytes`
///
/// The split between `firstbyte` and `bytes` can be useful as the first byte is a header and its
/// value is set to change at some positions without having to change the computed checksum)
fn crc8(firstbyte: u8, bytes: &[u8]) -> u8 {
    let mut crc = CRC_TABLE[firstbyte as usize];
    for b in bytes {
        crc = CRC_TABLE[(crc ^ b) as usize];
    }
    crc
}

/// An error that can occur during the initial parsing phase
#[derive(Debug, PartialEq, Eq)]
enum ParseNoBlock {
    /// An empty block was found (meaning "end of parsing")
    Empty,

    /// A broken block (ie. wrong checksum) has been found
    Broken,

    /// An erased block (ie. overwritten with 0's) has been found
    ///
    /// The parameter is the size of the erased block
    Erased(usize),
}

/// Parses a filesystem block starting at the beginning of the input-provided [`FlashBlock`].
///
/// It returns a tuple `(valid?, tag, data, size consumed)` on success, where `valid?` is true if
/// the returned block is a valid one, `tag` is the tag of the block, `data` is the data of the
/// block, and `size consumed` is the size of the block on flash.
///
/// See [the flash module documentation](index.html) for more details about the parsed block
/// format.
///
/// # Errors
///
/// It will error out if an empty or erased block was found, or if a broken block was found (ie.
/// invalid checksum, fs block extended past the end of `zone`, etc.)
///
/// [`FlashBlock`]: ../flash/struct.FlashBlock.html
#[cfg_attr(feature = "cargo-clippy", allow(needless_pass_by_value))]
fn parse_hdr(zone: FlashBlock) -> Result<(bool, FlashBlock, FlashBlock, usize), ParseNoBlock> {
    let mut i = 0;

    // Parse header
    let hdr = *get!(zone.get(i).ok_or(ParseNoBlock::Broken));
    if hdr == 0xFF {
        return Err(ParseNoBlock::Empty);
    } else if hdr == 0x00 {
        let mut b = hdr;
        while b == 0x00 {
            i += 1;
            if let Some(&h) = zone.get(i) {
                b = h;
            } else {
                break;
            }
        }
        return Err(ParseNoBlock::Erased(i));
    }
    let valid = (hdr & VALIDITY_MASK) == VALIDITY_VALID;
    let encoded_taglen = ((hdr & TAGLEN_MASK) >> TAGLEN_SHIFT) as usize;
    if encoded_taglen == 0 || encoded_taglen == 31 {
        return err!(ParseNoBlock::Broken);
    }
    let lenlen = if (hdr & LENLEN_MASK) == LENLEN_LONG {
        4
    } else {
        1
    };
    i += 1;

    // Parse length of data
    if i + lenlen >= zone.len() {
        return err!(ParseNoBlock::Broken);
    }
    let len = if lenlen == 1 {
        zone[i] as usize
    } else {
        // lenlen == 4
        ((zone[i] as usize) << 24)
            | ((zone[i + 1] as usize) << 16)
            | ((zone[i + 2] as usize) << 8)
            | (zone[i + 3] as usize)
    };
    i += lenlen;

    let taglen = if encoded_taglen == TAGLEN_EXTENDED {
        let extended_length = *get!(zone.get(i).ok_or(ParseNoBlock::Broken)) as usize;
        if extended_length <= TAGLEN_EXTENDED - 1 || extended_length > MAX_TAG_LENGTH {
            return err!(ParseNoBlock::Broken);
        }
        i += 1;
        extended_length
    } else {
        encoded_taglen
    };

    // Check tag, data and checksum lengths
    if i + taglen + len >= zone.len() {
        return err!(ParseNoBlock::Broken);
    }

    // Parse tag and data
    let tag = get!(zone.read(i, taglen).map_err(|_| ParseNoBlock::Broken));
    i += taglen;
    let data = get!(zone.read(i, len).map_err(|_| ParseNoBlock::Broken));
    i += len;

    // Parse and check checksum
    let cksum = *get!(zone.get(i).ok_or(ParseNoBlock::Broken));
    if cksum != crc8(hdr & !VALIDITY_MASK, &zone[1..i]) {
        debug!(
            "excepted: {} | computed: {}",
            cksum,
            crc8(hdr & !VALIDITY_MASK, &zone[1..i])
        );
        return err!(ParseNoBlock::Broken);
    }
    i += 1;

    // And be happy
    Ok((valid, tag, data, i))
}

/// Writes `0x00`'s up to the last non-`0xFF` byte of the sector, starting with `from`
fn erase_invalid_data(f: &Flash, s: &Sector, from: usize) -> Result<(), FlashIOError> {
    // Lock the block in writing immediately, to avoid TOCTOU
    get!(get!(s.with_writer(f, from, s.len() - from, |mut b| {
        let mut end = s.len() - from;
        while end > 0 && b[end - 1] == 0xFF {
            end -= 1;
        }
        b.zero_block(0, end)
    })));
    Ok(())
}

impl<'a> FileSystem<'a> {
    //! Tools to work with `SectorID`'s.
    //!
    //! Only here should `self.sectors`, `self.next_blocks` or `self.valid_sizes` ever be touched.

    /// Returns the sector at the requested SectorID
    ///
    /// # Panics
    ///
    /// Panics if `sid` is not a valid SectorID
    fn sector(&self, SectorID(sid): SectorID) -> &'a Sector {
        self.sectors[sid]
    }
    /// Returns a list of all available SectorID's
    fn sector_ids(&self) -> Vec<SectorID> {
        (0..self.sectors.len()).map(SectorID).collect()
    }
    /// Returns a pair of all (SectorID, Sector) available
    fn sectors_with_ids(&self) -> Vec<(SectorID, &Sector)> {
        self.sectors
            .iter()
            .enumerate()
            .map(|(x, &y)| (SectorID(x), y))
            .collect()
    }
    /// Returns a pointer to the next block for a requested SectorID
    ///
    /// # Panics
    ///
    /// Panics if `sid` is not a valid SectorID
    fn next_block(&self, SectorID(sid): SectorID) -> usize {
        self.next_blocks[sid]
    }
    /// Sets the pointer to the next block for a requested SectorID
    ///
    /// # Panics
    ///
    /// Panics if `sid` is not a valid SectorID
    fn set_next_block(&mut self, SectorID(sid): SectorID) -> &mut usize {
        &mut self.next_blocks[sid]
    }
    /// Returns the valid size for a requested SectorID
    ///
    /// # Panics
    ///
    /// Panics if `sid` is not a valid SectorID
    fn valid_size(&self, SectorID(sid): SectorID) -> usize {
        self.valid_sizes[sid]
    }
    /// Sets the valid size for a requested SectorID
    ///
    /// # Panics
    ///
    /// Panics if `sid` is not a valid SectorID
    fn set_valid_size(&mut self, SectorID(sid): SectorID) -> &mut usize {
        &mut self.valid_sizes[sid]
    }
}

impl<'a> FileSystem<'a> {
    //! Actual implementation of the `FileSystem` functions

    /// Dumps the current state of the filesystem instance onto the serial console
    #[allow(dead_code)]
    #[cfg(debug)]
    pub fn dump(&self) {
        debug!("FileSystem:");

        debug!("  Allocated sectors:");
        for (_id, _sector) in self.sectors_with_ids() {
            debug!("    {:x}:", _id.0);
            debug!("      Physical number: {:x}", _sector.num());
            debug!("      Next block: {:x}", self.next_block(_id));
            debug!("      Valid size: {:x}", self.valid_size(_id));
            if _id == self.defragsector {
                debug!("      This is the defrag sector");
            }
            if _id == self.appletsector {
                debug!("      This is the applet sector");
            }
        }

        debug!("  Files:");
        for _f in self.files.iter() {
            debug!("    {:?}:", &_f.tag);
            debug!("      Value: {:?}", &_f.data);
            debug!("      Sector: {}", _f.sector.0);
            debug!("      On-disk size: {}", _f.size);
        }
    }

    /// Initializes a filesystem with some allocated sector and dedicated defragmentation and
    /// applet sectors.
    ///
    /// This will trigger a parsing of all the allocated sectors.
    ///
    /// See [module-level documentation](index.html) for more details about the parsed format.
    ///
    /// # Panics
    ///
    /// Panics if `defragsector` is not a valid index inside the `sectors` array or if
    /// `appletsector` is not a valid index inside the `sectors` array
    ///
    /// # Errors
    ///
    /// Errors if a flash IO error occurs during the parsing
    pub fn new<'b>(
        flash: &'b Flash,
        sectors: &'b [&'b Sector],
        defragsector: SectorID,
        appletsector: SectorID,
    ) -> Result<FileSystem<'b>, Error> {
        debug!("Initializing fs subsystem");
        let mut files = HashSet::new(FS_FILES_BUCKETS);
        let mut next_block = vec![0; sectors.len()];
        let mut valid_size = vec![0; sectors.len()];
        'nextsector: for (id, &sector) in sectors.iter().enumerate() {
            debug!("  Scanning sector {}", sector.num());
            if SectorID(id) == defragsector {
                debug!("Skipping defrag sector");
                continue;
            }
            while next_block[id] < sector.len() {
                match parse_hdr(get!(
                    sector.read(next_block[id], sector.len() - next_block[id])
                )) {
                    Err(ParseNoBlock::Empty) => {
                        debug!("    Found empty block at {:x}", next_block[id]);
                        break;
                    }
                    Err(ParseNoBlock::Broken) => {
                        debug!("    Found broken block at {:x}, erasing", next_block[id]);
                        get!(erase_invalid_data(flash, sector, next_block[id]));
                        // The recovery routine programs every non-erased byte
                        // in the damaged tail to zero. Flash cannot later
                        // change those zero bits back to one, so this region
                        // is not appendable even though it was excluded from
                        // valid_size. Keep the sector full until defrag copies
                        // its surviving live files into an erased sector.
                        next_block[id] = sector.len();
                        continue 'nextsector;
                    }
                    Err(ParseNoBlock::Erased(size)) => {
                        debug!(
                            "    Found erased block of size {:x} at {:x}",
                            size, next_block[id]
                        );
                        next_block[id] += size;
                    }
                    Ok((true, tag, data, size)) => {
                        debug!("    Found valid block at {:x}", next_block[id]);
                        // If there are multiple valid blocks, this means we
                        // have been interrupted between marking the new block
                        // as valid and marking the previous block as invalid.
                        // In this case, any of the two blocks can be considered
                        // as the right one, given that it's just supposed to be
                        // an atomic operation
                        // So, here we just take whichever comes first in the
                        // order of scanning, and mark the second one as being
                        // invalid
                        if !files.insert(File {
                            tag: tag,
                            data: data,
                            sector: SectorID(id),
                            size: size,
                        }) {
                            // The value was already found, marking this one as
                            // invalid
                            get!(get!(sector.with_writer(
                                flash,
                                next_block[id],
                                1,
                                |mut b| {
                                    let val = b[0] & (VALIDITY_NOLONGER | !VALIDITY_MASK);
                                    b.write(0, val)
                                }
                            )));
                        }
                        next_block[id] += size;
                        valid_size[id] += size;
                    }
                    Ok((false, _, _, size)) => {
                        next_block[id] += size;
                    }
                }
            }
        }

        debug!("Ends of sectors:");
        for (_id, &_e) in next_block.iter().enumerate() {
            debug!("  Sector {:x}: {:x}", _id, _e); // _-prefixed for not(debug) config
        }
        debug!("Initialized fs subsystem");
        let mut res = FileSystem {
            flash: flash,
            sectors: sectors,
            defragsector: defragsector,
            appletsector: appletsector,
            files: files,
            next_blocks: next_block,
            valid_sizes: valid_size,
        };

        res.finish_defragmentation()?;

        Ok(res)
    }

    /// Checks whether a given tag is present on the file system
    pub fn has_tag(&self, tag: &[u8]) -> bool {
        self.files.get(tag).is_some()
    }

    /// Visits active filesystem tags without building a temporary collection.
    ///
    /// Passing an empty prefix visits every active tag. Returning `false` from
    /// the visitor stops iteration and makes this function return `false`.
    /// Tags are borrowed from the filesystem index and must not be retained or
    /// used to mutate the filesystem during the callback.
    // The VM's persistent-root inventory bridge is the next consumer; this
    // storage-layer step deliberately does not expose enumeration to applets.
    #[allow(dead_code)]
    pub fn visit_tags<F>(&self, prefix: &[u8], mut visitor: F) -> bool
    where
        F: FnMut(&[u8]) -> bool,
    {
        for file in self.files.iter() {
            if file.tag.starts_with(prefix) && !visitor(&file.tag) {
                return false;
            }
        }
        true
    }

    /// Returns the next active tag matching `prefix`, resuming from `cursor`.
    ///
    /// The cursor is valid only while the filesystem's active-tag index is not
    /// mutated. On exhaustion it is advanced to the end of the index.
    pub fn next_tag(
        &self,
        prefix: &[u8],
        cursor: &mut (usize, usize),
        output: &mut [u8; 129],
    ) -> bool {
        let mut files = self.files.iter_from(cursor.0, cursor.1);
        while let Some(file) = files.next() {
            if file.tag.starts_with(prefix) {
                let tag_length = file.tag.len();
                if tag_length > 128 {
                    *cursor = files.position();
                    continue;
                }
                output[0] = tag_length as u8;
                output[1..tag_length + 1].copy_from_slice(&file.tag);
                *cursor = files.position();
                return true;
            }
        }
        *cursor = files.position();
        false
    }

    fn is_available(&self, sector: SectorID, size: usize, tag: &[u8]) -> bool {
        // If there is enough space on the sector
        self.next_block(sector) + size <= self.sector(sector).len()
        // And adding the file wouldn't make it go over the defragmentable size
        && {
            let defragsize = self.sector(self.defragsector).len() - 1;
            let next_valid_size =
                self.valid_size(sector)
              + size
              - if let Some(f) = self.files.get(tag) {
                    if f.sector == sector { f.size }
                    else { 0 }
                } else {
                    0
                };
            next_valid_size <= defragsize
        }
    }

    /// Returns an available sector for a given tag and size of the total block
    ///
    /// Tag is required for defragmentability reasons: no sector may exceed in valid size the size
    /// of the defrag sector, and the old tag will be marked as invalid, so knowing the tag to be
    /// written allows to store potentially more data in a sector
    ///
    /// # Errors
    ///
    /// Errors if there is not enough space available on any sector
    fn available_sector(&self, size: usize, tag: &[u8]) -> Result<SectorID, Error> {
        for id in self.sector_ids() {
            // Don't put anything in the defrag or applet sector
            if id == self.defragsector || id == self.appletsector {
                continue;
            }
            // Check there is enough space on the sector
            if self.is_available(id, size, tag) {
                return Ok(id);
            }
        }
        #[cfg(feature = "host")]
        {
            std::eprintln!(
                "CHOUPI:FS_OUT_OF_FLASH request={} tag_len={} defrag_capacity={} sectors={:?}",
                size,
                tag.len(),
                self.sector(self.defragsector).len().saturating_sub(1),
                self.sector_ids()
                    .into_iter()
                    .map(|id| (
                        id.0,
                        self.next_block(id),
                        self.valid_size(id),
                        self.sector(id).len()
                    ))
                    .collect::<Vec<_>>()
            );
        }
        err!(Error::OutOfFlash)
    }

    fn finish_defragmentation(&mut self) -> Result<(), Error> {
        let defragsector = self.defragsector;
        let defragsect = self.sector(defragsector);
        let source_marker = defragsect.read(defragsect.len() - 1, 1)?[0];
        if source_marker == 0xFF {
            return Ok(());
        }
        let marker_phase = defragsect.read(defragsect.len() - 2, 1)?[0];

        // The last byte identifies the source. The reserved byte before it is
        // a monotonic phase marker: F0=stage, E0=copy-back, C0=done. An erased
        // phase with a source ID is a legacy in-progress defrag.
        let (sector_id, new_stage, copyback, legacy, done) = match marker_phase {
            0xF0 => (SectorID(source_marker as usize), true, false, false, false),
            0xE0 => (SectorID(source_marker as usize), false, true, false, false),
            0xC0 => (SectorID(source_marker as usize), false, false, false, true),
            0xFF if source_marker < self.sectors.len() as u8 => {
                (SectorID(source_marker as usize), false, false, true, false)
            }
            _ => return err!(Error::OutOfFlash),
        };
        if sector_id.0 >= self.sectors.len() {
            return err!(Error::OutOfFlash);
        }
        if sector_id == defragsector || sector_id == self.appletsector {
            return err!(Error::OutOfFlash);
        }

        #[cfg(feature = "host")]
        let _profile = crate::arch::emulator::ProfileScope::defragmentation(sector_id.0);

        #[cfg(feature = "host")]
        std::eprintln!(
            "CHOUPI:FS_DEFRAG_START source={} phase={} source_next={} source_valid={} staging_next={} staging_valid={}",
            sector_id.0,
            if new_stage { "stage" } else if legacy { "legacy" } else if done { "done" } else { "copyback" },
            self.next_block(sector_id),
            self.valid_size(sector_id),
            self.next_block(defragsector),
            self.valid_size(defragsector)
        );

        if done {
            self.reset_defragmentation_sector()?;
            #[cfg(feature = "host")]
            std::eprintln!("CHOUPI:FS_DEFRAG_DONE source={}", sector_id.0);
            return Ok(());
        }

        if new_stage {
            // A new-format interrupted stage never invalidates source records,
            // so its partial temporary data can safely be discarded and rebuilt.
            self.reset_defragmentation_sector()?;
            self.set_defragmentation_source(sector_id)?;
            self.set_defragmentation_phase(0xF0)?;
            let source_files: Vec<(FlashBlock<'a>, FlashBlock<'a>)> = self
                .files
                .iter()
                .filter(|file| file.sector == sector_id)
                .map(|file| (file.tag.clone(), file.data.clone()))
                .collect();
            for (tag, data) in source_files {
                self.write_block(&tag, &[&data], defragsector)?;
            }
            self.set_defragmentation_phase(0xE0)?;
        } else if legacy {
            // Reconstruct the append cursor and tag set from legacy staging,
            // then add any still-live source files not already copied there.
            let mut staged = self.scan_defragmentation_sector(true)?;
            let source_files: Vec<(FlashBlock<'a>, FlashBlock<'a>)> = self
                .files
                .iter()
                .filter(|file| file.sector == sector_id)
                .map(|file| (file.tag.clone(), file.data.clone()))
                .collect();
            for (tag, data) in source_files {
                if staged.get(&tag[..]).is_none() {
                    let file = self.write_block(&tag, &[&data], defragsector)?;
                    staged.insert(file);
                }
            }
            drop(staged);
            self.set_defragmentation_phase(0xE0)?;
        } else if !copyback {
            return err!(Error::OutOfFlash);
        }

        self.copy_defragmentation_sector_back(sector_id)
    }

    fn reset_defragmentation_sector(&mut self) -> Result<(), Error> {
        let sector = self.sector(self.defragsector);
        get!(sector.erase(self.flash));
        *self.set_next_block(self.defragsector) = 0;
        *self.set_valid_size(self.defragsector) = 0;
        Ok(())
    }

    fn set_defragmentation_source(&mut self, source: SectorID) -> Result<(), Error> {
        let sector = self.sector(self.defragsector);
        get!(get!(sector.with_writer(
            self.flash,
            sector.len() - 1,
            1,
            |mut byte| -> Result<(), FlashIOError> {
                get!(byte.write(0, source.0 as u8));
                Ok(())
            }
        )));
        Ok(())
    }

    fn set_defragmentation_phase(&mut self, phase: u8) -> Result<(), Error> {
        let sector = self.sector(self.defragsector);
        let phase_offset = sector.len() - 2;
        let current = sector.read(phase_offset, 1)?[0];
        let allowed = match phase {
            0xF0 => current == 0xFF,
            0xE0 => current == 0xF0 || current == 0xFF,
            0xC0 => current == 0xE0,
            _ => false,
        };
        if !allowed {
            return err!(Error::OutOfFlash);
        }
        if phase == 0xE0 && current == 0xFF {
            // A legacy stage used this byte as ordinary staging space. Only
            // convert it when it is still erased and lies beyond all records.
            let next = self.next_block(self.defragsector);
            if next > phase_offset || sector.read(phase_offset, 1)?[0] != 0xFF {
                return err!(Error::OutOfFlash);
            }
        }
        get!(get!(sector.with_writer(
            self.flash,
            phase_offset,
            1,
            |mut byte| -> Result<(), FlashIOError> {
                get!(byte.write(0, phase));
                Ok(())
            }
        )));
        Ok(())
    }

    fn scan_defragmentation_sector(&mut self, legacy: bool) -> Result<HashSet<File<'a>>, Error> {
        let defragsector = self.defragsector;
        let sector = self.sector(defragsector);
        let mut files = HashSet::new(FS_FILES_BUCKETS);
        let mut ptr = 0;
        let limit = sector.len() - if legacy { 1 } else { 2 };
        while ptr < limit {
            match parse_hdr(get!(sector.read(ptr, limit - ptr))) {
                Err(ParseNoBlock::Empty) => break,
                Err(ParseNoBlock::Broken) => return err!(Error::OutOfFlash),
                Err(ParseNoBlock::Erased(size)) => ptr += size,
                Ok((valid, tag, data, size)) => {
                    if valid {
                        files.insert(File {
                            tag,
                            data,
                            sector: defragsector,
                            size,
                        });
                    }
                    ptr += size;
                }
            }
        }
        *self.set_next_block(defragsector) = ptr;
        *self.set_valid_size(defragsector) = files.iter().map(|file| file.size).sum();
        Ok(files)
    }

    fn copy_defragmentation_sector_back(&mut self, sector_id: SectorID) -> Result<(), Error> {
        let defragsector = self.defragsector;
        let defragsect = self.sector(defragsector);

        // The copy-back marker is durable before erasing the source. If power
        // fails at any point after this, boot recovery restarts from the intact
        // staging copy instead of appending to a partial one.
        #[cfg(feature = "host")]
        std::eprintln!(
            "CHOUPI:FS_DEFRAG_COPYBACK source={} staging_next={} staging_valid={}",
            sector_id.0,
            self.next_block(defragsector),
            self.valid_size(defragsector)
        );

        // Remove links into the erased source without touching flash. The
        // staged records remain the authority until copy-back has completed.
        let source_tags: Vec<Vec<u8>> = self
            .files
            .iter()
            .filter(|file| file.sector == sector_id)
            .map(|file| file.tag.to_vec())
            .collect();
        for tag in source_tags {
            self.files.take(&tag[..]);
        }

        get!(self.sector(sector_id).erase(self.flash));
        *self.set_next_block(sector_id) = 0;
        *self.set_valid_size(sector_id) = 0;

        let mut ptr = 0;
        let limit = defragsect.len() - 2;
        while ptr < limit {
            match parse_hdr(get!(defragsect.read(ptr, limit - ptr))) {
                Err(ParseNoBlock::Empty) => break,
                Err(ParseNoBlock::Broken) => return err!(Error::OutOfFlash),
                Err(ParseNoBlock::Erased(size)) => ptr += size,
                Ok((valid, tag, data, size)) => {
                    if valid {
                        let file = self.write_block(&tag, &[&data], sector_id)?;
                        if let Some(old) = self.files.take(&tag[..]) {
                            if old.sector != sector_id {
                                self.erase_file(old)?;
                            }
                        }
                        self.files.insert(file);
                    }
                    ptr += size;
                }
            }
        }

        self.set_defragmentation_phase(0xC0)?;
        self.reset_defragmentation_sector()?;
        #[cfg(feature = "host")]
        std::eprintln!("CHOUPI:FS_DEFRAG_DONE source={}", sector_id.0);
        Ok(())
    }

    /// Defragments a sector by using the defragmentation sector
    ///
    /// # Errors
    ///
    /// Errors if there is a flash IO error during the defragmentation
    fn defragment(&mut self, sector_id: SectorID) -> Result<(), Error> {
        if self.sector(self.defragsector).read(self.sector(self.defragsector).len() - 1, 1)?[0]
            != 0xFF
        {
            self.finish_defragmentation()?;
            if self.sector(self.defragsector).read(self.sector(self.defragsector).len() - 1, 1)?[0]
                != 0xFF
            {
                return err!(Error::OutOfFlash);
            }
        }
        self.reset_defragmentation_sector()?;
        self.set_defragmentation_source(sector_id)?;
        self.set_defragmentation_phase(0xF0)?;
        self.finish_defragmentation()
    }

    /// Replaces a record by staging its source sector through the defrag
    /// sector. This is needed when the record fits in its data sector but a
    /// second copy cannot fit beside it.
    fn replace_via_defrag_sector(
        &mut self,
        sector_id: SectorID,
        tag: &[u8],
        replacement: &[u8],
    ) -> Result<(), Error> {
        if self.sector(self.defragsector).read(self.sector(self.defragsector).len() - 1, 1)?[0]
            != 0xFF
        {
            self.finish_defragmentation()?;
            if self.sector(self.defragsector).read(self.sector(self.defragsector).len() - 1, 1)?[0]
                != 0xFF
            {
                return Err(Error::OutOfFlash);
            }
        }

        self.reset_defragmentation_sector()?;
        self.set_defragmentation_source(sector_id)?;
        self.set_defragmentation_phase(0xF0)?;
        let source_files: Vec<(Vec<u8>, Vec<u8>)> = self
            .files
            .iter()
            .filter(|file| file.sector == sector_id)
            .map(|file| (file.tag.to_vec(), file.data.to_vec()))
            .collect();
        let stage_result = (|| {
            for (source_tag, source_data) in source_files {
                if source_tag == tag {
                    self.write_block(tag, &[replacement], self.defragsector)?;
                } else {
                    self.write_block(&source_tag, &[&source_data], self.defragsector)?;
                }
            }
            self.set_defragmentation_phase(0xE0)
        })();
        if let Err(error) = stage_result {
            // F0 recovery rebuilds staging from the unchanged source map.
            let recovery = self.finish_defragmentation();
            return recovery.and(Err(error));
        }
        self.copy_defragmentation_sector_back(sector_id)
    }

    /// Writes a tag-data association on a given sector
    ///
    /// # Errors
    ///
    /// Errors if `tag` has an invalid length (see [module-level documentation](index.html) for
    /// details of valid lengths), if there is not enough free space on the sector, or if a flash
    /// IO error occurs during the defragmentation
    fn write_impl(&mut self, tag: &[u8], data: &[&[u8]], sector_id: SectorID) -> Result<(), Error> {
        let file = self.write_block(tag, data, sector_id)?;

        // Remove previous file from hashmap and mark it as invalid
        match self.erase(tag) {
            Ok(()) | Err(Error::NoSuchTag) => (),
            Err(e) => err!(e)?,
        }

        self.files.insert(file);
        Ok(())
    }

    /// Appends a block without changing the tag map or invalidating its old
    /// location. Defragmentation uses this while staging, so the source remains
    /// recoverable until a complete staging image is durable.
    fn write_block(
        &mut self,
        tag: &[u8],
        data: &[&[u8]],
        sector_id: SectorID,
    ) -> Result<File<'a>, Error> {
        if tag.is_empty() || tag.len() > MAX_TAG_LENGTH {
            return err!(Error::InvalidLengthForTag);
        }

        // Compute metadata for later usage
        let datalen = data.iter().map(|x| x.len()).sum();
        let block_len = self.block_len(tag.len(), datalen);
        let lenlen = if datalen <= 0xFF { 1 } else { 4 };
        let sector_len = self.sector(sector_id).len()
            - if sector_id == self.defragsector { 2 } else { 0 };

        // Check the sector asked for does have enough free space
        // No need to check for defragmentability as this is done by .available_sector(), doing so
        // would prevent using it from the defragment function
        if sector_len - self.next_block(sector_id) < block_len {
            return err!(Error::OutOfFlash);
        }

        // Write the block
        get!(get!(self.sector(sector_id).with_writer(
            self.flash,
            self.next_block(sector_id),
            block_len,
            |mut b| -> Result<(), FlashIOError> {
                // Write the header
                let mut i = 0;
                let encoded_taglen = if tag.len() >= TAGLEN_EXTENDED {
                    TAGLEN_EXTENDED
                } else {
                    tag.len()
                };
                if lenlen == 1 {
                    get!(b.write(
                        i,
                        VALIDITY_NOTYET | (encoded_taglen << TAGLEN_SHIFT) as u8 | LENLEN_SHORT
                    ));
                    get!(b.write(i + 1, datalen as u8));
                    i += 2;
                } else {
                    get!(b.write(
                        i,
                        VALIDITY_NOTYET | (encoded_taglen << TAGLEN_SHIFT) as u8 | LENLEN_LONG
                    ));
                    get!(b.write_block(
                        i + 1,
                        &[
                            (datalen >> 24) as u8,
                            (datalen >> 16) as u8,
                            (datalen >> 8) as u8,
                            datalen as u8
                        ]
                    ));
                    i += 5;
                }

                if tag.len() >= TAGLEN_EXTENDED {
                    get!(b.write(i, tag.len() as u8));
                    i += 1;
                }

                // Then the tag and the data
                debug!(
                    "About to write tag of length {} to index {} of block with len {}",
                    tag.len(),
                    i,
                    b.len()
                );
                get!(b.write_block(i, tag));
                i += tag.len();
                for d in data {
                    get!(b.write_block(i, d));
                    i += d.len();
                }

                // The footer
                let crc = crc8(b[0] & !VALIDITY_MASK, &b[1..i]);
                get!(b.write(i, crc));

                // And finally, mark the block as valid, now that it's completely written
                let header = b[0];
                get!(b.write(0, header & (VALIDITY_VALID | !VALIDITY_MASK)));

                Ok(())
            }
        )));

        // Return the link to the newly written file. The caller decides when
        // it becomes authoritative in the in-memory tag map.
        let sector = self.sector(sector_id);
        let extended_tag_length = usize::from(tag.len() >= TAGLEN_EXTENDED);
        let tag_offset = self.next_block(sector_id) + 1 + lenlen + extended_tag_length;
        let new_tag = get!(sector.read(tag_offset, tag.len()));
        let new_data =
            get!(sector.read(tag_offset + tag.len(), datalen));
        let file = File {
            tag: new_tag,
            data: new_data,
            sector: sector_id,
            size: block_len,
        };

        // Advance next_block pointer
        *self.set_next_block(sector_id) += block_len;
        *self.set_valid_size(sector_id) += block_len;

        Ok(file)
    }

    /// Length of a block with a given tag and data
    fn block_len(&self, taglen: usize, datalen: usize) -> usize {
        2 + // Header & checksum
        if datalen > 0xFF { 4 } else { 1 } + // Length of data field
        usize::from(taglen >= TAGLEN_EXTENDED) + // Extended tag length
        taglen + datalen
    }

    /// Write a tag-data association to the file system
    ///
    /// Automatically finds a sector with enough free space for holding the block.
    ///
    /// # Errors
    ///
    /// Errors if not enough space can be gathered or if a flash IO error occurs during writing
    pub fn write(&mut self, tag: &[u8], data: &[u8]) -> Result<(), Error> {
        if tag.is_empty() || tag.len() > MAX_TAG_LENGTH {
            return err!(Error::InvalidLengthForTag);
        }
        // Find sector on which to put the block
        let mut sector_id = self.available_sector(self.block_len(tag.len(), data.len()), tag);
        if sector_id.is_err() {
            // If none is available yet, defragment what we need to before
            // continuing
            let mut sectors_to_defragment: Vec<SectorID> = self
                .sector_ids()
                .into_iter()
                .filter(|&x| {
                    x != self.defragsector // Don't defragment defrag sector
                          && x != self.appletsector // Nor applet sector
                          && self.next_block(x) != self.valid_size(x)
                })
                .collect();
            // Sort sectors with least-prioritized-for-defrag first
            sectors_to_defragment.sort_by_key(|&id| {
                if self.valid_size(id) == 0 {
                    usize::MAX
                } else {
                    (1 << 15) * self.next_block(id) / self.valid_size(id)
                }
            });
            // Try to find an available sector while defragmenting
            for &x in sectors_to_defragment.iter().rev() {
                get!(self.defragment(x));
                sector_id = self.available_sector(self.block_len(tag.len(), data.len()), tag);
                if sector_id.is_ok() {
                    break;
                }
            }
        }
        // And put it in
        get!(self.write_impl(tag, &[data], get!(sector_id)));
        Ok(())
    }

    /// Writes a tag-data association to the applet sector
    pub fn write_applet(&mut self, tag: &[u8], data: &[u8]) -> Result<(), Error> {
        if tag.is_empty() || tag.len() > MAX_TAG_LENGTH {
            return err!(Error::InvalidLengthForTag);
        }
        let appletsector = self.appletsector;
        if self.is_available(appletsector, self.block_len(tag.len(), data.len()), tag) {
            self.write_impl(tag, &[data], appletsector)
        } else {
            get!(self.defragment(appletsector));
            if self.is_available(appletsector, self.block_len(tag.len(), data.len()), tag) {
                self.write_impl(tag, &[data], appletsector)
            } else {
                Err(Error::OutOfFlash)
            }
        }
    }

    /// Replaces the bytes at some offset of the file. Note that if `offset + data.len()` is above
    /// the size of the file, the result will not be extended past the original length without
    /// raising any error.
    pub fn edit_at(&mut self, tag: &[u8], offset: usize, data: &[u8]) -> Result<(), Error> {
        if tag.is_empty() || tag.len() > MAX_TAG_LENGTH {
            return Err(Error::InvalidLengthForTag);
        }
        let current_length = self.files.get(tag).ok_or(Error::NoSuchTag)?.data.len();
        if offset > current_length || data.len() > current_length - offset {
            return Err(Error::IO(FlashIOError::OutOfBounds));
        }
        #[cfg(feature = "host")]
        let _profile = crate::arch::emulator::ProfileScope::persistent_edit(data.len(), offset);
        let current_file = self.files.take(tag).ok_or(Error::NoSuchTag)?;
        let current_sector = current_file.sector;
        if self.is_available(
            current_sector,
            self.block_len(tag.len(), current_file.data.len()),
            tag,
        ) {
            get!(self.write_impl(
                tag,
                &[
                    &current_file.data[..offset],
                    data,
                    &current_file.data[offset + data.len()..]
                ],
                current_sector
            ));
            get!(self.erase_file(current_file));
            Ok(())
        } else {
            // Keep the old record indexed until the replacement has been
            // committed through the normal allocator. Writing a temporary
            // replacement into the defragmentation sector made it a live map
            // entry there; the following defragmentation then tried to erase
            // that sector while the entry still held read locks on it.
            let mut replacement = Vec::with_capacity(current_length);
            replacement.extend_from_slice(&current_file.data[..offset]);
            replacement.extend_from_slice(data);
            replacement.extend_from_slice(&current_file.data[offset + data.len()..]);
            self.files.insert(current_file);
            match self.write(tag, &replacement) {
                Ok(()) => Ok(()),
                Err(Error::OutOfFlash) => {
                    self.replace_via_defrag_sector(current_sector, tag, &replacement)
                }
                Err(error) => Err(error),
            }
        }
    }

    /// Retrieves data associated to a tag
    ///
    /// # Errors
    ///
    /// Errors if the tag does not exist in the filesystem
    pub fn read(&self, tag: &[u8]) -> Result<FlashBlock<'a>, Error> {
        if tag.is_empty() || tag.len() > MAX_TAG_LENGTH {
            return Err(Error::InvalidLengthForTag);
        }
        self.files
            .get(tag)
            .map_or(Err(Error::NoSuchTag), |v| Ok(v.data.clone()))
    }

    fn erase_file(&mut self, f: File) -> Result<(), Error> {
        *self.set_valid_size(f.sector) -= f.size;
        let lenlen = if f.data.len() <= 0xFF { 1 } else { 4 };
        let extended_tag_length = usize::from(f.tag.len() >= TAGLEN_EXTENDED);
        let hdrpos = f.tag.start() - 1 - lenlen - extended_tag_length;
        get!(get!(f.tag.sector().with_writer(
            self.flash,
            hdrpos,
            1,
            |mut b| -> Result<(), FlashIOError> {
                let val = b[0] & (VALIDITY_NOLONGER | !VALIDITY_MASK);
                b.write(0, val)
            }
        )));
        Ok(())
    }

    /// Removes the file associated to a tag
    pub fn erase(&mut self, tag: &[u8]) -> Result<(), Error> {
        if tag.is_empty() || tag.len() > MAX_TAG_LENGTH {
            return Err(Error::InvalidLengthForTag);
        }
        // Remove file from hashmap and mark it as invalid
        let f = self.files.take(tag).ok_or(Error::NoSuchTag)?;
        self.erase_file(f)
    }

    /// Removes every file whose tag begins with `prefix`.
    ///
    /// Longer tags are removed first because VM object records may encode
    /// child tags relative to the owning field tag. An absent prefix is a
    /// successful no-op, which makes namespace cleanup idempotent.
    pub fn erase_prefix(&mut self, prefix: &[u8]) -> Result<(), Error> {
        if prefix.is_empty() || prefix.len() > MAX_TAG_LENGTH {
            return Err(Error::InvalidLengthForTag);
        }
        let mut matching: Vec<Vec<u8>> = self
            .files
            .iter()
            .filter(|file| file.tag.starts_with(prefix))
            .map(|file| file.tag.to_vec())
            .collect();
        matching.sort_by(|left, right| right.len().cmp(&left.len()));
        for tag in matching {
            self.erase(&tag)?;
        }
        Ok(())
    }
}

// Yes this is counter-intuitive, see comment on struct File
impl<'a> Borrow<[u8]> for File<'a> {
    fn borrow(&self) -> &[u8] {
        &self.tag
    }
}

impl<'a> Hash for File<'a> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.tag.hash(state);
    }
}

impl<'a> PartialEq for File<'a> {
    fn eq(&self, o: &File<'a>) -> bool {
        &self.tag as &[u8] == &o.tag as &[u8]
    }
}
