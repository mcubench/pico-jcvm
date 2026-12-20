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

#![cfg(test)]
#![allow(unused_variables, unused_mut)]

use super::*;
#[cfg(test)]
use speculate::speculate; // Must be imported into the current scope.

use {flash, flash_ll};

speculate! {
    describe "crc" {
        it "has a correct CRC table" {
            let computed_crc_table = {
                // See comment above CRC_TABLE
                let polynomial = 0xD5; // MSB representation for CRC-8
                let msb = 0b10000000;
                let mut t = msb;
                let mut tmp;
                let mut i = 1;
                let mut idx;
                let mut table: [u8; 256] = [0; 256];
                while i < 256 {
                    tmp = if t & msb != 0 { polynomial } else { 0 };
                    t = (t << 1) ^ tmp;
                    for j in 0..i {
                        idx = (i + j) as u8;
                        table[idx as usize] = table[j as usize] ^ t;
                    }
                    i *= 2;
                }
                table
            };
            let crc1: &[u8] = &CRC_TABLE; // Cast to work around PartialEq not being implemented for n>32
            let crc2: &[u8] = &computed_crc_table;
            assert_eq!(crc1, crc2);
        }

        it "computes correct CRCs" {
            assert_eq!(crc8(0xE1, &[0x00, 0xCA, 0xFE]), 0x26); // Computed using https://ghsi.de/CRC/index.php?Polynom=111010101&Message=E100CAFE
            assert_eq!(crc8(0x12, &[0x34, 0x56, 0x78, 0x90]), 0x3E); // Computed using http://crccalc.com/ (CRC-8/DVB-S2)
        }
    }

    describe "fs" {
        before {
            let _only_one_at_a_time = flash_ll::FLASH_TEST_RUNNING.lock();
            let flash_sectors = flash_ll::sectors();
            let flash = unsafe { Flash::new(&flash_sectors) }.unwrap();
            flash.sector(flash::SectorID(0)).erase(&flash).unwrap();
            flash.sector(flash::SectorID(7)).erase(&flash).unwrap();
            let fs_sectors: Vec<&flash::Sector> = (1..7).map(|i| {
                let sector = flash.sector(flash::SectorID(i));
                sector.erase(&flash).unwrap();
                sector
            }).collect();
            let defragsector = SectorID(0);
            let appletsector = SectorID(7);
            let mut fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
        }

        it "does not have overlapping masks" {
            assert_eq!(VALIDITY_MASK & TAGLEN_MASK, 0);
            assert_eq!(VALIDITY_MASK & LENLEN_MASK, 0);
            assert_eq!(TAGLEN_MASK & LENLEN_MASK, 0);
        }

        it "correctly erases invalid sectors" {
            let sector = flash.sector(flash::SectorID(0));
            sector.with_writer(&flash, 0, 16, |mut b| {
                b.write_block(0, &[0, 1, 2, 3, 0xFF, 0xFF, 6, 7, 0xFF, 0xFF, 0xFF]).unwrap();
            }).unwrap();
            assert_eq!(&*sector.read(0, 10).unwrap(), &[0, 1, 2, 3, 0xFF, 0xFF, 6, 7, 0xFF, 0xFF]);
            erase_invalid_data(&flash, sector, 2).unwrap();
            assert_eq!(&*sector.read(0, 10).unwrap(), &[0, 1, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]);
        }

        it "returns valid metadata" {
            assert_eq!(fs.sector(SectorID(0)) as *const _, fs_sectors[0] as *const _);
            assert_eq!(fs.sector_ids(), (0..6).map(SectorID).collect::<Vec<SectorID>>());
            assert_eq!(fs.next_block(SectorID(0)), 0);
            *fs.set_next_block(SectorID(0)) = 42;
            assert_eq!(fs.next_block(SectorID(0)), 42);
            assert_eq!(fs.valid_size(SectorID(0)), 0);
            *fs.set_valid_size(SectorID(0)) = 24;
            assert_eq!(fs.valid_size(SectorID(0)), 24);
        }

        it "correctly finds available sectors" {
            assert_eq!(fs.available_sector(1, b"").unwrap(), SectorID(1));
            *fs.set_next_block(SectorID(1)) = fs_sectors[1].len();
            assert_eq!(fs.available_sector(1, b"").unwrap(), SectorID(2));
        }

        it "does not see as available a non-defragmentable sector" {
            *fs.set_next_block(SectorID(1)) = fs_sectors[1].len();
            *fs.set_next_block(SectorID(2)) = fs_sectors[2].len();
            *fs.set_next_block(SectorID(3)) = fs_sectors[3].len();
            *fs.set_next_block(SectorID(4)) = fs_sectors[4].len();
            assert_eq!(fs.available_sector(1, b"").unwrap(), SectorID(5));
            *fs.set_next_block(SectorID(5)) = fs_sectors[0].len();
            assert_eq!(fs.available_sector(1, b"").unwrap(), SectorID(5));
            *fs.set_valid_size(SectorID(5)) = fs_sectors[0].len() - 2;
            assert_eq!(fs.available_sector(1, b"").unwrap(), SectorID(5));
            *fs.set_valid_size(SectorID(5)) = fs_sectors[0].len() - 1;
            assert_eq!(fs.available_sector(1, b"").unwrap_err(), Error::OutOfFlash);
        }

        it "sees as available a defragmentable-thanks-to-invalidation sector" {
            *fs.set_next_block(SectorID(1)) = fs_sectors[1].len();
            *fs.set_next_block(SectorID(2)) = fs_sectors[2].len();
            *fs.set_next_block(SectorID(3)) = fs_sectors[3].len();
            *fs.set_next_block(SectorID(4)) = fs_sectors[4].len();
            assert_eq!(fs.available_sector(1, b"").unwrap(), SectorID(5));
            fs.write(b"test", b"1234567890").unwrap(); // Sector takes 1 + 1 + 4 + 10 + 1 = 17 bytes on disk
            *fs.set_next_block(SectorID(5)) = fs_sectors[0].len() - 1;
            *fs.set_valid_size(SectorID(5)) = fs_sectors[0].len() - 1;
            assert_eq!(fs.available_sector(1, b"test").unwrap(), SectorID(5));
            assert_eq!(fs.available_sector(17, b"test").unwrap(), SectorID(5));
            assert_eq!(fs.available_sector(18, b"test"), Err(Error::OutOfFlash));
        }

        it "defragments" {
            // 1 + 1 + 1 + 2 + 1 = 6 bytes on disk per entry
            fs.write(b"a", b"ta").unwrap();
            fs.write(b"b", b"tb").unwrap();
            fs.write(b"c", b"tc").unwrap();
            fs.write(b"c", b"tc").unwrap();
            assert_eq!(fs.next_block(SectorID(0)), 0);
            assert_eq!(fs.next_block(SectorID(1)), 24);
            assert_eq!(fs.valid_size(SectorID(1)), 18);
            fs.defragment(SectorID(1)).unwrap();
            assert_eq!(fs.next_block(SectorID(0)), 0);
            assert_eq!(fs.next_block(SectorID(1)), 18);
            assert_eq!(fs.valid_size(SectorID(1)), 18);
        }

        it "defragments from live file roots even when stale sector bytes are malformed" {
            fs.write(b"a", b"ta").unwrap();
            fs.write(b"b", b"tb").unwrap();
            fs.write(b"c", b"tc").unwrap();

            // A malformed stale block after the live append cursor used to
            // abort the raw-sector scan after earlier records had already been
            // invalidated in place. The next compaction then reused that
            // partial staging image and could overflow its destination.
            fs_sectors[1]
                .with_writer(&flash, fs.next_block(SectorID(1)), 2, |mut bytes| {
                    bytes.write_block(0, &[0x7C, 0x03]).unwrap();
                })
                .unwrap();

            fs.defragment(SectorID(1)).unwrap();
            assert_eq!(&*fs.read(b"a").unwrap(), b"ta");
            assert_eq!(&*fs.read(b"b").unwrap(), b"tb");
            assert_eq!(&*fs.read(b"c").unwrap(), b"tc");
            assert_eq!(fs.next_block(SectorID(1)), fs.valid_size(SectorID(1)));
            assert_eq!(fs.sector(SectorID(0)).read(fs.sector(SectorID(0)).len() - 1, 1).unwrap()[0], 0xFF);
        }

        it "restarts an interrupted new-format staging phase without losing source files" {
            fs.write(b"a", b"ta").unwrap();
            fs.write(b"b", b"tb").unwrap();

            fs.set_defragmentation_source(SectorID(1)).unwrap();
            fs.set_defragmentation_phase(0xF0).unwrap();
            fs.write_block(b"a", &[b"ta"], defragsector).unwrap();
            drop(fs);

            fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
            assert_eq!(&*fs.read(b"a").unwrap(), b"ta");
            assert_eq!(&*fs.read(b"b").unwrap(), b"tb");
            assert_eq!(fs.sector(SectorID(0)).read(fs.sector(SectorID(0)).len() - 1, 1).unwrap()[0], 0xFF);
        }

        it "completes copy-back after an interrupted erase of the source sector" {
            fs.write(b"a", b"ta").unwrap();
            fs.write(b"b", b"tb").unwrap();
            fs.reset_defragmentation_sector().unwrap();
            fs.write_block(b"a", &[b"ta"], defragsector).unwrap();
            fs.write_block(b"b", &[b"tb"], defragsector).unwrap();
            fs.set_defragmentation_source(SectorID(1)).unwrap();
            fs.set_defragmentation_phase(0xE0).unwrap();
            drop(fs);
            fs_sectors[1].erase(&flash).unwrap();

            fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
            assert_eq!(&*fs.read(b"a").unwrap(), b"ta");
            assert_eq!(&*fs.read(b"b").unwrap(), b"tb");
            assert_eq!(fs.sector(SectorID(0)).read(fs.sector(SectorID(0)).len() - 1, 1).unwrap()[0], 0xFF);
        }

        it "only clears staging after the durable copy-back-complete phase" {
            fs.write(b"a", b"ta").unwrap();
            fs.reset_defragmentation_sector().unwrap();
            fs.write_block(b"a", &[b"ta"], defragsector).unwrap();
            fs.set_defragmentation_source(SectorID(1)).unwrap();
            fs.set_defragmentation_phase(0xE0).unwrap();
            fs.set_defragmentation_phase(0xC0).unwrap();
            drop(fs);

            fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
            assert_eq!(&*fs.read(b"a").unwrap(), b"ta");
            assert_eq!(fs.sector(SectorID(0)).read(fs.sector(SectorID(0)).len() - 1, 1).unwrap()[0], 0xFF);
        }

        it "merges legacy partial staging before completing copy-back" {
            fs.write(b"a", b"ta").unwrap();
            fs.write(b"b", b"tb").unwrap();

            // This recreates the old transaction: copying a tag to the staging
            // sector immediately invalidated its original source record.
            fs.set_defragmentation_source(SectorID(1)).unwrap();
            fs.write_impl(b"a", &[b"ta"], defragsector).unwrap();
            drop(fs);

            fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
            assert_eq!(&*fs.read(b"a").unwrap(), b"ta");
            assert_eq!(&*fs.read(b"b").unwrap(), b"tb");
            assert_eq!(fs.sector(SectorID(0)).read(fs.sector(SectorID(0)).len() - 1, 1).unwrap()[0], 0xFF);
        }

        it "writes to a sector" {
            fs.write_impl(b"test", &[b"foobar"], SectorID(3)).unwrap();
            assert_eq!(&*flash.sector(flash::SectorID(4)).read(2, 4).unwrap(), b"test");
            assert_eq!(&*flash.sector(flash::SectorID(4)).read(6, 6).unwrap(), b"foobar");
            let long_contents: Vec<u8> = (0..500).map(|x| x as u8).collect();
            fs.write_impl(b"test2", &[&long_contents], SectorID(2)).unwrap();
            assert_eq!(&*flash.sector(flash::SectorID(3)).read(5, 5).unwrap(), b"test2");
            assert_eq!(&*flash.sector(flash::SectorID(3)).read(10, 500).unwrap(), &long_contents[..]);
        }

        it "correctly computes a block's length" {
            assert_eq!(fs.block_len(b"test".len(), b"1234567890".len()), 17);
            assert_eq!(fs.block_len(b"test2".len(), 500), 511);
            assert_eq!(fs.block_len(29, 1), 33);
            assert_eq!(fs.block_len(30, 1), 35);
            assert_eq!(fs.block_len(128, 1), 133);
        }

        it "round-trips legacy and extended tags through restart, replacement, and erase" {
            let legacy_tag = vec![0x02; 29];
            let extended_tag = vec![0x02; 30];
            let maximum_tag = vec![0x02; 128];
            fs.write(&legacy_tag, b"legacy").unwrap();
            fs.write(&extended_tag, b"extended").unwrap();
            fs.write(&maximum_tag, b"maximum").unwrap();
            assert_eq!(&*fs.read(&legacy_tag).unwrap(), b"legacy");
            assert_eq!(&*fs.read(&extended_tag).unwrap(), b"extended");
            assert_eq!(&*fs.read(&maximum_tag).unwrap(), b"maximum");

            drop(fs);
            fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
            assert_eq!(&*fs.read(&legacy_tag).unwrap(), b"legacy");
            assert_eq!(&*fs.read(&extended_tag).unwrap(), b"extended");
            assert_eq!(&*fs.read(&maximum_tag).unwrap(), b"maximum");

            fs.write(&maximum_tag, b"replacement").unwrap();
            assert_eq!(&*fs.read(&maximum_tag).unwrap(), b"replacement");
            fs.erase(&maximum_tag).unwrap();
            assert_eq!(fs.read(&maximum_tag).unwrap_err(), Error::NoSuchTag);
        }

        it "does not append into a tail erased during malformed-record recovery" {
            let prior_tag = b"prior";
            let recovered_tag: Vec<u8> = (1..=43).collect();
            fs.write(prior_tag, b"survives recovery").unwrap();
            let damaged_offset = fs.next_block(SectorID(1));
            fs_sectors[1]
                .with_writer(&flash, damaged_offset, 4, |mut bytes| {
                    // Invalid extended-tag header followed by programmed
                    // bytes, as can remain after an interrupted write.
                    bytes.write_block(0, &[0x7C, 0x12, 0x34, 0x56]).unwrap();
                })
                .unwrap();

            drop(fs);
            fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
            assert_eq!(fs.next_block(SectorID(1)), fs_sectors[1].len());
            assert_eq!(&*fs.read(prior_tag).unwrap(), b"survives recovery");

            fs.write(&recovered_tag, b"fresh tag after recovery").unwrap();
            assert_eq!(&*fs.read(&recovered_tag).unwrap(), b"fresh tag after recovery");
            assert_ne!(fs.files.get(&recovered_tag[..]).unwrap().sector, SectorID(1));

            drop(fs);
            fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
            assert_eq!(&*fs.read(prior_tag).unwrap(), b"survives recovery");
            assert_eq!(&*fs.read(&recovered_tag).unwrap(), b"fresh tag after recovery");
        }

        it "rejects tags above the shared maximum length" {
            let oversized_tag = vec![0x02; 129];
            assert_eq!(fs.write(&oversized_tag, b"value"), Err(Error::InvalidLengthForTag));
        }

        it "keeps an extended-tag replacement and deletion across restart" {
            let tag = [0x42; 35];
            fs.write(&tag, &[0xA5; 309]).unwrap();
            fs.write(&tag, b"replacement").unwrap();

            drop(fs);
            fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
            assert_eq!(&*fs.read(&tag).unwrap(), b"replacement");
            fs.erase(&tag).unwrap();

            drop(fs);
            fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
            assert_eq!(fs.read(&tag).unwrap_err(), Error::NoSuchTag);
        }

        it "handles a simple read-write-reinitialize loop" {
            assert_eq!(fs.read(b"test").unwrap_err(), Error::NoSuchTag);
            assert!(!fs.has_tag(b"test"));
            fs.write(b"test", b"value").unwrap();
            assert_eq!(&*fs.read(b"test").unwrap(), b"value");
            assert!(fs.has_tag(b"test"));
            fs.write(b"test", b"value2").unwrap();
            assert_eq!(&*fs.read(b"test").unwrap(), b"value2");
            assert!(fs.has_tag(b"test"));
            drop(fs);
            fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
            assert_eq!(&*fs.read(b"test").unwrap(), b"value2");
            assert!(fs.has_tag(b"test"));
        }

        it "reclaims repeated multi-record applet batches without losing package roots" {
            ::debug::DISABLE_DEBUG.store(true, ::std::sync::atomic::Ordering::SeqCst);
            let root_tags: Vec<Vec<u8>> = (0..40)
                .map(|index| vec![0x02, 56, 0xA0, index])
                .collect();
            for (index, tag) in root_tags.iter().enumerate() {
                fs.write(tag, &vec![index as u8; 128]).unwrap();
            }

            for cycle in 0..100u16 {
                let mut ephemeral_tags = Vec::new();
                for index in 0..16u8 {
                    let tag = vec![
                        0x03,
                        1,
                        0xFE,
                        (cycle >> 8) as u8,
                        cycle as u8,
                        index,
                    ];
                    let value = vec![(cycle as u8) ^ index; 512];
                    fs.write(&tag, &value).unwrap();
                    assert_eq!(&*fs.read(&tag).unwrap(), &value[..]);
                    ephemeral_tags.push(tag);
                }

                for tag in &ephemeral_tags {
                    fs.erase(tag).unwrap();
                    assert!(!fs.has_tag(tag));
                }

                if cycle % 10 == 9 {
                    drop(fs);
                    fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
                    for (index, tag) in root_tags.iter().enumerate() {
                        assert_eq!(&*fs.read(tag).unwrap(), &vec![index as u8; 128][..]);
                    }
                    for tag in &ephemeral_tags {
                        assert!(!fs.has_tag(tag));
                    }
                }
            }
        }

        it "preserves a complete value across interruption of a replacement write" {
            fs.write(b"test", b"old-value").unwrap();
            flash_ll::set_write_failure_after(None);
            fs.write(b"test", b"new-value").unwrap();
            let replacement_write_count = flash_ll::write_attempt_count();
            assert!(replacement_write_count > 0);
            drop(fs);

            for cut_after in 0..replacement_write_count {
                for sector in &fs_sectors {
                    sector.erase(&flash).unwrap();
                }
                fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
                fs.write(b"test", b"old-value").unwrap();

                flash_ll::set_write_failure_after(Some(cut_after));
                let interrupted = ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe(|| {
                    fs.write(b"test", b"new-value")
                }));
                flash_ll::set_write_failure_after(None);
                assert!(interrupted.is_err(), "cut point {} did not interrupt", cut_after);

                drop(fs);
                fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
                let recovered = fs.read(b"test").unwrap();
                assert!(
                    &*recovered == b"old-value" || &*recovered == b"new-value",
                    "cut point {} recovered a torn value: {:?}",
                    cut_after,
                    &*recovered
                );
                drop(fs);
            }
        }

        it "replaces a sector-filling record through the defrag journal" {
            drop(fs);
            let large_defrag = SectorID(5);
            let large_applet = SectorID(4);
            fs = FileSystem::new(&flash, &fs_sectors, large_defrag, large_applet).unwrap();
            let old_value = vec![0x31; 32_767];
            let new_value = vec![0xA7; 32_767];
            fs.write(b"large-array", &old_value).unwrap();
            assert_eq!(fs.files.get(&b"large-array"[..]).unwrap().sector, SectorID(3));

            fs.edit_at(b"large-array", 0, &new_value).unwrap();
            assert_eq!(&*fs.read(b"large-array").unwrap(), &new_value[..]);

            flash_ll::set_write_failure_after(None);
            fs.edit_at(b"large-array", 0, &old_value).unwrap();
            let update_write_count = flash_ll::write_attempt_count();
            assert!(update_write_count > 0);
            drop(fs);

            for cut_after in [0, update_write_count / 3, (update_write_count * 2) / 3, update_write_count - 1] {
                for sector in &fs_sectors {
                    sector.erase(&flash).unwrap();
                }
                fs = FileSystem::new(&flash, &fs_sectors, large_defrag, large_applet).unwrap();
                fs.write(b"large-array", &old_value).unwrap();
                flash_ll::set_write_failure_after(Some(cut_after));
                let interrupted = ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe(|| {
                    fs.edit_at(b"large-array", 0, &new_value)
                }));
                flash_ll::set_write_failure_after(None);
                assert!(interrupted.is_err(), "cut point {} did not interrupt", cut_after);

                drop(fs);
                fs = FileSystem::new(&flash, &fs_sectors, large_defrag, large_applet).unwrap();
                let recovered = fs.read(b"large-array").unwrap();
                assert!(
                    &*recovered == &old_value[..] || &*recovered == &new_value[..],
                    "cut point {} recovered a torn large record",
                    cut_after
                );
                drop(fs);
            }

            for sector in &fs_sectors {
                sector.erase(&flash).unwrap();
            }
            fs = FileSystem::new(&flash, &fs_sectors, large_defrag, large_applet).unwrap();
            fs.write(b"large-array", &old_value).unwrap();
            fs.edit_at(b"large-array", 0, &new_value).unwrap();
            drop(fs);
            fs = FileSystem::new(&flash, &fs_sectors, large_defrag, large_applet).unwrap();
            assert_eq!(&*fs.read(b"large-array").unwrap(), &new_value[..]);
        }

        it "handles a simple read-write-erase-reinitialize" {
            assert_eq!(fs.read(b"test").unwrap_err(), Error::NoSuchTag);
            assert!(!fs.has_tag(b"test"));
            fs.write(b"test", b"value").unwrap();
            assert_eq!(&*fs.read(b"test").unwrap(), b"value");
            assert!(fs.has_tag(b"test"));
            fs.erase(b"test").unwrap();
            assert_eq!(fs.read(b"test").unwrap_err(), Error::NoSuchTag);
            assert!(!fs.has_tag(b"test"));
            drop(fs);
            fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
            assert_eq!(fs.read(b"test").unwrap_err(), Error::NoSuchTag);
            assert!(!fs.has_tag(b"test"));
        }

        it "returns precise bounds and tag errors without losing records" {
            fs.write(b"bounds", b"value").unwrap();
            assert_eq!(fs.read(&[]).unwrap_err(), Error::InvalidLengthForTag);
            assert_eq!(fs.erase(&[]), Err(Error::InvalidLengthForTag));
            assert_eq!(
                fs.edit_at(b"bounds", 6, b"x"),
                Err(Error::IO(flash::IOError::OutOfBounds))
            );
            assert_eq!(
                fs.edit_at(b"bounds", 5, b"xx"),
                Err(Error::IO(flash::IOError::OutOfBounds))
            );
            assert_eq!(&*fs.read(b"bounds").unwrap(), b"value");

            let maximum_prefix = [0xA5; 128];
            assert_eq!(fs.erase_prefix(&maximum_prefix), Ok(()));
            assert_eq!(
                fs.erase_prefix(&[0xA5; 129]),
                Err(Error::InvalidLengthForTag)
            );
        }

        it "updates a fragmented record without leaving a live file in the defrag sector" {
            fs.write(b"edit", b"old-value").unwrap();
            let source = fs.files.get(b"edit" as &[u8]).unwrap().sector;

            // Model a full append cursor while retaining a small live record.
            // edit_at must relocate the update through the ordinary allocator;
            // the defrag sector cannot contain an indexed live file while it is
            // being used to compact the source sector.
            *fs.set_next_block(source) = fs.sector(source).len();
            fs.edit_at(b"edit", 1, b"X").unwrap();

            assert_eq!(&*fs.read(b"edit").unwrap(), b"oXd-value");
            assert!(fs.files.iter().all(|file| file.sector != defragsector));
            assert_eq!(
                fs.sector(defragsector)
                    .read(fs.sector(defragsector).len() - 1, 1)
                    .unwrap()[0],
                0xFF
            );

            drop(fs);
            fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
            assert_eq!(&*fs.read(b"edit").unwrap(), b"oXd-value");
        }

        it "erases a namespace prefix including descendants and tolerates absence" {
            let parent = [0x02, 56, 0x10];
            let child = [0x02, 56, 0x10, 0x00, 0x01];
            let unrelated = [0x02, 57, 0x10];
            fs.write(&parent, b"parent").unwrap();
            fs.write(&child, b"child").unwrap();
            fs.write(&unrelated, b"unrelated").unwrap();

            fs.erase_prefix(&parent).unwrap();
            assert!(!fs.has_tag(&parent));
            assert!(!fs.has_tag(&child));
            assert!(fs.has_tag(&unrelated));
            assert_eq!(fs.erase_prefix(&parent), Ok(()));
        }

        it "visits active tags by prefix without visiting unrelated records" {
            let parent = [0x02, 56, 0x10];
            let child = [0x02, 56, 0x10, 0x00, 0x01];
            let unrelated = [0x02, 57, 0x10];
            fs.write(&parent, b"parent").unwrap();
            fs.write(&child, b"child").unwrap();
            fs.write(&unrelated, b"unrelated").unwrap();

            let mut matching = Vec::new();
            assert!(fs.visit_tags(&parent, |tag| {
                matching.push(tag.to_vec());
                true
            }));
            matching.sort();
            assert_eq!(matching, vec![parent.to_vec(), child.to_vec()]);

            let mut all_count = 0;
            assert!(fs.visit_tags(&[], |_| {
                all_count += 1;
                true
            }));
            assert_eq!(all_count, 3);

            let mut stopped_count = 0;
            assert!(!fs.visit_tags(&[], |_| {
                stopped_count += 1;
                false
            }));
            assert_eq!(stopped_count, 1);
        }

        it "pages active tags from a saved cursor" {
            let first = [0x02, 56, 0x10];
            let second = [0x02, 56, 0x11];
            let unrelated = [0x02, 57, 0x10];
            fs.write(&first, b"first").unwrap();
            fs.write(&second, b"second").unwrap();
            fs.write(&unrelated, b"unrelated").unwrap();

            let mut cursor = (0, 0);
            let mut output = [0; 129];
            let mut matching = Vec::new();
            while fs.next_tag(&[0x02, 56], &mut cursor, &mut output) {
                matching.push(output[1..output[0] as usize + 1].to_vec());
            }
            matching.sort();
            assert_eq!(matching, vec![first.to_vec(), second.to_vec()]);
            assert!(!fs.next_tag(&[0x02, 56], &mut cursor, &mut output));
        }

        #[ignore]
        it "allows spamming reads and writes" {
            ::debug::DISABLE_DEBUG.store(true, ::std::sync::atomic::Ordering::SeqCst);
            assert_eq!(fs.read(b"test").unwrap_err(), Error::NoSuchTag);
            for i in 0..100 {
                for j in 0..1000 {
                    let value: Vec<u8> = format!("value-{}-{}", i, j).bytes().collect();
                    fs.write(b"test", &value).unwrap();
                    assert_eq!(&*fs.read(b"test").unwrap(), &value[..]);
                    assert!(fs.has_tag(b"test"));
                }
                drop(fs);
                fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
                let last_value: Vec<u8> = format!("value-{}-{}", i, 999).bytes().collect();
                assert_eq!(&*fs.read(b"test").unwrap(), &last_value[..]);
                assert!(fs.has_tag(b"test"));
            }
        }

        #[ignore]
        it "allows spamming reads and edits" {
            ::debug::DISABLE_DEBUG.store(true, ::std::sync::atomic::Ordering::SeqCst);
            assert_eq!(fs.read(b"test").unwrap_err(), Error::NoSuchTag);
            fs.write(b"test", b"value-???-????").unwrap();
            for i in 0..100 {
                fs.edit_at(b"test", 6, format!("{:03}", i).as_bytes()).unwrap();
                for j in 0..1000 {
                    fs.edit_at(b"test", 10, format!("{:04}", j).as_bytes()).unwrap();
                    assert_eq!(&*fs.read(b"test").unwrap(),
                    format!("value-{:03}-{:04}", i, j).as_bytes());
                    assert!(fs.has_tag(b"test"));
                }
                drop(fs);
                fs = FileSystem::new(&flash, &fs_sectors, defragsector, appletsector).unwrap();
                assert_eq!(&*fs.read(b"test").unwrap(),
                format!("value-{:03}-{:04}", i, 999).as_bytes());
                assert!(fs.has_tag(b"test"));
            }
        }

        describe "parse_hdr" {
            before {
                type Res<'a> = Result<(bool, &'a [u8], &'a [u8], usize), ParseNoBlock>;
            }

            after {
                let header_len = header.len();
                if auto_crc8 {
                    header[header_len - 1] = crc8(header[0] & !VALIDITY_MASK, &header[1..header.len()-1]);
                }
                let sector = flash.sector(flash::SectorID(0));
                sector.with_writer(&flash, 0, header_len, |mut b| b.write_block(0, header).unwrap()).unwrap();
                let res = parse_hdr(sector.read(0, header_len).unwrap());
                match result {
                    Err(e) => assert_eq!(e, res.unwrap_err()),
                    Ok((a, b, c, d)) => {
                        let (ra, rb, rc, rd) = res.unwrap();
                        assert_eq!(a, ra);
                        assert_eq!(b, &*rb);
                        assert_eq!(c, &*rc);
                        assert_eq!(d, rd);
                    },
                }
            }

            it "parses correct header" {
                let mut header = &mut [
                    0b01001000,
                    5,
                    b't', b'e', b's', b't',
                    b'v', b'a', b'l', b'u', b'e',
                    0
                ];
                let auto_crc8 = true;
                let result: Res = Ok((true, b"test", b"value", 12));
            }

            it "parses no longer valid header" {
                let mut header = &mut [
                    0b00001000,
                    5,
                    b't', b'e', b's', b't',
                    b'v', b'a', b'l', b'u', b'e',
                    0
                ];
                let auto_crc8 = true;
                let result: Res = Ok((false, b"test", b"value", 12));
            }

            it "parses extended tag length records" {
                let tag = vec![0x02; 30];
                let mut header = vec![0b01111100, 1, 30];
                header.extend_from_slice(&tag);
                header.extend_from_slice(b"v\0");
                let header = &mut header[..];
                let auto_crc8 = true;
                let result: Res = Ok((true, &tag, b"v", 35));
            }

            it "rejects extended tag lengths below the extension range" {
                let mut header = &mut [0b01111100, 0, 29, 0];
                let auto_crc8 = false;
                let result: Res = Err(ParseNoBlock::Broken);
            }

            it "rejects extended tag lengths above the maximum" {
                let mut header = &mut [0b01111100, 0, 129, 0];
                let auto_crc8 = false;
                let result: Res = Err(ParseNoBlock::Broken);
            }

            it "detects checksum errors" {
                let mut header = &mut [
                    0b01001000,
                    5,
                    b't', b'e', b's', b't',
                    b'v', b'a', b'l', b'u', b'e',
                    0
                ];
                let auto_crc8 = false;
                let result: Res = Err(ParseNoBlock::Broken);
            }

            it "detects empty block" {
                let mut header = &mut [0xFF];
                let auto_crc8 = false;
                let result: Res = Err(ParseNoBlock::Empty);
            }

            it "detects erased blocks" {
                let mut header = &mut [0, 0, 0, 0, 0, 0, 0x42];
                let auto_crc8 = false;
                let result: Res = Err(ParseNoBlock::Erased(6));
            }
        }
    }
}
