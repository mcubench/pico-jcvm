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

//! Emulate flash accessors

use spin::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use core::ptr::{read_volatile, write_volatile};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use {privilege, FLASH, SECTORS};

/// Flash lock flag
static LOCKED: AtomicBool = AtomicBool::new(true);
/// Flash mutex simulator
pub static FLASH_TEST_RUNNING: Mutex<()> = Mutex::new(());

#[cfg(test)]
static WRITE_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
static FAIL_AFTER_WRITES: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Reset the host flash write counter and optionally simulate power loss after `successful`
/// programmed words. A value of `None` disables failure injection.
#[cfg(test)]
pub fn set_write_failure_after(successful: Option<usize>) {
    WRITE_COUNT.store(0, Ordering::SeqCst);
    FAIL_AFTER_WRITES.store(successful.unwrap_or(usize::MAX), Ordering::SeqCst);
}

/// Number of word-program attempts since the last call to `set_write_failure_after`.
#[cfg(test)]
pub fn write_attempt_count() -> usize {
    WRITE_COUNT.load(Ordering::SeqCst)
}

/// Emulate flasg sectors access
pub fn sectors() -> Vec<::flash::SectorInfo> {
    SECTORS
        .iter()
        .enumerate()
        .map(|(i, &(begin, size))| ::flash::SectorInfo {
            num: i as u32,
            start: unsafe { (&mut FLASH.get_mut()[0] as *mut u8).offset(begin as isize) },
            length: size,
        })
        .collect()
}

/// Emulate flash locked flag
pub fn locked() -> bool {
    LOCKED.load(Ordering::SeqCst)
}

/// Emulate flash unlock flag
pub unsafe fn unlock() {
    assert!(locked());
    debug_assert!(privilege::is_privileged());
    LOCKED.store(false, Ordering::SeqCst);
}

/// Emulate flash lock flag
pub unsafe fn lock() {
    assert!(!locked());
    debug_assert!(privilege::is_privileged());
    LOCKED.store(true, Ordering::SeqCst);
}

/// Emulate flash setup
pub unsafe fn setup() {
    assert!(!locked());
    debug_assert!(privilege::is_privileged());
}

/// Emulate flash check error flag
pub unsafe fn has_error() -> u32 {
    debug_assert!(privilege::is_privileged());
    0
}

/// Emulate flash clear error flag
pub unsafe fn clear_error() {
    debug_assert!(privilege::is_privileged());
}

/// Emulate flash busy flag
pub unsafe fn currently_busy() -> bool {
    debug_assert!(privilege::is_privileged());
    false
}

/// Erasing flash sector
pub unsafe fn erase(sector: u32) {
    assert!(!locked());
    debug_assert!(privilege::is_privileged());
    let (begin, size) = SECTORS[sector as usize];
    for i in begin..(begin + size) {
        FLASH.get_mut()[i] = 0xFF;
    }
}

/// Writing flash method
pub unsafe fn write(addr: *mut u32, val: u32) {
    assert!(!locked());
    debug_assert!(privilege::is_privileged());
    #[cfg(test)]
    {
        let attempt = WRITE_COUNT.fetch_add(1, Ordering::SeqCst);
        if attempt == FAIL_AFTER_WRITES.load(Ordering::SeqCst) {
            panic!("simulated power loss during flash programming");
        }
    }
    *addr &= val;
}

/// Program a contiguous byte range while performing the privilege check once.
///
/// The host emulator's flash is ordinary memory. The guest still reaches this
/// routine only from its privileged flash path, while the ptrace emulator
/// continues to enforce MPU permissions for guest RAM. Model flash's 1-to-0
/// programming rule for each touched word and retain per-word power-cut
/// injection, but avoid a ptrace round trip for every programmed word.
pub unsafe fn write_block<F: FnMut(usize) -> u8>(
    start: *mut u8,
    length: usize,
    mut get_byte: F,
) {
    assert!(!locked());
    debug_assert!(privilege::is_privileged());
    if length == 0 {
        return;
    }

    let start_address = start as usize;
    let first_word = start_address & !3;
    let end_address = start_address + length;
    let end_word = (end_address + 3) & !3;
    let mut word_address = first_word;
    while word_address < end_word {
        let word_pointer = word_address as *mut u32;
        let old = read_volatile(word_pointer);
        let mut programmed = old;
        for lane in 0..4 {
            let byte_address = word_address + lane;
            if byte_address >= start_address && byte_address < end_address {
                let index = byte_address - start_address;
                let shift = lane * 8;
                programmed = (programmed & !(0xFF << shift))
                    | ((get_byte(index) as u32) << shift);
            }
        }

        #[cfg(test)]
        {
            let attempt = WRITE_COUNT.fetch_add(1, Ordering::SeqCst);
            if attempt == FAIL_AFTER_WRITES.load(Ordering::SeqCst) {
                panic!("simulated power loss during flash programming");
            }
        }
        write_volatile(word_pointer, old & programmed);
        word_address += 4;
    }
}
