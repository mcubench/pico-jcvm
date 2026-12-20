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

//! Functions describing the low-level working of the MPU

use libc;
use spin::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use {emulator, privilege, RAM};

static SETUP: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug)]
struct Region {
    start: usize,
    size: usize,
    writable: bool,
    executable: bool,
    sub_region_disable: Option<[bool; 8]>,
}

static REGIONS: Mutex<[Region; 8]> = Mutex::new(
    [Region {
        start: 0,
        size: 0,
        writable: true,
        executable: true,
        sub_region_disable: None,
    }; 8],
);

/// Check addr is in an allowed region
/// This function being executed inside other preempted functions, trying to call eg. println!
/// will cause a deadlock.
fn protection_at(regions: &[Region], address: usize, privileged: bool) -> i32 {
    let mut final_prot = libc::PROT_NONE;
    for reg in regions.iter() {
        let end = reg.start.saturating_add(reg.size);
        if reg.start <= address && address < end {
            if reg.sub_region_disable.is_some() {
                return libc::PROT_NONE; // SRD is not implemented yet
            }
            // Only highest-numbered region takes effect.
            final_prot = libc::PROT_READ;
            if reg.writable {
                final_prot |= libc::PROT_WRITE;
            }
            if reg.executable {
                final_prot |= libc::PROT_EXEC;
            }
        }
    }
    if privileged {
        final_prot = libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;
    }
    final_prot
}

pub fn allows_addr(addr: *const u8) -> i32 {
    // Privileged accesses bypass the MPU entirely. Check this before taking
    // the region lock: a guest fault can interrupt a privileged region update
    // while that lock is held, and must still be permitted to access RAM.
    if privilege::is_privileged() {
        return libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC;
    }
    match REGIONS.try_lock() {
        Some(regions) => protection_at(&*regions, addr as usize, false),
        None => libc::PROT_NONE, // fail if unable to recover regions
    }
}

/// Return the effective protection when every byte in this 4 KiB page has
/// the same MPU permissions. `None` means the page contains an MPU boundary
/// and must be opened for only one instruction before being locked again.
pub fn uniform_page_protection(addr: *const u8) -> Option<i32> {
    if privilege::is_privileged() {
        return Some(libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC);
    }
    let regions = REGIONS.try_lock()?;
    uniform_page_protection_in(&*regions, addr as usize, false)
}

/// Describe MPU regions covering an address for opt-in emulator diagnostics.
pub fn describe_address(addr: *const u8) -> String {
    match REGIONS.try_lock() {
        Some(regions) => {
            let address = addr as usize;
            let mut description = String::new();
            for (index, region) in regions.iter().enumerate() {
                let end = region.start.saturating_add(region.size);
                if region.size != 0 && region.start <= address && address < end {
                    use std::fmt::Write;
                    let _ = write!(
                        description,
                        " r{}=[{:#x},{:#x}) w={} x={};",
                        index,
                        region.start,
                        end,
                        region.writable,
                        region.executable
                    );
                }
            }
            if description.is_empty() {
                " no matching MPU region".to_string()
            } else {
                description
            }
        }
        None => " MPU region registry busy".to_string(),
    }
}

fn uniform_page_protection_in(
    regions: &[Region],
    address: usize,
    privileged: bool,
) -> Option<i32> {
    let page_start = address & !0xFFF;
    let page_end = page_start.checked_add(0x1000)?;
    let protection = protection_at(regions, page_start, privileged);

    for region in regions.iter() {
        let end = region.start.checked_add(region.size)?;
        for boundary in [region.start, end].iter() {
            if page_start < *boundary
                && *boundary < page_end
                && protection_at(regions, *boundary, privileged) != protection
            {
                return None;
            }
        }
    }
    Some(protection)
}

/// Apply effective unprivileged permissions to all whole RAM pages and leave
/// mixed-permission pages inaccessible for instruction-level checking.
pub fn refresh_ram_page_protections() {
    let regions = match REGIONS.try_lock() {
        Some(regions) => regions,
        None => {
            let (ram_start, ram_length) = unsafe {
                (RAM.get().as_ptr() as *mut _, RAM.get().len())
            };
            unsafe {
                libc::mprotect(ram_start, ram_length, libc::PROT_NONE);
            }
            return;
        }
    };
    let (base, page_count) = unsafe {
        (RAM.get().as_ptr() as usize, RAM.get().len() / 0x1000)
    };
    let mut run_start = 0usize;
    let mut run_protection = uniform_page_protection_in(&*regions, base, false)
        .unwrap_or(libc::PROT_NONE);

    for page in 1..=page_count {
        let protection = if page == page_count {
            None
        } else {
            Some(
                uniform_page_protection_in(&*regions, base + page * 0x1000, false)
                    .unwrap_or(libc::PROT_NONE),
            )
        };
        if protection != Some(run_protection) {
            let result = unsafe {
                libc::mprotect(
                    (base + run_start * 0x1000) as *mut _,
                    (page - run_start) * 0x1000,
                    run_protection,
                )
            };
            if result != 0 {
                unsafe {
                    libc::mprotect(
                        base as *mut _,
                        page_count * 0x1000,
                        libc::PROT_NONE,
                    );
                }
                return;
            }
            if let Some(next_protection) = protection {
                run_start = page;
                run_protection = next_protection;
            }
        }
    }
}

/// Set SETUP to true and assert it was to false beforehand
pub unsafe fn setup() {
    assert!(!SETUP.fetch_or(true, Ordering::SeqCst));
}

/// Set SETUP to false and assert it was to true beforehand
pub unsafe fn deinitialize() {
    assert!(SETUP.fetch_and(false, Ordering::SeqCst));
}

/// Set unpriviledged MPU region
pub unsafe fn set_unprivileged_region(
    region: usize,
    start: *const u8,
    size: usize,
    writable: bool,
    executable: bool,
    sub_region_disable: Option<[bool; 8]>,
) {
    assert!(SETUP.load(Ordering::SeqCst));
    assert_eq!(
        sub_region_disable, None,
        "SRD bits aren't tested yet, don't use them"
    );
    let mut r = REGIONS.try_lock().unwrap();
    r[region] = Region {
        start: start as usize,
        size,
        writable,
        executable,
        sub_region_disable,
    };
    drop(r);
    emulator::reset_ram_page_protections();
}

#[cfg(test)]
use speculate::speculate;

#[cfg(test)]
use std::ptr::null_mut;
#[cfg(test)]
use tools;

#[cfg(test)]
speculate! {
    describe "mpu_ll_" {

        before {
            let _lock = emulator::one_test_at_a_time();
            unsafe { mpu_ll::setup(); }
            let _autodeinit = tools::run_on_drop(Box::new(|| unsafe { mpu_ll::deinitialize() }));
        }

        #[should_panic(expected = "assertion failed: !SETUP.fetch")]
        it "refuses initializing twice" {
            unsafe { mpu_ll::setup(); }
        }

        it "allows RW access to RAM when privileged" {
            emulator::run(|| {
                unsafe {
                    RAM.get_mut()[0] = 42;
                    assert_eq!(RAM.get()[0], 42);
                }
            });
        }

        it "allows privileged access when the region registry is busy" {
            emulator::run(|| {
                let _regions = REGIONS.lock();
                unsafe {
                    let page = RAM.get().as_ptr() as *mut _;
                    assert_eq!(libc::mprotect(page, 0x1000, libc::PROT_NONE), 0);
                    RAM.get_mut()[0] = 42;
                    assert_eq!(RAM.get()[0], 42);
                }
            });
        }

        #[should_panic(expected = "offset 0x2a")]
        it "disallows write-access to RAM when unprivileged" {
            emulator::run(|| {
                unsafe {
                    privilege::drop(null_mut());
                    RAM.get_mut()[42] = 12;
                }
            });
        }

        it "allows RW access out of the mprotected region, even if inside the same page" {
            emulator::run(|| {
                unsafe {
                    mpu_ll::set_unprivileged_region(0, &RAM.get()[0], 128, true, false, None);
                    mpu_ll::set_unprivileged_region(1, &RAM.get()[32], 32, false, false, None);
                    privilege::drop(null_mut());
                    RAM.get_mut()[31] = 42;
                    RAM.get_mut()[64] = 24;
                    assert_eq!(RAM.get()[31] + RAM.get()[64], 66);
                }
            });
        }

        #[should_panic(expected = "offset 0x20")]
        it "relocks a page after an authorized write before denying a protected subregion" {
            emulator::run(|| {
                unsafe {
                    mpu_ll::set_unprivileged_region(0, &RAM.get()[0], 128, true, false, None);
                    mpu_ll::set_unprivileged_region(1, &RAM.get()[32], 32, false, false, None);
                    privilege::drop(null_mut());

                    // This opens the host page to read/write for one
                    // single-stepped access. The adjacent region is read-only
                    // and must remain protected even though it shares a page.
                    RAM.get_mut()[0] = 42;
                    RAM.get_mut()[32] = 12;
                }
            });
        }

        #[should_panic(expected = "offset 0x20")]
        it "invalidates a cached uniform page after an MPU region update" {
            emulator::run(|| {
                unsafe {
                    mpu_ll::set_unprivileged_region(0, &RAM.get()[0], 0x1000, true, false, None);
                    privilege::drop(null_mut());
                    RAM.get_mut()[0] = 42;

                    // Adding a read-only subregion changes the permissions of
                    // a page that was cached as uniformly read/write.
                    mpu_ll::set_unprivileged_region(1, &RAM.get()[32], 32, false, false, None);
                    RAM.get_mut()[32] = 12;
                }
            });
        }

        #[should_panic(expected = "offset 0x0")]
        it "invalidates cached pages when privileges are dropped" {
            emulator::run(|| {
                unsafe {
                    RAM.get_mut()[0] = 42;
                    privilege::drop(null_mut());
                    RAM.get_mut()[0] = 12;
                }
            });
        }

        #[should_panic(expected = "offset 0x3")]
        it "disallows write access to RAM when configured" {
            unsafe { println!("RAM is at {:?}", &RAM.get()[0] as *const _) };
            emulator::run(|| {
                unsafe {
                    println!("before setting unpriv region");
                    mpu_ll::set_unprivileged_region(0, &RAM.get()[0], 32, false, false, None);
                    privilege::drop(null_mut());
                    println!("after setting unpriv region");
                    RAM.get_mut()[3] = 42;
                }
            });
        }

        #[should_panic(expected = "offset 0x20")]
        it "doesn't allow off-by-one lower bound" {
            emulator::run(|| {
                unsafe {
                    mpu_ll::set_unprivileged_region(0, &RAM.get()[32], 32, false, false, None);
                    privilege::drop(null_mut());
                    RAM.get_mut()[32] = 42;
                }
            });
        }

        #[should_panic(expected = "offset 0x3f")]
        it "doesn't allow off-by-one upper bound" {
            emulator::run(|| {
                unsafe {
                    mpu_ll::set_unprivileged_region(0, &RAM.get()[32], 32, false, false, None);
                    privilege::drop(null_mut());
                    RAM.get_mut()[63] = 42;
                }
            });
        }
    }
}
