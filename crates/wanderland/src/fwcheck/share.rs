//! Which connections get a test where not all can: the tests of a second and
//! those that wait at once are limited (the firewall and the BPF map of the
//! answers have to bear them), and one device that opens very many
//! connections leaves something to the others.
//!
//! A device gets what is free; the last fifth only devices that have little.
//! (No fixed limit per device: what gets no test passes unchecked, so a
//! device alone has nearly all of them.)

use std::collections::HashMap;

/// The most tests a second of one breakout.
pub const RATE: usize = 500;
/// A device with fewer tests than this in the second has little.
const LITTLE_RATE: usize = 10;
/// A device with fewer tests than this waiting has little.
const LITTLE_WAITING: usize = 32;

/// Whether a device that has `own` of the `all` in use gets one more of the
/// `most` there are: the last fifth where it has less than `little`.
fn gets(all: usize, most: usize, own: usize, little: usize) -> bool {
    all < most && (all < most / 5 * 4 || own < little)
}

/// Whether a device gets one more place among the `most` tests that wait:
/// `all` wait, `own` counts those of the device (only called where it
/// matters).
pub fn waits(all: usize, most: usize, own: impl FnOnce() -> usize) -> bool {
    if all < most / 5 * 4 {
        return true;
    }
    all < most && gets(all, most, own(), LITTLE_WAITING)
}

/// The tests of one breakout in the current second.
#[derive(Debug, Default)]
pub struct Rate {
    second: u64,
    all: usize,
    devices: HashMap<[u8; 6], usize>,
}

impl Rate {
    /// Takes one test of the `second` for `device`; false: it gets none.
    pub fn take(&mut self, device: [u8; 6], second: u64) -> bool {
        if self.second != second {
            self.second = second;
            self.all = 0;
            self.devices.clear();
        }
        let own = self.devices.get(&device).copied().unwrap_or(0);
        if !gets(self.all, RATE, own, LITTLE_RATE) {
            return false;
        }
        self.all += 1;
        self.devices.insert(device, own + 1);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(n: u8) -> [u8; 6] {
        [2, 0, 0, 0, 0, n]
    }

    /// How many of `wanted` tests `device` gets.
    fn got(rate: &mut Rate, device: [u8; 6], second: u64, wanted: usize) -> usize {
        (0..wanted).filter(|_| rate.take(device, second)).count()
    }

    #[test]
    fn a_device_that_opens_many_leaves_tests_to_the_others() {
        let mut rate = Rate::default();
        // Alone it has all but the last fifth (and takes nothing of that,
        // as it has much).
        assert_eq!(got(&mut rate, device(1), 7, 10_000), 400);
        // The others have their tests in the same second, each a few.
        for n in 2..=11 {
            assert_eq!(got(&mut rate, device(n), 7, 100), LITTLE_RATE, "{n}");
        }
        // All gone; the next second starts anew, for the first one too.
        assert_eq!(got(&mut rate, device(12), 7, 1), 0);
        assert_eq!(got(&mut rate, device(12), 8, 1), 1);
        assert_eq!(got(&mut rate, device(1), 8, 10_000), 399);
        assert!(rate.devices.len() <= RATE);
    }

    #[test]
    fn a_device_whose_tests_wait_leaves_places_to_the_others() {
        let never = || -> usize { panic!("counted without need") };
        assert!(waits(0, 4096, never));
        assert!(waits(3275, 4096, never));
        // The last fifth: only where few of its tests wait.
        assert!(!waits(3276, 4096, || 3276));
        assert!(!waits(3276, 4096, || LITTLE_WAITING));
        assert!(waits(3276, 4096, || LITTLE_WAITING - 1));
        assert!(waits(4095, 4096, || 0));
        assert!(!waits(4096, 4096, never));
    }
}
