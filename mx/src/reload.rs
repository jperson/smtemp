//! [`Reloadable`]: a value that is replaced whole when its source is
//! re-read, for the stores that reload on `SIGHUP` (the credentials and
//! sender grants, the recipient authority).
//!
//! Readers take a snapshot ([`Reloadable::current`]) and use it for as
//! long as they need, so a lookup never sees half of one load and half of
//! the next; a reload ([`Reloadable::replace`]) swaps in the new value at
//! once, and readers holding the old one finish with it.

use std::sync::{Arc, RwLock};

/// A value replaced whole on reload. See the module docs.
pub struct Reloadable<T> {
    /// The value currently served.
    current: RwLock<Arc<T>>,
}

impl<T> Reloadable<T> {
    /// Serve `value` until the first [`replace`](Reloadable::replace).
    pub fn new(value: T) -> Self {
        Reloadable {
            current: RwLock::new(Arc::new(value)),
        }
    }

    /// Returns a snapshot of the current value.
    pub fn current(&self) -> Arc<T> {
        // A poisoned lock still holds a complete value: the writer only
        // swaps an `Arc`.
        Arc::clone(&crate::locks::read(&self.current))
    }

    /// Serve `value` from now on.
    ///
    /// Returns the value it replaces.
    pub fn replace(&self, value: T) -> Arc<T> {
        std::mem::replace(&mut *crate::locks::write(&self.current), Arc::new(value))
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for Reloadable<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Reloadable").field(&self.current()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A snapshot taken before a replace keeps the old value; later
    /// snapshots see the new one; replace returns the old one.
    #[test]
    fn snapshots_outlive_a_replace() {
        let value = Reloadable::new(1);
        let before = value.current();
        assert_eq!(*value.replace(2), 1);
        assert_eq!(*before, 1);
        assert_eq!(*value.current(), 2);
    }
}
