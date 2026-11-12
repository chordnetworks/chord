//! Deciding what to do with a document's generation.
//!
//! Generations only ever go up, per connector. An agent never moves backwards
//! because an old delivery turned up late, and rolling back to an earlier
//! configuration is a *new* generation whose content happens to match an old
//! one — so the number on its own always says which document is newer.
//!
//! ```text
//! applied 101:   receive 99  → stale, ignored
//!                receive 101 → already applied, acknowledged again
//!                receive 102 → newer, validated and applied
//! ```

/// How a received generation relates to the one an agent has applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// Older than what is applied: ignore it.
    Stale,
    /// The one already applied: acknowledge it again, change nothing.
    AlreadyApplied,
    /// Newer than what is applied, or the first one ever: apply it.
    Newer,
}

/// Classifies `received` against `applied`, the generation in force, if any.
pub fn classify(applied: Option<u64>, received: u64) -> Delivery {
    match applied {
        Some(applied) if received < applied => Delivery::Stale,
        Some(applied) if received == applied => Delivery::AlreadyApplied,
        // Nothing applied yet, or something older: either way this is news.
        None | Some(_) => Delivery::Newer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generations_only_move_forwards() {
        assert_eq!(classify(Some(101), 99), Delivery::Stale);
        assert_eq!(classify(Some(101), 101), Delivery::AlreadyApplied);
        assert_eq!(classify(Some(101), 102), Delivery::Newer);
        assert_eq!(classify(None, 1), Delivery::Newer);
    }
}
