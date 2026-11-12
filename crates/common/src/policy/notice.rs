//! Telling a machine that a packet it sent was refused.
//!
//! A refused packet is thrown away. A machine told nothing waits: its
//! connection hangs until it times out, which looks the same as a network
//! fault. [`RefusalNotices`] builds the message that makes it fail at once
//! instead, and rations how many are sent. The relay keeps one for each
//! session, beside the session's [`PacketFilter`](super::PacketFilter).
//!
//! The message says only that the packet was stopped on purpose. It is the
//! same whatever the reason, and whether or not any machine has the address
//! the packet was for, so it tells its reader nothing about what else is in
//! the network.

use std::time::{Duration, Instant};

use crate::icmp;
use crate::ip::{OverlayAddress, OverlayNetwork};
use crate::packet::IpPacket;

/// The most notices one connector is sent in a second. Enough that each of a
/// person's failed attempts is answered, and few enough that a machine
/// sending refused packets as fast as it can gets a trickle back and costs
/// whoever answers it next to nothing.
const MOST_IN_A_SECOND: u32 = 10;

/// The notices one connector is sent about its refused packets.
#[derive(Debug)]
pub struct RefusalNotices {
    /// The relay's own address in the connector's network. Every notice
    /// comes from it.
    from: OverlayAddress,
    /// When the second now being counted began. `None` until the first
    /// refused packet.
    second_began: Option<Instant>,
    sent_this_second: u32,
}

impl RefusalNotices {
    /// Notices for a connector in `network`.
    pub fn new(network: OverlayNetwork) -> Self {
        Self {
            from: network.gateway(),
            second_began: None,
            sent_this_second: 0,
        }
    }

    /// The notice to send the connector about `refused`, a packet of its
    /// that was refused. `None` where it is to be told nothing: this
    /// second's notices are used up, or the packet is one that is never
    /// answered, as [`icmp::administratively_prohibited`] explains.
    ///
    /// The notice goes to the packet's source. That it is the connector's
    /// own address is for the caller to have checked.
    pub fn notice_for(&mut self, refused: &IpPacket, now: Instant) -> Option<IpPacket> {
        self.start_a_new_second_if_one_has_passed(now);
        if self.sent_this_second == MOST_IN_A_SECOND {
            return None;
        }
        let notice = icmp::administratively_prohibited(refused, self.from.as_ipv4())?;
        self.sent_this_second += 1;
        Some(notice)
    }

    fn start_a_new_second_if_one_has_passed(&mut self, now: Instant) {
        let in_the_second_being_counted = self
            .second_began
            .is_some_and(|began| now.saturating_duration_since(began) < Duration::from_secs(1));
        if !in_the_second_being_counted {
            self.second_began = Some(now);
            self.sent_this_second = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const RELAY: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 1);
    const WEB: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 2);
    const DB: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 3);

    fn notices() -> RefusalNotices {
        let acme =
            OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap();
        RefusalNotices::new(acme)
    }

    /// A ping from `web-1` to `db-1`, which stands for any refused packet:
    /// the notice is the same whatever was refused, and why.
    fn refused_packet() -> IpPacket {
        icmp::echo_request(WEB, DB, 7, 1, b"anyone?")
    }

    /// How many of `tries` refused packets are answered at `now`.
    fn answered(notices: &mut RefusalNotices, tries: u32, now: Instant) -> u32 {
        let refused = refused_packet();
        let mut answered = 0;
        for _ in 0..tries {
            if notices.notice_for(&refused, now).is_some() {
                answered += 1;
            }
        }
        answered
    }

    #[test]
    fn the_sender_is_told_from_the_relays_own_address_in_its_network() {
        let refused = refused_packet();

        let notice = notices().notice_for(&refused, Instant::now()).unwrap();

        assert_eq!(notice.source(), RELAY);
        assert_eq!(notice.destination(), WEB);
        assert_eq!(
            notice,
            icmp::administratively_prohibited(&refused, RELAY).unwrap(),
            "the notice is the report that the packet was stopped on purpose"
        );
    }

    #[test]
    fn only_so_many_are_sent_in_a_second_and_the_next_second_starts_afresh() {
        let mut notices = notices();
        let start = Instant::now();
        let almost_a_second_later = start + Duration::from_millis(999);
        let a_second_later = start + Duration::from_secs(1);

        assert_eq!(
            answered(&mut notices, 3 * MOST_IN_A_SECOND, start),
            MOST_IN_A_SECOND
        );
        assert_eq!(
            answered(&mut notices, 1, almost_a_second_later),
            0,
            "the second being counted has not passed"
        );
        assert_eq!(
            answered(&mut notices, 3 * MOST_IN_A_SECOND, a_second_later),
            MOST_IN_A_SECOND
        );
    }

    /// Otherwise a machine could send packets that are never answered until
    /// nothing was left for the one that should be.
    #[test]
    fn a_packet_that_is_never_answered_uses_up_none_of_the_seconds_notices() {
        let mut notices = notices();
        let now = Instant::now();
        // A notice is itself a packet that must never be answered with one.
        let never_answered = notices.notice_for(&refused_packet(), now).unwrap();

        for _ in 0..(3 * MOST_IN_A_SECOND) {
            assert!(notices.notice_for(&never_answered, now).is_none());
        }

        assert_eq!(
            answered(&mut notices, 3 * MOST_IN_A_SECOND, now),
            MOST_IN_A_SECOND - 1,
            "all but the one notice already sent"
        );
    }
}
