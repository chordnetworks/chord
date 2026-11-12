//! This machine's own copy of its policy, applied to what it sends.
//!
//! The relay's copy is the one that decides: this machine is not Chord's, and
//! what runs on it proves nothing. This copy keeps it from sending what the
//! relay would only refuse. A refused packet never leaves the machine, and
//! the program that sent it is told at once, with the same notice the relay
//! would have sent, so it fails the same way whichever copy refused it.
//!
//! The check is the relay's own [`PacketFilter`], so the two copies cannot
//! come to mean different things. It runs in the same order as at the relay:
//! the source must be this machine's address, then the policy is asked.
//!
//! An agent started with `--relay` can run before any configuration has said
//! what is allowed. Until one does, nothing is refused here and the relay
//! decides alone.

use std::sync::Arc;
use std::time::Instant;

use chord_common::{
    ConnectorPolicy, IpPacket, OverlayAddress, OverlayNetwork, PacketFilter, RefusalNotices,
};
use tracing::{debug, info};

use crate::desired_state::ConfigurationWatch;

/// What becomes of a packet this machine is sending.
#[derive(Debug, PartialEq, Eq)]
pub enum Outgoing {
    /// Send it on, into the tunnel.
    Send,
    /// Throw it away, and write the notice back into the interface, where
    /// there is one.
    Refused { notice: Option<IpPacket> },
}

/// The policy this machine is held to, as the configuration in force says.
#[derive(Debug)]
pub struct LocalPolicy {
    /// This machine's overlay address. A packet's source must be it, or an
    /// address behind this machine that its policy says it fronts.
    own: OverlayAddress,
    configuration: ConfigurationWatch,
    /// `None` until a configuration says what is allowed.
    enforcing: Option<Enforcing>,
}

#[derive(Debug)]
struct Enforcing {
    filter: PacketFilter,
    notices: RefusalNotices,
}

impl LocalPolicy {
    /// The policy of the machine at `own`, followed from `configuration`.
    pub fn new(own: OverlayAddress, configuration: ConfigurationWatch) -> Self {
        let mut local = Self {
            own,
            configuration,
            enforcing: None,
        };
        local.follow_configuration();
        local
    }

    /// Takes up the policy of the configuration now in force. Called when a
    /// newer one is applied, which is how a deleted binding stops this
    /// machine within a second, before any relay has heard of it.
    pub fn follow_configuration(&mut self) {
        let in_force = self.configuration.borrow().as_ref().map(|configuration| {
            (
                configuration.overlay_network(),
                Arc::new(configuration.policy().clone()),
            )
        });
        // A configuration, once applied, is only ever replaced by a newer
        // one, so there is never none to go back to.
        if let Some((network, policy)) = in_force {
            self.enforce(network, policy);
        }
    }

    /// Judges a packet this machine is sending into the overlay.
    pub fn check_outgoing(&mut self, packet: &IpPacket, now: Instant) -> Outgoing {
        let Some(enforcing) = &mut self.enforcing else {
            return Outgoing::Send;
        };
        let source = packet.source();
        let own_or_fronted =
            source == self.own.as_ipv4() || enforcing.filter.policy().fronts(source);
        if !own_or_fronted {
            // The relay would refuse it as spoofed. A notice goes to the
            // address a packet names as its source, which here is not ours.
            debug!(
                ?packet,
                "not sent: its source is neither this machine's address nor one behind it"
            );
            return Outgoing::Refused { notice: None };
        }
        let Err(refusal) = enforcing.filter.check_sent(packet, now) else {
            return Outgoing::Send;
        };
        debug!(
            dst = %packet.destination(),
            protocol = %packet.protocol(),
            transport = ?packet.transport().ok(),
            ?refusal,
            "not sent: this machine's policy refuses it"
        );
        let notice = enforcing.notices.notice_for(packet, now);
        if notice.is_some() {
            info!(dst = %packet.destination(), ?refusal, "refused a packet from this machine, and told it so");
        }
        Outgoing::Refused { notice }
    }

    /// Notes a packet the tunnel delivered to this machine, so its answers
    /// are recognised as answers when it sends them.
    pub fn note_incoming(&mut self, packet: &IpPacket, now: Instant) {
        if let Some(enforcing) = &mut self.enforcing {
            enforcing.filter.note_delivered(packet, now);
        }
    }

    fn enforce(&mut self, network: OverlayNetwork, policy: Arc<ConnectorPolicy>) {
        match &mut self.enforcing {
            Some(enforcing) => enforcing.filter.reconfigure(network, policy),
            None => {
                self.enforcing = Some(Enforcing {
                    filter: PacketFilter::new(network, policy),
                    notices: RefusalNotices::new(network),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use chord_common::{Grant, GrantProtocol, PortRange, icmp};
    use tokio::sync::watch;

    use super::*;

    const RELAY: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 1);
    const WEB: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 2);
    const DB: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 3);
    const BYSTANDER: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 4);

    fn acme() -> OverlayNetwork {
        OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap()
    }

    /// `web-1`'s policy, followed from a configuration that has not arrived.
    fn web_without_configuration() -> LocalPolicy {
        let (_sender, configuration) = watch::channel(None);
        LocalPolicy::new(OverlayAddress::new(WEB), configuration)
    }

    /// `web-1`, which may reach TCP 5432 on `db-1` and may be pinged by it.
    fn web() -> LocalPolicy {
        let mut web = web_without_configuration();
        web.enforce(acme(), Arc::new(web_policy()));
        web
    }

    fn web_policy() -> ConnectorPolicy {
        let db = OverlayAddress::new(DB);
        ConnectorPolicy::new(
            vec![
                Grant::new(
                    db,
                    GrantProtocol::Tcp,
                    vec![PortRange::new(5432, 5432).unwrap()],
                )
                .unwrap(),
            ],
            vec![Grant::new(db, GrantProtocol::Icmp, vec![]).unwrap()],
        )
    }

    /// A TCP segment opening a connection from `source` to `destination` on
    /// `port`.
    fn opening(source: Ipv4Addr, destination: Ipv4Addr, port: u16) -> IpPacket {
        const SYN: u8 = 0x02;
        let mut segment = vec![0u8; 20];
        segment[0..2].copy_from_slice(&40_000_u16.to_be_bytes());
        segment[2..4].copy_from_slice(&port.to_be_bytes());
        segment[12] = 0x50;
        segment[13] = SYN;
        let mut bytes = vec![0u8; 20];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&40_u16.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&source.octets());
        bytes[16..20].copy_from_slice(&destination.octets());
        bytes.extend_from_slice(&segment);
        IpPacket::parse(bytes.into()).unwrap()
    }

    #[test]
    fn what_the_policy_permits_is_sent() {
        let mut web = web();

        assert_eq!(
            web.check_outgoing(&opening(WEB, DB, 5432), Instant::now()),
            Outgoing::Send
        );
        assert_eq!(
            web.check_outgoing(&icmp::echo_request(WEB, RELAY, 1, 1, b""), Instant::now()),
            Outgoing::Send,
            "the relay's own address needs no binding"
        );
    }

    /// The machine hears exactly what it would have heard from the relay.
    #[test]
    fn what_the_policy_refuses_is_not_sent_and_the_machine_is_told() {
        let mut web = web();
        let refused = opening(WEB, DB, 5433);

        let outcome = web.check_outgoing(&refused, Instant::now());

        assert_eq!(
            outcome,
            Outgoing::Refused {
                notice: icmp::administratively_prohibited(&refused, RELAY)
            }
        );
        assert!(matches!(
            web.check_outgoing(&opening(WEB, BYSTANDER, 22), Instant::now()),
            Outgoing::Refused { notice: Some(_) }
        ));
    }

    #[test]
    fn a_packet_from_another_address_is_not_sent_and_nobody_is_told() {
        let mut web = web();

        assert_eq!(
            web.check_outgoing(&opening(BYSTANDER, DB, 5432), Instant::now()),
            Outgoing::Refused { notice: None }
        );
    }

    /// The answer of a machine behind `web-1`, which the kernel forwards into
    /// the interface, goes out once `web-1`'s document says it fronts that
    /// address and something asked.
    #[test]
    fn an_answer_from_behind_this_machine_is_sent_where_its_policy_fronts_it() {
        let mut web = web_without_configuration();
        let behind: Ipv4Addr = Ipv4Addr::new(10, 0, 5, 20);
        let db = OverlayAddress::new(DB);
        web.enforce(
            acme(),
            Arc::new(ConnectorPolicy::new(
                vec![],
                vec![
                    Grant::behind(
                        db,
                        "10.0.5.0/24".parse().unwrap(),
                        GrantProtocol::Icmp,
                        vec![],
                    )
                    .unwrap(),
                ],
            )),
        );
        let now = Instant::now();
        let request = icmp::echo_request(DB, behind, 9, 1, b"");
        let answer = icmp::echo_reply(&request).unwrap();
        web.note_incoming(&request, now);

        assert_eq!(web.check_outgoing(&answer, now), Outgoing::Send);
        let from_beside = icmp::echo_reply(&icmp::echo_request(
            DB,
            Ipv4Addr::new(10, 0, 6, 1),
            9,
            1,
            b"",
        ))
        .unwrap();
        assert_eq!(
            web.check_outgoing(&from_beside, now),
            Outgoing::Refused { notice: None },
            "an address this machine does not front is not one it may send from"
        );
    }

    /// A ping `db-1` may send arrives first, so `web-1`'s answer to it is one.
    #[test]
    fn an_answer_to_what_arrived_is_sent() {
        let mut web = web();
        let now = Instant::now();
        let request = icmp::echo_request(DB, WEB, 9, 1, b"");
        let answer = icmp::echo_reply(&request).unwrap();
        assert!(matches!(
            web.check_outgoing(&answer, now),
            Outgoing::Refused { .. }
        ));

        web.note_incoming(&request, now);

        assert_eq!(web.check_outgoing(&answer, now), Outgoing::Send);
    }

    /// A newer configuration takes effect at once, without restarting.
    #[test]
    fn a_newer_policy_is_followed_at_once() {
        let mut web = web();
        assert_eq!(
            web.check_outgoing(&opening(WEB, DB, 5432), Instant::now()),
            Outgoing::Send
        );

        web.enforce(acme(), Arc::new(ConnectorPolicy::none()));

        assert!(matches!(
            web.check_outgoing(&opening(WEB, DB, 5432), Instant::now()),
            Outgoing::Refused { .. }
        ));
    }

    /// With no configuration there is nothing to hold the machine to, so the
    /// relay decides alone.
    #[test]
    fn before_any_configuration_nothing_is_refused_here() {
        let mut web = web_without_configuration();

        assert_eq!(
            web.check_outgoing(&opening(WEB, BYSTANDER, 22), Instant::now()),
            Outgoing::Send
        );
        assert_eq!(
            web.check_outgoing(&opening(BYSTANDER, DB, 22), Instant::now()),
            Outgoing::Send
        );
    }
}
