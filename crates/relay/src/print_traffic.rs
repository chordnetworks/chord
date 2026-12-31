//! Prints every packet a relay carries, for someone checking what it can read.
//!
//! Off unless `--print-traffic` asks for it. What two connectors encrypt
//! prints as noise after the addresses and ports the relay needs; anything
//! still readable prints as it is, which is the point, and is also why
//! starting with this on says so loudly.

use std::fmt::Write as _;
use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

use chord_common::IpPacket;
use tracing::warn;

/// Where each packet is printed. Shared by every session.
#[derive(Clone)]
pub struct TrafficPrinter {
    output: Arc<Mutex<dyn Write + Send>>,
}

impl std::fmt::Debug for TrafficPrinter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficPrinter").finish_non_exhaustive()
    }
}

impl TrafficPrinter {
    pub fn new(output: impl Write + Send + 'static) -> Self {
        Self {
            output: Arc::new(Mutex::new(output)),
        }
    }

    pub(crate) fn print(&self, packet: &IpPacket) {
        let printed = in_full(packet);
        // Nobody is left to tell when the output itself is gone, and the
        // relay goes on carrying traffic.
        let _ = self
            .output
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write_all(printed.as_bytes());
    }
}

pub(crate) fn warn_that_it_is_on() {
    warn!(
        "PRINTING EVERY PACKET this relay carries. Whatever the connectors do not encrypt is \
         printed readable, passwords included, and stays wherever this output is kept. Start the \
         relay again without --print-traffic (CHORD_RELAY_PRINT_TRAFFIC) as soon as you have looked"
    );
}

/// One line saying whose packet it is, then every byte of it, then the text in
/// those bytes, each on a line of its own so that a phrase can be searched for.
fn in_full(packet: &IpPacket) -> String {
    let sealed = if packet.is_envelope() {
        ", encrypted by the connectors"
    } else {
        ""
    };
    let mut printed = format!(
        "carried {} to {}, {}, {} bytes{sealed}\n  bytes ",
        packet.source(),
        packet.destination(),
        packet.protocol(),
        packet.len(),
    );
    for byte in packet.as_bytes() {
        let _ = write!(printed, "{byte:02x}");
    }
    printed.push_str("\n  text  ");
    printed.extend(packet.as_bytes().iter().map(|&byte| {
        if byte == b' ' || byte.is_ascii_graphic() {
            char::from(byte)
        } else {
            '.'
        }
    }));
    printed.push('\n');
    printed
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use chord_common::icmp;

    use super::*;

    #[test]
    fn a_packet_prints_whose_it_is_its_bytes_and_the_text_in_them() {
        let packet = icmp::echo_request(
            Ipv4Addr::new(100, 96, 0, 2),
            Ipv4Addr::new(100, 96, 0, 3),
            7,
            1,
            b"hello\n",
        );
        let printed = in_full(&packet);
        assert!(
            printed.starts_with("carried 100.96.0.2 to 100.96.0.3, icmp, 34 bytes\n  bytes 4500"),
            "{printed}"
        );
        assert!(printed.ends_with("hello.\n"), "{printed}");
    }
}
