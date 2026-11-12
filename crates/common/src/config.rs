//! Configuration values shared by both binaries.

use std::fmt;
use std::net::SocketAddr;

use crate::error::ConfigError;

/// The address of a Chord server as configured: `https://host[:port]`, not yet
/// looked up.
///
/// Kept apart from [`HttpsEndpoint`] because a name must be resolved afresh
/// every time it is dialled — that is what lets Chord move a server, add a
/// region or fail over as a DNS change. A configuration document therefore
/// carries `HttpsUrl`s, and an address is only ever looked up at the moment
/// of connecting.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HttpsUrl {
    host: String,
    port: u16,
}

impl HttpsUrl {
    /// Parses `https://host[:port]`, defaulting to port 443. No path, no
    /// query, no other scheme.
    pub fn parse(url: &str) -> Result<Self, ConfigError> {
        let invalid = |reason: &str| ConfigError::InvalidHttpsEndpoint {
            endpoint: url.to_owned(),
            reason: reason.to_owned(),
        };

        let authority = url
            .strip_prefix("https://")
            .ok_or_else(|| invalid("must start with https://"))?;
        let authority = authority.trim_end_matches('/');
        if authority.is_empty() || authority.contains('/') {
            return Err(invalid("expected https://host[:port] with no path"));
        }

        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => {
                let port = port
                    .parse::<u16>()
                    .map_err(|_| invalid("port is not a number"))?;
                (host, port)
            }
            None => (authority, 443),
        };
        if host.is_empty() || host.contains(char::is_whitespace) {
            return Err(invalid("host is empty or contains spaces"));
        }

        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Looks the host up now, for one connection attempt.
    pub fn resolve(&self) -> Result<HttpsEndpoint, ConfigError> {
        let address = std::net::ToSocketAddrs::to_socket_addrs(&(self.host.as_str(), self.port))
            .map_err(|error| ConfigError::InvalidHttpsEndpoint {
                endpoint: self.to_string(),
                reason: format!("cannot resolve host: {error}"),
            })?
            .next()
            .ok_or_else(|| ConfigError::InvalidHttpsEndpoint {
                endpoint: self.to_string(),
                reason: "host resolved to no addresses".to_owned(),
            })?;
        Ok(HttpsEndpoint {
            host: self.host.clone(),
            address,
        })
    }
}

impl std::str::FromStr for HttpsUrl {
    type Err = ConfigError;

    fn from_str(url: &str) -> Result<Self, Self::Err> {
        Self::parse(url)
    }
}

impl fmt::Display for HttpsUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "https://{}:{}", self.host, self.port)
    }
}

/// A server the agent is about to connect to over TLS — the relay, or the
/// certificate authority: a host name for TLS and the address it resolved
/// to. The relay is reached over UDP (QUIC) and the others over TCP; both
/// use the same host and port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsEndpoint {
    host: String,
    address: SocketAddr,
}

impl HttpsEndpoint {
    /// Parses `https://host[:port]` and resolves it, in one step.
    pub fn parse(endpoint: &str) -> Result<Self, ConfigError> {
        HttpsUrl::parse(endpoint)?.resolve()
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    /// The name to present in TLS (SNI) and to verify the relay's
    /// certificate against. `None` when the relay was given as an IP
    /// literal: certificate name checking only understands DNS names, so
    /// for an IP endpoint the certificate chain is verified but not its
    /// subject. A pinned self-signed certificate is still enforced.
    pub fn server_name(&self) -> Option<&str> {
        if self.host.parse::<std::net::IpAddr>().is_ok() {
            None
        } else {
            Some(&self.host)
        }
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

impl fmt::Display for HttpsEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "https://{}:{}", self.host, self.address.port())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ip_endpoint_with_default_port() {
        let endpoint = HttpsEndpoint::parse("https://127.0.0.1").unwrap();
        assert_eq!(endpoint.host(), "127.0.0.1");
        assert_eq!(endpoint.address(), "127.0.0.1:443".parse().unwrap());
    }

    #[test]
    fn parses_explicit_port_and_trailing_slash() {
        let endpoint = HttpsEndpoint::parse("https://127.0.0.1:4433/").unwrap();
        assert_eq!(endpoint.address().port(), 4433);
    }

    #[test]
    fn server_name_is_only_set_for_dns_hosts() {
        assert_eq!(
            HttpsEndpoint::parse("https://127.0.0.1")
                .unwrap()
                .server_name(),
            None
        );
        assert_eq!(
            HttpsEndpoint::parse("https://localhost")
                .unwrap()
                .server_name(),
            Some("localhost")
        );
    }

    #[test]
    fn a_url_is_parsed_without_being_looked_up() {
        // A name that cannot resolve still parses: looking it up is a separate
        // step, taken when connecting.
        let url = HttpsUrl::parse("https://relay.invalid:4433").unwrap();
        assert_eq!(url.host(), "relay.invalid");
        assert_eq!(url.port(), 4433);
        assert_eq!(url.to_string(), "https://relay.invalid:4433");
        assert!(url.resolve().is_err());
        assert!(HttpsUrl::parse("https://:4433").is_err());
    }

    #[test]
    fn rejects_non_https_and_paths() {
        assert!(HttpsEndpoint::parse("http://127.0.0.1").is_err());
        assert!(HttpsEndpoint::parse("https://127.0.0.1/relay").is_err());
        assert!(HttpsEndpoint::parse("https://127.0.0.1:notaport").is_err());
    }
}
