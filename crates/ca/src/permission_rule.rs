//! The cases the rule that turns permissions into grants is held to, in
//! both places it lives.
//!
//! `chord ca sign` applies the rule in Rust ([`crate::permissions`]), and
//! Chord's hosted control plane applies it in SQL. Each place has a test that
//! runs every case below through its own code and compares the grants it
//! gives each end with the grants written here, so a change to one place
//! that is not made to the other fails a test. The control plane is not in
//! this repository, so this module is public: its test reads the cases from
//! this crate. It is plain data, with no types from either side.
//!
//! Every case is between two connectors in one network, `web-1` and `db-1`.

/// One of the two connectors in every case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    Web,
    Db,
}

impl End {
    /// Its name in a permissions file. The control plane's test has no file.
    pub fn name(self) -> &'static str {
        match self {
            Self::Web => "web-1",
            Self::Db => "db-1",
        }
    }
}

/// One permission, from one end to the other.
#[derive(Debug, Clone, Copy)]
pub struct Permission {
    pub from: End,
    pub to: End,
    /// `tcp`, `udp`, `icmp` or `any`.
    pub protocol: &'static str,
    /// Ports, both ends included; empty for every port.
    pub ports: &'static [(u16, u16)],
    /// A range behind `to`, or `None` for `to` itself.
    pub behind: Option<&'static str>,
}

/// One grant a case expects: at the address of `at`, for this protocol,
/// these ports and this range behind the permission's destination. The grant
/// also names the connector `at` is, which each test adds: only it knows the
/// ids it gave the two.
#[derive(Debug, Clone, Copy)]
pub struct ExpectedGrant {
    pub at: End,
    pub protocol: &'static str,
    pub ports: &'static [(u16, u16)],
    pub behind: Option<&'static str>,
}

/// The two halves of one connector's policy.
#[derive(Debug, Clone, Copy)]
pub struct ExpectedPolicy {
    pub may_reach: &'static [ExpectedGrant],
    pub reachable_by: &'static [ExpectedGrant],
}

#[derive(Debug, Clone, Copy)]
pub struct Case {
    pub name: &'static str,
    pub permissions: &'static [Permission],
    pub web: ExpectedPolicy,
    pub db: ExpectedPolicy,
}

const NOTHING: &[ExpectedGrant] = &[];

pub const CASES: &[Case] = &[
    Case {
        name: "a TCP port",
        permissions: &[Permission {
            from: End::Web,
            to: End::Db,
            protocol: "tcp",
            ports: &[(5432, 5432)],
            behind: None,
        }],
        web: ExpectedPolicy {
            may_reach: &[ExpectedGrant {
                at: End::Db,
                protocol: "tcp",
                ports: &[(5432, 5432)],
                behind: None,
            }],
            reachable_by: NOTHING,
        },
        db: ExpectedPolicy {
            may_reach: NOTHING,
            reachable_by: &[ExpectedGrant {
                at: End::Web,
                protocol: "tcp",
                ports: &[(5432, 5432)],
                behind: None,
            }],
        },
    },
    Case {
        name: "UDP on a run of ports and one more",
        permissions: &[Permission {
            from: End::Web,
            to: End::Db,
            protocol: "udp",
            ports: &[(8000, 8099), (53, 53)],
            behind: None,
        }],
        web: ExpectedPolicy {
            may_reach: &[ExpectedGrant {
                at: End::Db,
                protocol: "udp",
                ports: &[(53, 53), (8000, 8099)],
                behind: None,
            }],
            reachable_by: NOTHING,
        },
        db: ExpectedPolicy {
            may_reach: NOTHING,
            reachable_by: &[ExpectedGrant {
                at: End::Web,
                protocol: "udp",
                ports: &[(53, 53), (8000, 8099)],
                behind: None,
            }],
        },
    },
    Case {
        name: "every protocol",
        permissions: &[Permission {
            from: End::Web,
            to: End::Db,
            protocol: "any",
            ports: &[],
            behind: None,
        }],
        web: ExpectedPolicy {
            may_reach: &[ExpectedGrant {
                at: End::Db,
                protocol: "any",
                ports: &[],
                behind: None,
            }],
            reachable_by: NOTHING,
        },
        db: ExpectedPolicy {
            may_reach: NOTHING,
            reachable_by: &[ExpectedGrant {
                at: End::Web,
                protocol: "any",
                ports: &[],
                behind: None,
            }],
        },
    },
    Case {
        name: "ping",
        permissions: &[Permission {
            from: End::Web,
            to: End::Db,
            protocol: "icmp",
            ports: &[],
            behind: None,
        }],
        web: ExpectedPolicy {
            may_reach: &[ExpectedGrant {
                at: End::Db,
                protocol: "icmp",
                ports: &[],
                behind: None,
            }],
            reachable_by: NOTHING,
        },
        db: ExpectedPolicy {
            may_reach: NOTHING,
            reachable_by: &[ExpectedGrant {
                at: End::Web,
                protocol: "icmp",
                ports: &[],
                behind: None,
            }],
        },
    },
    Case {
        name: "a range behind db-1",
        permissions: &[Permission {
            from: End::Web,
            to: End::Db,
            protocol: "tcp",
            ports: &[(22, 22)],
            behind: Some("10.0.5.0/24"),
        }],
        web: ExpectedPolicy {
            may_reach: &[ExpectedGrant {
                at: End::Db,
                protocol: "tcp",
                ports: &[(22, 22)],
                behind: Some("10.0.5.0/24"),
            }],
            reachable_by: NOTHING,
        },
        db: ExpectedPolicy {
            may_reach: NOTHING,
            reachable_by: &[ExpectedGrant {
                at: End::Web,
                protocol: "tcp",
                ports: &[(22, 22)],
                behind: Some("10.0.5.0/24"),
            }],
        },
    },
    Case {
        name: "both directions at once",
        permissions: &[
            Permission {
                from: End::Web,
                to: End::Db,
                protocol: "tcp",
                ports: &[(5432, 5432)],
                behind: None,
            },
            Permission {
                from: End::Db,
                to: End::Web,
                protocol: "icmp",
                ports: &[],
                behind: None,
            },
        ],
        web: ExpectedPolicy {
            may_reach: &[ExpectedGrant {
                at: End::Db,
                protocol: "tcp",
                ports: &[(5432, 5432)],
                behind: None,
            }],
            reachable_by: &[ExpectedGrant {
                at: End::Db,
                protocol: "icmp",
                ports: &[],
                behind: None,
            }],
        },
        db: ExpectedPolicy {
            may_reach: &[ExpectedGrant {
                at: End::Web,
                protocol: "icmp",
                ports: &[],
                behind: None,
            }],
            reachable_by: &[ExpectedGrant {
                at: End::Web,
                protocol: "tcp",
                ports: &[(5432, 5432)],
                behind: None,
            }],
        },
    },
];
