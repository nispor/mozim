// SPDX-License-Identifier: Apache-2.0

use crate::DhcpV4Lease;

/// DHCPv4 Client State
/// RFC 2131 Table 4: Client messages from different states
#[derive(Debug, PartialEq, Clone, Default)]
pub enum DhcpV4State {
    /// DHCP lease acquired, waiting T1/T2 to refresh the lease
    Done(Box<DhcpV4Lease>),
    /// Sending the initial broadcast and waiting for a server reply:
    /// DHCPDISCOVER/DHCPOFFER (RFC 2131 INIT) when no cached lease is
    /// supplied, or DHCPREQUEST/DHCPACK(DHCPNAK) when verifying a cached
    /// lease (RFC 2131 INIT-REBOOT)
    #[default]
    InitReboot,
    /// Sending broadcast DHCPREQUEST to server and waiting for DHCPACK or
    /// DHCPNAK
    Selecting,
    /// T1 expired, sending unicast DHCPREQUEST and waiting for DHCPACK or
    /// DHCPNAK
    Renewing,
    /// T2 expired, sending broadcast DHCPREQUEST and waiting for DHCPACK or
    /// DHCPNAK
    Rebinding,
}

impl std::fmt::Display for DhcpV4State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Done(lease) => write!(f, "done({})", lease.yiaddr),
            Self::InitReboot => write!(f, "init_reboot"),
            Self::Selecting => write!(f, "selecting"),
            Self::Renewing => write!(f, "renewing"),
            Self::Rebinding => write!(f, "rebinding"),
        }
    }
}

impl DhcpV4State {
    pub fn is_done(&self) -> bool {
        matches!(self, DhcpV4State::Done(_))
    }

    /// Whether this state represents an active lease refresh.
    ///
    /// Cached-lease verification via INIT-REBOOT is classified by
    /// `DhcpV4Client::is_refreshing()` using the client's `lease` and
    /// `init_mode`.
    pub(crate) fn is_refreshing(&self) -> bool {
        matches!(self, DhcpV4State::Renewing | DhcpV4State::Rebinding)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_timeout_classification_for_every_state() {
        let states = [
            (DhcpV4State::Done(Box::default()), false),
            (DhcpV4State::InitReboot, false),
            (DhcpV4State::Selecting, false),
            (DhcpV4State::Renewing, true),
            (DhcpV4State::Rebinding, true),
        ];

        for (state, expected) in states {
            assert_eq!(
                state.is_refreshing(),
                expected,
                "unexpected timeout classification for {state}"
            );
        }
    }
}
