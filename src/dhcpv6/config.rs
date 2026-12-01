// SPDX-License-Identifier: Apache-2.0

use std::net::Ipv6Addr;

use crate::{
    DhcpError, DhcpV6Duid, DhcpV6DuidLinkLayerAddr, DhcpV6OptionCode, ETH_ALEN,
};

// https://www.iana.org/assignments/arp-parameters/arp-parameters.xhtml
const ARP_HW_TYPE_ETHERNET: u16 = 1;

#[derive(Debug, PartialEq, Eq, Clone, Copy, PartialOrd, Ord, Hash, Default)]
#[non_exhaustive]
pub enum DhcpV6IaType {
    #[default]
    NonTemporaryAddresses,
    TemporaryAddresses,
    PrefixDelegation,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy, PartialOrd, Ord, Hash, Default)]
#[non_exhaustive]
pub enum DhcpV6Mode {
    #[default]
    NonTemporaryAddresses,
    TemporaryAddresses,
    /// Request prefix delegation with specified prefix length.
    /// This is just hint for DHCPv6 server, server might reply prefix with
    /// smaller prefix length.
    PrefixDelegation(u8),
    // As describe in RFC 3736, request stateless configuration options from
    // DHCPv6 server. The node must have obtained its IPv6 addresses through
    // some other mechanism(e.g. SLAAC).
    //Stateless,
}

impl DhcpV6Mode {
    pub(crate) fn ia_type(&self) -> DhcpV6IaType {
        match self {
            Self::NonTemporaryAddresses => DhcpV6IaType::NonTemporaryAddresses,
            Self::TemporaryAddresses => DhcpV6IaType::TemporaryAddresses,
            Self::PrefixDelegation(_) => DhcpV6IaType::PrefixDelegation,
        }
    }
}

impl std::fmt::Display for DhcpV6Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonTemporaryAddresses => {
                write!(f, "Non-temporary Addresses(IA_NA)")
            }
            Self::TemporaryAddresses => write!(f, "Temporary Addresses(IA_TA)"),
            Self::PrefixDelegation(d) => {
                write!(f, "Prefix Delegation(IA_PD)-{d}")
            } // Self::Stateless => "Stateless",
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct DhcpV6Config {
    pub iface_name: String,
    pub iface_index: u32,
    pub duid: DhcpV6Duid,
    /// Identity Association Identifier(IAID).
    ///
    /// RFC 8415 section 12 requires the IAID of an IA to be consistent
    /// across restarts of the DHCP client, otherwise the DHCPv6 server
    /// will treat the client as a new one and may assign a different
    /// address. Since this client only uses a single IA, it defaults to
    /// the well-known value 0. Use [DhcpV6Config::set_iaid()] if a
    /// different value is required.
    pub iaid: u32,
    pub mode: DhcpV6Mode,
    pub src_ip: Ipv6Addr,
    // TODO: Inifniband has 128 bits MAC address.
    pub(crate) src_mac: Option<[u8; ETH_ALEN]>,
    /// Timeout in seconds for getting/refreshing lease.
    /// 0 means infinitely.
    /// By default is wait infinitely.
    pub timeout_sec: u32,
    pub request_opts: Vec<DhcpV6OptionCode>,
}

impl Default for DhcpV6Config {
    fn default() -> Self {
        Self {
            iface_name: String::new(),
            iface_index: 0,
            duid: DhcpV6Duid::Raw(Vec::new()),
            iaid: 0,
            mode: DhcpV6Mode::default(),
            src_ip: Ipv6Addr::UNSPECIFIED,
            src_mac: None,
            timeout_sec: 0,
            request_opts: vec![
                DhcpV6OptionCode::DnsServers,
                DhcpV6OptionCode::DomainList,
                DhcpV6OptionCode::NtpServer,
                // RFC 8415 section 21.24: a client MUST include the
                // SOL_MAX_RT option code in the ORO of a Solicit.
                DhcpV6OptionCode::Other(82),
            ],
        }
    }
}

impl DhcpV6Config {
    pub fn new(iface_name: &str, mode: DhcpV6Mode) -> Self {
        Self {
            iface_name: iface_name.to_string(),
            mode,
            ..Default::default()
        }
    }

    pub(crate) fn need_resolve(&self) -> bool {
        self.iface_index == 0 || self.src_ip.is_unspecified()
    }

    /// Get interface MAC address, IPv6 link-local address and interface index.
    #[cfg(feature = "netlink")]
    pub(crate) async fn resolve(&mut self) -> Result<(), DhcpError> {
        self.iface_index =
            crate::netlink::get_iface_index(&self.iface_name).await?;

        if let Ok((_, src_mac)) =
            crate::netlink::get_iface_index_mac(&self.iface_name).await
        {
            if src_mac.len() == ETH_ALEN {
                let mut tmp_src_mac = [0u8; ETH_ALEN];
                tmp_src_mac.copy_from_slice(&src_mac[..ETH_ALEN]);
                self.src_mac = Some(tmp_src_mac);
            }
        }

        self.src_ip =
            crate::netlink::get_link_local_addr(self.iface_index).await?;
        self.get_duid_or_init();
        Ok(())
    }

    #[cfg(not(feature = "netlink"))]
    pub(crate) async fn resolve(&mut self) -> Result<(), DhcpError> {
        Err(DhcpError::new(
            crate::ErrorKind::InvalidArgument,
            format!(
                "Feature `netlink` not enabled, cannot resolve interface {} \
                 index and IPv6 link local address, please set them manually",
                self.iface_name,
            ),
        ))
    }

    pub fn set_iface_index(&mut self, iface_index: u32) -> &mut Self {
        self.iface_index = iface_index;
        self
    }

    /// Set the link local IP address
    pub fn set_link_local_ip(&mut self, addr: Ipv6Addr) -> &mut Self {
        self.src_ip = addr;
        self
    }

    /// Set an arbitrary DUID.
    ///
    /// Use this to install a DUID restored from persistent storage.  See
    /// [`DhcpV6Duid::to_bytes()`] and [`DhcpV6Duid::from_bytes()`] for
    /// serialization and [`DhcpV6Duid::new_random()`] for a fallback
    /// value when the interface has no usable MAC address.
    pub fn set_duid(&mut self, duid: DhcpV6Duid) -> &mut Self {
        self.duid = duid;
        self
    }

    /// Set the Identity Association Identifier(IAID).
    ///
    /// RFC 8415 section 12 requires the IAID of an IA to be consistent
    /// across restarts of the DHCP client, hence it should be a constant
    /// value derived from the client configuration instead of a random
    /// one. The default is 0.
    pub fn set_iaid(&mut self, iaid: u32) -> &mut Self {
        self.iaid = iaid;
        self
    }

    /// Use MAC address of interface to setup DUID to
    /// `DhcpV6Duid::LinkLayerAddress`.
    pub fn set_duid_by_iface_mac(&mut self, mac: &[u8]) -> &mut Self {
        self.duid = DhcpV6Duid::LinkLayerAddress(DhcpV6DuidLinkLayerAddr::new(
            ARP_HW_TYPE_ETHERNET,
            mac,
        ));
        self
    }

    /// Get the DUID, initializing it from the interface MAC address when
    /// one is available.
    ///
    /// RFC 8415 section 11 requires a stable DUID across restarts, but
    /// mozim does not persist it.  When no MAC address is available the
    /// fallback is [`DhcpV6Duid::new_random()`], so the caller must store
    /// [`DhcpV6Duid::to_bytes()`], restore it with
    /// [`DhcpV6Duid::from_bytes()`] and pass it back via
    /// [`DhcpV6Config::set_duid()`] on the next start.
    pub fn get_duid_or_init(&mut self) -> &DhcpV6Duid {
        if self.duid.is_empty() {
            self.duid = if let Some(mac) = self.src_mac.as_ref() {
                DhcpV6Duid::LinkLayerAddress(DhcpV6DuidLinkLayerAddr::new(
                    ARP_HW_TYPE_ETHERNET,
                    mac,
                ))
            } else {
                DhcpV6Duid::new_random()
            };
        }
        &self.duid
    }

    /// Timeout in seconds for getting/refreshing lease.
    /// 0 means infinitely.
    /// By default is wait infinitely.
    pub fn set_timeout_sec(&mut self, timeout_sec: u32) -> &mut Self {
        self.timeout_sec = timeout_sec;
        self
    }

    pub fn request_extra_dhcp_opts(&mut self, opts: &[u16]) -> &mut Self {
        for opt in opts {
            let code = DhcpV6OptionCode::from(*opt);
            if !self.request_opts.contains(&code) {
                self.request_opts.push(code);
            }
        }
        self
    }

    /// Specify arbitrary DHCP options to request.
    ///
    /// The requested order is preserved in the Option Request option.
    pub fn override_request_dhcp_opts(&mut self, opts: &[u16]) -> &mut Self {
        self.request_opts = Vec::new();
        for opt in opts {
            let code = DhcpV6OptionCode::from(*opt);
            if !self.request_opts.contains(&code) {
                self.request_opts.push(code);
            }
        }
        self
    }

    /// DHCP options to be carried in the Option Request option.
    ///
    /// RFC 8415 section 21.7 forbids a number of option codes in ORO,
    /// including OPTION_ORO itself and OPTION_PREFERENCE.  Filter them
    /// here so that direct modifications of the public `request_opts`
    /// field cannot produce a message that violates the MUST NOT rule.
    pub(crate) fn oro_opts(&self) -> Vec<DhcpV6OptionCode> {
        let mut ret = Vec::new();
        for code in self.request_opts.iter().copied() {
            if !code.is_forbidden_in_oro() && !ret.contains(&code) {
                ret.push(code);
            }
        }
        // RFC 8415 sections 18.2.1, 18.2.2, 18.2.4 and 18.2.5: the client
        // MUST request the SOL_MAX_RT option in every Solicit, Request,
        // Renew and Rebind message.
        if !ret.contains(&DhcpV6OptionCode::Other(82)) {
            ret.push(DhcpV6OptionCode::Other(82));
        }
        ret
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn default_request_opts_are_valid_for_oro() {
        let config =
            DhcpV6Config::new("eth1", DhcpV6Mode::NonTemporaryAddresses);
        let oro = config.oro_opts();
        assert!(!oro.contains(&DhcpV6OptionCode::OptionRequestOption));
        assert!(!oro.contains(&DhcpV6OptionCode::Preference));
        assert!(oro.contains(&DhcpV6OptionCode::DnsServers));
        assert!(oro.contains(&DhcpV6OptionCode::DomainList));
        assert!(oro.contains(&DhcpV6OptionCode::NtpServer));
        assert!(oro.contains(&DhcpV6OptionCode::Other(82)));
    }

    #[test]
    fn requested_option_order_is_preserved() {
        let mut config =
            DhcpV6Config::new("eth1", DhcpV6Mode::NonTemporaryAddresses);
        config.override_request_dhcp_opts(&[56, 23, 23, 24]);
        assert_eq!(
            config.oro_opts(),
            vec![
                DhcpV6OptionCode::NtpServer,
                DhcpV6OptionCode::DnsServers,
                DhcpV6OptionCode::DomainList,
                DhcpV6OptionCode::Other(82),
            ]
        );

        config.request_extra_dhcp_opts(&[23, 56]);
        assert_eq!(
            config.oro_opts(),
            vec![
                DhcpV6OptionCode::NtpServer,
                DhcpV6OptionCode::DnsServers,
                DhcpV6OptionCode::DomainList,
                DhcpV6OptionCode::Other(82),
            ]
        );
    }

    #[test]
    fn oro_filters_forbidden_option_codes() {
        let mut config =
            DhcpV6Config::new("eth1", DhcpV6Mode::NonTemporaryAddresses);
        config.override_request_dhcp_opts(&[
            u16::from(DhcpV6OptionCode::ClientId),
            u16::from(DhcpV6OptionCode::OptionRequestOption),
            u16::from(DhcpV6OptionCode::Preference),
            u16::from(DhcpV6OptionCode::ElapsedTime),
            u16::from(DhcpV6OptionCode::DnsServers),
        ]);
        assert_eq!(
            config.oro_opts(),
            vec![DhcpV6OptionCode::DnsServers, DhcpV6OptionCode::Other(82)]
        );
    }

    #[test]
    fn oro_filters_direct_forbidden_request_opts() {
        // `request_opts` is public, so the message construction path must
        // not trust it to be valid.
        let mut config =
            DhcpV6Config::new("eth1", DhcpV6Mode::NonTemporaryAddresses);
        config.request_opts = vec![
            DhcpV6OptionCode::OptionRequestOption,
            DhcpV6OptionCode::Preference,
            DhcpV6OptionCode::DomainList,
        ];
        assert_eq!(
            config.oro_opts(),
            vec![DhcpV6OptionCode::DomainList, DhcpV6OptionCode::Other(82)]
        );
    }
}
