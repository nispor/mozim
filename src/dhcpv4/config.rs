// SPDX-License-Identifier: Apache-2.0

use std::net::Ipv4Addr;

use crate::{
    DhcpError, DhcpV4Option, DhcpV4OptionCode, ETH_ALEN, ErrorKind,
    mac::parse_mac,
};

// https://www.iana.org/assignments/arp-parameters/arp-parameters.xhtml#arp-parameters-2
const ARP_HW_TYPE_ETHERNET: u8 = 1;

// TODO: Support allow list and deny list for DHCP servers.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct DhcpV4Config {
    /// Interface to run DHCP against.
    pub iface_name: String,
    /// Interface index to run DHCP against.
    pub iface_index: u32,
    /// MAC address of interface or proxy.
    /// None means not set yet, need to resolve through netlink.
    pub(crate) src_mac: Option<[u8; ETH_ALEN]>,
    pub(crate) client_id: Vec<u8>,
    /// Whether `client_id` should be kept in sync with `src_mac` through
    /// [`DhcpV4Config::use_mac_as_client_id`].
    pub(crate) client_id_from_mac: bool,
    /// Whether `client_id` is waiting for `host_name` to be set by
    /// [`DhcpV4Config::use_host_name_as_client_id`].
    pub(crate) client_id_from_host_name_pending: bool,
    pub(crate) host_name: String,
    /// Whether acting as DHCP proxy(whether mozim should listen on DHCP reply
    /// not target for interface MAC address).
    pub is_proxy: bool,
    pub(crate) request_opts: Vec<DhcpV4OptionCode>,
    /// Timeout in seconds for getting or refreshing a lease.
    ///
    /// A timeout during initial acquisition is terminal and is returned by
    /// every subsequent `run()` call until the client is cleaned up. A
    /// timeout while renewing, rebinding, or verifying a supplied lease via
    /// INIT-REBOOT is transient and only fails the current call. 0 means wait
    /// indefinitely, which is the default.
    pub timeout_sec: u32,
}

impl Default for DhcpV4Config {
    fn default() -> Self {
        Self {
            iface_name: String::new(),
            iface_index: 0,
            src_mac: None,
            client_id: Vec::new(),
            client_id_from_mac: false,
            client_id_from_host_name_pending: false,
            host_name: String::new(),
            is_proxy: false,
            timeout_sec: 0,
            request_opts: vec![
                DhcpV4OptionCode::HostName,
                DhcpV4OptionCode::SubnetMask,
                DhcpV4OptionCode::Router,
                DhcpV4OptionCode::DomainNameServer,
                DhcpV4OptionCode::DomainName,
                DhcpV4OptionCode::InterfaceMtu,
                DhcpV4OptionCode::NtpServers,
                DhcpV4OptionCode::DomainSearch,
                DhcpV4OptionCode::ClasslessStaticRoute,
                DhcpV4OptionCode::MS_CLASSLESS_STATIC_ROUTE,
            ],
        }
    }
}

impl DhcpV4Config {
    pub fn new(iface_name: &str) -> Self {
        Self {
            iface_name: iface_name.to_string(),
            ..Default::default()
        }
    }

    pub fn set_iface_index(&mut self, index: u32) -> &mut Self {
        self.iface_index = index;
        self
    }

    pub fn set_iface_mac(&mut self, mac: &str) -> Result<&mut Self, DhcpError> {
        let src_mac = parse_mac(mac)?;
        self.set_iface_mac_raw(&src_mac)
    }

    pub fn set_iface_mac_raw(
        &mut self,
        mac: &[u8],
    ) -> Result<&mut Self, DhcpError> {
        if mac.len() != ETH_ALEN {
            return Err(DhcpError::new(
                ErrorKind::InvalidArgument,
                format!("Only support ethernet MAC address({ETH_ALEN} bytes)",),
            ));
        }
        let mut src_mac = [0u8; ETH_ALEN];
        src_mac.copy_from_slice(&mac[..ETH_ALEN]);
        self.src_mac = Some(src_mac);
        Ok(self)
    }

    pub(crate) fn need_resolve(&self) -> bool {
        self.iface_index == 0 || self.src_mac.is_none()
    }

    #[cfg(feature = "netlink")]
    pub(crate) async fn resolve(&mut self) -> Result<(), DhcpError> {
        if self.is_proxy {
            self.iface_index =
                crate::netlink::get_iface_index(&self.iface_name).await?;
        } else {
            let (iface_index, src_mac) =
                crate::netlink::get_iface_index_mac(&self.iface_name).await?;

            if src_mac.len() != ETH_ALEN {
                return Err(DhcpError::new(
                    ErrorKind::NotSupported,
                    format!(
                        "Interface {} is holding MAC address {:?} which is not
                    supported yet, only support MAC with {} u8",
                        self.iface_name, src_mac, ETH_ALEN,
                    ),
                ));
            } else {
                self.iface_index = iface_index;
                let mut tmp_src_mac = [0u8; ETH_ALEN];
                tmp_src_mac.copy_from_slice(&src_mac[..ETH_ALEN]);
                self.src_mac = Some(tmp_src_mac);
            }
        }
        self.refresh_mac_client_id();
        Ok(())
    }

    #[cfg(not(feature = "netlink"))]
    pub(crate) async fn resolve(&mut self) -> Result<(), DhcpError> {
        Err(DhcpError::new(
            ErrorKind::InvalidArgument,
            format!(
                "Feature `netlink` not enabled, cannot resolve interface {} \
                 index and mac address, please set them manually",
                self.iface_name,
            ),
        ))
    }

    pub fn new_proxy(
        out_iface_name: &str,
        proxy_mac: &str,
    ) -> Result<Self, DhcpError> {
        let src_mac = parse_mac(proxy_mac)?;
        Ok(Self {
            iface_name: out_iface_name.to_string(),
            src_mac: Some(src_mac),
            is_proxy: true,
            ..Default::default()
        })
    }

    pub fn set_host_name(&mut self, host_name: &str) -> &mut Self {
        self.host_name = host_name.to_string();
        self.refresh_host_name_client_id();
        self
    }

    pub fn use_mac_as_client_id(&mut self) -> &mut Self {
        self.client_id_from_mac = true;
        self.client_id_from_host_name_pending = false;
        self.client_id = vec![ARP_HW_TYPE_ETHERNET];
        if let Some(src_mac) = self.src_mac.as_ref() {
            self.client_id.extend_from_slice(src_mac);
        }
        self
    }

    pub fn use_host_name_as_client_id(&mut self) -> &mut Self {
        self.client_id_from_mac = false;
        self.client_id_from_host_name_pending = true;
        if self.host_name.is_empty() {
            self.client_id.clear();
        } else {
            self.refresh_host_name_client_id();
        }
        self
    }

    /// Timeout in seconds for getting or refreshing a lease.
    ///
    /// A timeout during initial acquisition is terminal and is returned by
    /// every subsequent `run()` call until the client is cleaned up. A
    /// timeout while renewing, rebinding, or verifying a supplied lease via
    /// INIT-REBOOT is transient and only fails the current call. 0 means wait
    /// indefinitely, which is the default.
    pub fn set_timeout_sec(&mut self, timeout_sec: u32) -> &mut Self {
        self.timeout_sec = timeout_sec;
        self
    }

    pub fn set_client_id(
        &mut self,
        client_id_type: u8,
        client_id: &[u8],
    ) -> &mut Self {
        self.client_id_from_mac = false;
        self.client_id_from_host_name_pending = false;
        // RFC 2132: 9.14. Client-identifier
        self.client_id = vec![client_id_type];
        self.client_id.extend_from_slice(client_id);
        self
    }

    fn refresh_host_name_client_id(&mut self) {
        if !self.client_id_from_host_name_pending || self.host_name.is_empty() {
            return;
        }
        // RFC 2132: 9.14. Client-identifier
        // Type 0 is used when not using hardware address.
        // The RFC never mentioned the NULL terminator for string.
        self.client_id = vec![0];
        self.client_id.extend_from_slice(self.host_name.as_bytes());
        self.client_id_from_host_name_pending = false;
    }

    /// Rebuild a client identifier derived from the interface MAC
    /// address.
    ///
    /// The MAC address is usually not known when
    /// [`DhcpV4Config::use_mac_as_client_id`] is called, because it is
    /// resolved from netlink in [`DhcpV4Client::init`].  Keep the intent
    /// in `client_id_from_mac` and generate the option value once the
    /// MAC address is available.
    pub(crate) fn refresh_mac_client_id(&mut self) {
        if !self.client_id_from_mac {
            return;
        }
        let Some(src_mac) = self.src_mac.as_ref() else {
            return;
        };
        self.client_id = vec![ARP_HW_TYPE_ETHERNET];
        self.client_id.extend_from_slice(src_mac);
    }

    /// By default, these DHCP options will be requested from DHCP server:
    /// * Hostname (12)
    /// * Subnet Mask (1)
    /// * Router (3)
    /// * Domain Name Server (6)
    /// * Domain Name (15)
    /// * Interface MTU (26)
    /// * NTP Servers (42)
    /// * Domain Search (119)
    /// * Classless Static Route (121)
    /// * Microsoft Classless Static Route (249)
    ///
    /// This function will append specified DHCP option to above list.
    pub fn request_extra_dhcp_opts(&mut self, opts: &[u8]) -> &mut Self {
        for opt in opts {
            let code = DhcpV4OptionCode::from(*opt);
            if !self.request_opts.contains(&code) {
                self.request_opts.push(code);
            }
        }
        self
    }

    /// Specify arbitrary DHCP options to request.
    ///
    /// The requested order is preserved because RFC 2132 section 9.8 lets
    /// the server use the Parameter Request List as a preference order.
    pub fn override_request_dhcp_opts(&mut self, opts: &[u8]) -> &mut Self {
        self.request_opts = Vec::new();
        for opt in opts {
            let code = DhcpV4OptionCode::from(*opt);
            if !self.request_opts.contains(&code) {
                self.request_opts.push(code);
            }
        }
        self
    }
}

/// Configuration of the DHCPv4 server.
///
/// The server serves IPv4 addresses from the inclusive range
/// [`Self::range_start`]..=[`Self::range_end`]. All addresses in that range
/// must belong to [`Self::server_ip`]'s subnet as defined by
/// [`Self::subnet_mask`].
#[derive(Debug, PartialEq, Clone)]
pub struct DhcpV4ServerConfig {
    /// Interface to run the DHCP server on.
    pub iface_name: String,
    /// Interface index, resolved through netlink when zero.
    pub iface_index: u32,
    /// MAC address of the server interface, resolved through netlink when
    /// unset.
    pub(crate) src_mac: Option<[u8; ETH_ALEN]>,
    /// IPv4 address of the server. It is also advertised as the DHCP
    /// server identifier option (54).
    pub server_ip: Ipv4Addr,
    /// Subnet mask advertised via option 1.
    pub subnet_mask: Ipv4Addr,
    /// First address of the dynamic allocation pool (inclusive).
    pub range_start: Ipv4Addr,
    /// Last address of the dynamic allocation pool (inclusive).
    pub range_end: Ipv4Addr,
    /// Broadcast address advertised via option 28. When `None`, the
    /// directed broadcast address of `server_ip`/`subnet_mask` is used.
    pub broadcast_addr: Option<Ipv4Addr>,
    /// Lease time in seconds.
    pub lease_time_sec: u32,
    /// Renewal time (T1) in seconds. When `None`, half of the lease time is
    /// used.
    pub t1_sec: Option<u32>,
    /// Rebinding time (T2) in seconds. When `None`, 7/8 of the lease time is
    /// used.
    pub t2_sec: Option<u32>,
    /// Default routers advertised via option 3.
    pub routers: Vec<Ipv4Addr>,
    /// DNS servers advertised via option 6.
    pub dns_servers: Vec<Ipv4Addr>,
    /// Domain name advertised via option 15.
    pub domain_name: Option<String>,
    /// Domain search list advertised via option 119.
    pub domain_search: Vec<String>,
    /// NTP servers advertised via option 42.
    pub ntp_servers: Vec<Ipv4Addr>,
    /// Interface MTU advertised via option 26.
    pub interface_mtu: Option<u16>,
    /// Additional options included in server replies.
    ///
    /// These are inserted before the mandatory message type, server
    /// identifier and lease time options, so they cannot override those.
    pub extra_options: Vec<DhcpV4Option>,
}

impl Default for DhcpV4ServerConfig {
    fn default() -> Self {
        Self {
            iface_name: String::new(),
            iface_index: 0,
            src_mac: None,
            server_ip: Ipv4Addr::UNSPECIFIED,
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            range_start: Ipv4Addr::UNSPECIFIED,
            range_end: Ipv4Addr::UNSPECIFIED,
            broadcast_addr: None,
            lease_time_sec: 3600,
            t1_sec: None,
            t2_sec: None,
            routers: Vec::new(),
            dns_servers: Vec::new(),
            domain_name: None,
            domain_search: Vec::new(),
            ntp_servers: Vec::new(),
            interface_mtu: None,
            extra_options: Vec::new(),
        }
    }
}

impl DhcpV4ServerConfig {
    pub fn new(iface_name: &str) -> Self {
        Self {
            iface_name: iface_name.to_string(),
            ..Default::default()
        }
    }

    pub fn set_iface_index(&mut self, index: u32) -> &mut Self {
        self.iface_index = index;
        self
    }

    pub fn set_iface_mac(&mut self, mac: &str) -> Result<&mut Self, DhcpError> {
        let src_mac = parse_mac(mac)?;
        self.set_iface_mac_raw(&src_mac)
    }

    pub fn set_iface_mac_raw(
        &mut self,
        mac: &[u8],
    ) -> Result<&mut Self, DhcpError> {
        if mac.len() != ETH_ALEN {
            return Err(DhcpError::new(
                ErrorKind::InvalidArgument,
                format!("Only support ethernet MAC address({ETH_ALEN} bytes)"),
            ));
        }
        let mut src_mac = [0u8; ETH_ALEN];
        src_mac.copy_from_slice(&mac[..ETH_ALEN]);
        self.src_mac = Some(src_mac);
        Ok(self)
    }

    pub(crate) fn need_resolve(&self) -> bool {
        self.iface_index == 0 || self.src_mac.is_none()
    }

    #[cfg(feature = "netlink")]
    pub(crate) async fn resolve(&mut self) -> Result<(), DhcpError> {
        let (iface_index, src_mac) =
            crate::netlink::get_iface_index_mac(&self.iface_name).await?;
        if self.iface_index == 0 {
            self.iface_index = iface_index;
        }
        if self.src_mac.is_none() {
            if src_mac.len() != ETH_ALEN {
                return Err(DhcpError::new(
                    ErrorKind::NotSupported,
                    format!(
                        "Interface {} is holding MAC address {:?} which is \
                         not supported yet, only support MAC with {} u8",
                        self.iface_name, src_mac, ETH_ALEN,
                    ),
                ));
            }
            let mut tmp_src_mac = [0u8; ETH_ALEN];
            tmp_src_mac.copy_from_slice(&src_mac[..ETH_ALEN]);
            self.src_mac = Some(tmp_src_mac);
        }
        Ok(())
    }

    #[cfg(not(feature = "netlink"))]
    pub(crate) async fn resolve(&mut self) -> Result<(), DhcpError> {
        Err(DhcpError::new(
            ErrorKind::InvalidArgument,
            format!(
                "Feature `netlink` not enabled, cannot resolve interface {} \
                 index and mac address, please set them manually",
                self.iface_name,
            ),
        ))
    }

    /// Set the server IPv4 address.
    pub fn set_server_ip(&mut self, ip: Ipv4Addr) -> &mut Self {
        self.server_ip = ip;
        self
    }

    pub fn set_subnet_mask(&mut self, mask: Ipv4Addr) -> &mut Self {
        self.subnet_mask = mask;
        self
    }

    /// Set the inclusive dynamic allocation pool.
    pub fn set_lease_range(
        &mut self,
        start: Ipv4Addr,
        end: Ipv4Addr,
    ) -> &mut Self {
        self.range_start = start;
        self.range_end = end;
        self
    }

    pub fn set_broadcast_addr(&mut self, addr: Ipv4Addr) -> &mut Self {
        self.broadcast_addr = Some(addr);
        self
    }

    pub fn set_lease_time_sec(&mut self, lease_time_sec: u32) -> &mut Self {
        self.lease_time_sec = lease_time_sec;
        self
    }

    /// Set the renewal time (T1). `0` is not a valid renewal time and is
    /// rejected by [`crate::DhcpV4Server::init()`].
    pub fn set_t1_sec(&mut self, t1_sec: u32) -> &mut Self {
        self.t1_sec = Some(t1_sec);
        self
    }

    /// Set the rebinding time (T2). `0` is not a valid rebinding time and is
    /// rejected by [`crate::DhcpV4Server::init()`].
    pub fn set_t2_sec(&mut self, t2_sec: u32) -> &mut Self {
        self.t2_sec = Some(t2_sec);
        self
    }

    pub fn set_routers(&mut self, routers: &[Ipv4Addr]) -> &mut Self {
        self.routers = routers.to_vec();
        self
    }

    pub fn add_router(&mut self, router: Ipv4Addr) -> &mut Self {
        self.routers.push(router);
        self
    }

    pub fn set_dns_servers(&mut self, servers: &[Ipv4Addr]) -> &mut Self {
        self.dns_servers = servers.to_vec();
        self
    }

    pub fn add_dns_server(&mut self, server: Ipv4Addr) -> &mut Self {
        self.dns_servers.push(server);
        self
    }

    pub fn set_domain_name(&mut self, domain_name: &str) -> &mut Self {
        self.domain_name = Some(domain_name.to_string());
        self
    }

    pub fn set_domain_search(&mut self, names: &[&str]) -> &mut Self {
        self.domain_search =
            names.iter().map(|name| (*name).to_string()).collect();
        self
    }

    pub fn set_ntp_servers(&mut self, servers: &[Ipv4Addr]) -> &mut Self {
        self.ntp_servers = servers.to_vec();
        self
    }

    pub fn add_ntp_server(&mut self, server: Ipv4Addr) -> &mut Self {
        self.ntp_servers.push(server);
        self
    }

    pub fn set_interface_mtu(&mut self, mtu: u16) -> &mut Self {
        self.interface_mtu = Some(mtu);
        self
    }

    pub fn add_option(&mut self, option: DhcpV4Option) -> &mut Self {
        self.extra_options.push(option);
        self
    }

    pub(crate) fn effective_t1_sec(&self) -> u32 {
        self.t1_sec.unwrap_or(self.lease_time_sec / 2)
    }

    pub(crate) fn effective_t2_sec(&self) -> u32 {
        self.t2_sec.unwrap_or_else(|| {
            ((u64::from(self.lease_time_sec) * 7) / 8) as u32
        })
    }

    pub(crate) fn effective_broadcast_addr(&self) -> Ipv4Addr {
        if let Some(addr) = self.broadcast_addr {
            return addr;
        }
        Ipv4Addr::from(u32::from(self.server_ip) | !u32::from(self.subnet_mask))
    }
}

#[cfg(test)]
mod test {
    use super::*;

    const TEST_MAC: [u8; ETH_ALEN] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

    #[test]
    fn test_need_resolve_default() {
        let config = DhcpV4Config::new("eth1");
        assert!(config.need_resolve());
        assert_eq!(config.src_mac, None);
    }

    #[test]
    fn test_need_resolve_with_iface_index_only() {
        let mut config = DhcpV4Config::new("eth1");
        config.set_iface_index(2);
        // Without a MAC address, the client would run with an all-zero
        // chaddr, so resolving is still required.
        assert!(config.need_resolve());
    }

    #[test]
    fn test_need_resolve_with_mac_only() {
        let mut config = DhcpV4Config::new("eth1");
        config.set_iface_mac_raw(&TEST_MAC).unwrap();
        assert!(config.need_resolve());
        assert_eq!(config.src_mac, Some(TEST_MAC));
    }

    #[test]
    fn test_need_resolve_with_index_and_mac() {
        let mut config = DhcpV4Config::new("eth1");
        config.set_iface_index(2);
        config.set_iface_mac_raw(&TEST_MAC).unwrap();
        assert!(!config.need_resolve());
    }

    #[test]
    fn test_set_iface_mac_raw_rejects_invalid_length() {
        let mut config = DhcpV4Config::new("eth1");
        let err = config.set_iface_mac_raw(&[0x02, 0x00, 0x00]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidArgument);
    }

    #[test]
    fn test_set_iface_mac() {
        let mut config = DhcpV4Config::new("eth1");
        config.set_iface_mac("01:02:2a:2c:f7:04").unwrap();
        assert_eq!(config.src_mac, Some([0x01, 0x02, 0x2a, 0x2c, 0xf7, 0x04]));
        let mut config = DhcpV4Config::new("eth1");
        assert!(config.set_iface_mac("01:02:2a:2c:f7").is_err());
        assert!(config.set_iface_mac("01:02:2a:2c:f7:04:05").is_err());
    }

    #[test]
    fn test_new_proxy_mac() {
        let config =
            DhcpV4Config::new_proxy("eth1", "01:02:2a:2c:f7:04").unwrap();
        assert!(config.is_proxy);
        assert_eq!(config.src_mac, Some([0x01, 0x02, 0x2a, 0x2c, 0xf7, 0x04]));
        assert!(DhcpV4Config::new_proxy("eth1", "01:02:2a:2c:f7").is_err());
        assert!(DhcpV4Config::new_proxy("eth1", "0g:02:2a:2c:f7:04").is_err());
    }

    #[test]
    fn test_requested_option_order_is_preserved() {
        let mut config = DhcpV4Config::new("eth1");
        config.override_request_dhcp_opts(&[3, 1, 3, 6]);
        assert_eq!(
            config.request_opts,
            vec![
                DhcpV4OptionCode::Router,
                DhcpV4OptionCode::SubnetMask,
                DhcpV4OptionCode::DomainNameServer,
            ]
        );

        config.request_extra_dhcp_opts(&[42, 1, 6]);
        assert_eq!(
            config.request_opts,
            vec![
                DhcpV4OptionCode::Router,
                DhcpV4OptionCode::SubnetMask,
                DhcpV4OptionCode::DomainNameServer,
                DhcpV4OptionCode::NtpServers,
            ]
        );
    }

    #[test]
    fn test_use_host_name_as_client_id_snapshots_host_name() {
        let mut config = DhcpV4Config::new("eth1");
        config.set_host_name("foo1");
        config.use_host_name_as_client_id();
        config.set_host_name("foo2");

        assert_eq!(config.client_id, b"\0foo1".to_vec());
        assert_eq!(config.host_name, "foo2");
    }

    #[test]
    fn test_use_host_name_as_client_id_after_host_name() {
        let mut config = DhcpV4Config::new("eth1");
        config.use_host_name_as_client_id();
        config.set_host_name("mozim-test");

        assert_eq!(config.client_id, b"\0mozim-test".to_vec());
    }

    #[test]
    fn test_use_mac_as_client_id_before_mac_is_known() {
        let mut config = DhcpV4Config::new("eth1");
        config.use_mac_as_client_id();
        // The MAC is not known yet, so the client identifier is kept as
        // an incomplete intent rather than emitted as an invalid option.
        assert_eq!(config.client_id, vec![ARP_HW_TYPE_ETHERNET]);

        config.set_iface_mac_raw(&TEST_MAC).unwrap();
        config.refresh_mac_client_id();

        let mut expected = vec![ARP_HW_TYPE_ETHERNET];
        expected.extend_from_slice(&TEST_MAC);
        assert_eq!(config.client_id, expected);
    }
}
