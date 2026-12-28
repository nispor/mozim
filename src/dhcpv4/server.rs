// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use super::{
    config::DhcpV4ServerConfig,
    msg::{DhcpV4Message, DhcpV4MessageType},
    option::DhcpV4Options,
    socket::{CLIENT_PORT, DhcpRawSocket, DhcpV4Socket},
};
use crate::{
    DhcpError, DhcpV4Option, DhcpV4OptionCode, ETH_ALEN, ErrorKind,
    mac::BROADCAST_MAC_ADDRESS,
};

const BOOTREPLY_FLAG_BROADCAST: u16 = 0x8000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ClientKey {
    ClientId(Vec<u8>),
    Hardware(Vec<u8>),
}

#[derive(Debug, Clone)]
struct ServerLease {
    ip: Ipv4Addr,
    expires_at: Instant,
    committed: bool,
}

/// DHCPv4 Server
///
/// The server listens for DHCPv4 requests using a raw socket on the
/// configured interface. It supports dynamic address allocation from a
/// configured range, DHCPOFFER/DHCPREQUEST/DHCPACK/DHCPNAK, lease renewal
/// and rebinding, INIT-REBOOT verification, DHCPRELEASE, DHCPDECLINE and
/// DHCPINFORM.
///
/// Example code:
/// ```no_run
/// use std::net::Ipv4Addr;
///
/// #[tokio::main(flavor = "current_thread")]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let mut config = mozim::DhcpV4ServerConfig::new("eth1");
///     config
///         .set_server_ip(Ipv4Addr::new(192, 0, 2, 1))
///         .set_subnet_mask(Ipv4Addr::new(255, 255, 255, 0))
///         .set_lease_range(
///             Ipv4Addr::new(192, 0, 2, 100),
///             Ipv4Addr::new(192, 0, 2, 150),
///         )
///         .set_lease_time_sec(3600);
///     let mut server = mozim::DhcpV4Server::init(config).await?;
///     server.run().await?;
///     Ok(())
/// }
/// ```
#[derive(Debug)]
pub struct DhcpV4Server {
    config: DhcpV4ServerConfig,
    leases: HashMap<ClientKey, ServerLease>,
    declined: HashMap<Ipv4Addr, Instant>,
    socket: Option<DhcpRawSocket>,
}

impl DhcpV4Server {
    /// Create a DHCPv4 server from `config`.
    ///
    /// Interface index and MAC address are resolved through netlink when
    /// omitted. The configuration is validated and the raw socket is
    /// created during initialization.
    pub async fn init(
        mut config: DhcpV4ServerConfig,
    ) -> Result<Self, DhcpError> {
        if config.need_resolve() {
            config.resolve().await?;
        }
        validate_server_config(&config)?;
        let src_mac = config.src_mac.ok_or_else(|| {
            DhcpError::new(
                ErrorKind::InvalidArgument,
                format!(
                    "Server interface {} MAC address is not configured",
                    config.iface_name
                ),
            )
        })?;
        let socket = DhcpRawSocket::new_server(config.iface_index, &src_mac)?;
        Ok(Self {
            config,
            leases: HashMap::new(),
            declined: HashMap::new(),
            socket: Some(socket),
        })
    }

    /// Run the DHCPv4 server forever, processing client requests as they
    /// arrive.
    ///
    /// Invalid or unrelated packets are logged and ignored. A socket I/O
    /// error terminates the loop and is returned.
    pub async fn run(&mut self) -> Result<(), DhcpError> {
        loop {
            self.run_once().await?;
        }
    }

    /// Receive and process a single DHCPv4 packet.
    ///
    /// Returns `true` when a reply was sent to the client and `false`
    /// otherwise.
    pub async fn run_once(&mut self) -> Result<bool, DhcpError> {
        let buffer = {
            let socket = self.socket.as_ref().ok_or_else(|| {
                DhcpError::new(
                    ErrorKind::Bug,
                    "DHCPv4 server socket is not initialized".to_string(),
                )
            })?;
            socket.recv().await?
        };
        let request = match DhcpV4Message::parse_eth_packet(&buffer) {
            Ok(request) => request,
            Err(e) => {
                log::debug!("Ignoring invalid DHCPv4 packet: {e}");
                return Ok(false);
            }
        };
        if !request.is_bootrequest() {
            log::debug!(
                "Dropping DHCPv4 packet with unexpected op field {}",
                request.op
            );
            return Ok(false);
        }
        let reply = match self.process_message(&request) {
            Ok(Some(reply)) => reply,
            Ok(None) => return Ok(false),
            Err(e) => {
                log::debug!("Ignoring DHCPv4 request due to error: {e}");
                return Ok(false);
            }
        };
        let frame = self.build_reply_frame(&request, &reply)?;
        let socket = self.socket.as_ref().ok_or_else(|| {
            DhcpError::new(
                ErrorKind::Bug,
                "DHCPv4 server socket is not initialized".to_string(),
            )
        })?;
        socket.send(&frame).await?;
        Ok(true)
    }

    /// Process a parsed DHCPv4 client message and return the reply to send,
    /// if any.
    fn process_message(
        &mut self,
        request: &DhcpV4Message,
    ) -> Result<Option<DhcpV4Message>, DhcpError> {
        if !request.giaddr.is_unspecified() {
            log::debug!(
                "Ignoring relayed DHCPv4 request from relay {}: only directly \
                 attached clients are supported",
                request.giaddr
            );
            return Ok(None);
        }
        let Some(message_type) = request.message_type() else {
            log::debug!("Dropping DHCPv4 message without message type");
            return Ok(None);
        };
        match message_type {
            DhcpV4MessageType::Discovery => self.handle_discover(request),
            DhcpV4MessageType::Request => self.handle_request(request),
            DhcpV4MessageType::Release => {
                self.handle_release(request);
                Ok(None)
            }
            DhcpV4MessageType::Decline => {
                self.handle_decline(request);
                Ok(None)
            }
            DhcpV4MessageType::Inform => self.handle_inform(request),
            DhcpV4MessageType::Offer
            | DhcpV4MessageType::Ack
            | DhcpV4MessageType::Nack => {
                log::debug!(
                    "Dropping unexpected server message type {message_type}"
                );
                Ok(None)
            }
        }
    }

    fn handle_discover(
        &mut self,
        request: &DhcpV4Message,
    ) -> Result<Option<DhcpV4Message>, DhcpError> {
        let Some(key) = client_key(request) else {
            log::debug!("Dropping DHCPDISCOVER without usable client identity");
            return Ok(None);
        };
        let now = Instant::now();
        self.purge_expired(now);
        let Some(ip) = self.choose_offer_ip(&key, request, now) else {
            log::warn!(
                "No free DHCPv4 address in range {}..={}",
                self.config.range_start,
                self.config.range_end
            );
            return Ok(None);
        };
        let reservation = self.config.lease_time_sec.clamp(1, 60);
        if let Some(entry) = self.leases.get_mut(&key) {
            if entry.ip != ip {
                entry.ip = ip;
                entry.committed = false;
            }
            if !entry.committed {
                entry.expires_at =
                    now + Duration::from_secs(u64::from(reservation));
            }
        } else {
            self.leases.insert(
                key,
                ServerLease {
                    ip,
                    expires_at: now
                        + Duration::from_secs(u64::from(reservation)),
                    committed: false,
                },
            );
        }
        Ok(Some(self.build_offer_or_ack(
            request,
            DhcpV4MessageType::Offer,
            Some(ip),
            true,
        )?))
    }

    fn handle_request(
        &mut self,
        request: &DhcpV4Message,
    ) -> Result<Option<DhcpV4Message>, DhcpError> {
        let Some(key) = client_key(request) else {
            log::debug!("Dropping DHCPREQUEST without usable client identity");
            return Ok(None);
        };
        let now = Instant::now();
        self.purge_expired(now);
        let server_id = server_identifier(request);
        let requested_ip = requested_ip(request);

        if let Some(server_id) = server_id {
            // RFC 2131 section 4.3.2: a DHCPREQUEST with a server
            // identifier is in SELECTING state. Ignore requests selecting
            // another server.
            if server_id != self.config.server_ip {
                return Ok(None);
            }
            let Some(requested_ip) = requested_ip else {
                return Ok(Some(self.build_nak(request)));
            };
            if !self.ip_available_for(&key, requested_ip, now)
                || self
                    .leases
                    .get(&key)
                    .is_some_and(|lease| lease.ip != requested_ip)
            {
                log::info!(
                    "Rejecting DHCPREQUEST for unavailable address \
                     {requested_ip}"
                );
                return Ok(Some(self.build_nak(request)));
            }
            self.commit_lease(key, requested_ip, now);
            return Ok(Some(self.build_offer_or_ack(
                request,
                DhcpV4MessageType::Ack,
                Some(requested_ip),
                true,
            )?));
        }

        if let Some(requested_ip) = requested_ip {
            // RFC 2131 section 4.3.2: a DHCPREQUEST without a server
            // identifier and with a requested IP address is INIT-REBOOT.
            if !self.ip_in_pool(requested_ip)
                || requested_ip == self.config.server_ip
                || self.is_declined(requested_ip, now)
            {
                return Ok(Some(self.build_nak(request)));
            }
            match self.leases.get(&key) {
                Some(lease) if lease.ip == requested_ip => {
                    self.commit_lease(key, requested_ip, now);
                    return Ok(Some(self.build_offer_or_ack(
                        request,
                        DhcpV4MessageType::Ack,
                        Some(requested_ip),
                        true,
                    )?));
                }
                Some(_) => return Ok(Some(self.build_nak(request))),
                None => {
                    // RFC 2131 section 3.2: if the network is correct but
                    // the server has no record of the client, stay silent.
                    log::debug!(
                        "Ignoring INIT-REBOOT for unknown client at \
                         {requested_ip}"
                    );
                    return Ok(None);
                }
            }
        }

        if !request.ciaddr.is_unspecified() {
            // RFC 2131 section 4.3.2: DHCPREQUEST in RENEWING or
            // REBINDING state identifies the lease with `ciaddr`.
            let ciaddr = request.ciaddr;
            if !self.ip_in_pool(ciaddr)
                || ciaddr == self.config.server_ip
                || self.is_declined(ciaddr, now)
            {
                return Ok(Some(self.build_nak(request)));
            }
            match self.leases.get(&key) {
                Some(lease) if lease.ip == ciaddr => {
                    self.commit_lease(key, ciaddr, now);
                    return Ok(Some(self.build_offer_or_ack(
                        request,
                        DhcpV4MessageType::Ack,
                        Some(ciaddr),
                        true,
                    )?));
                }
                Some(_) => return Ok(Some(self.build_nak(request))),
                None => {
                    if self.leases.values().any(|lease| lease.ip == ciaddr) {
                        return Ok(Some(self.build_nak(request)));
                    }
                    // The address is free and belongs to this server's
                    // pool. Accept a renew/rebind after a server restart.
                    self.commit_lease(key, ciaddr, now);
                    return Ok(Some(self.build_offer_or_ack(
                        request,
                        DhcpV4MessageType::Ack,
                        Some(ciaddr),
                        true,
                    )?));
                }
            }
        }

        log::debug!("Dropping DHCPREQUEST without requested IP or ciaddr");
        Ok(None)
    }

    fn handle_release(&mut self, request: &DhcpV4Message) {
        if server_identifier(request) != Some(self.config.server_ip) {
            log::debug!("Ignoring DHCPRELEASE not addressed to this server");
            return;
        }
        if request.ciaddr.is_unspecified() {
            log::debug!("Ignoring DHCPRELEASE without address in ciaddr");
            return;
        }
        let Some(key) = client_key(request) else {
            log::debug!("Ignoring DHCPRELEASE without usable client identity");
            return;
        };
        let Some(lease) = self.leases.get(&key) else {
            return;
        };
        let ip = lease.ip;
        if ip != request.ciaddr {
            log::debug!(
                "Ignoring DHCPRELEASE for {}: client lease is {ip}",
                request.ciaddr
            );
            return;
        }
        self.leases.remove(&key);
        log::debug!("Released DHCPv4 lease {ip}");
    }

    fn handle_decline(&mut self, request: &DhcpV4Message) {
        if server_identifier(request) != Some(self.config.server_ip) {
            log::debug!("Ignoring DHCPDECLINE not addressed to this server");
            return;
        }
        let Some(ip) = requested_ip(request) else {
            log::debug!("Ignoring DHCPDECLINE without requested IP address");
            return;
        };
        if !self.ip_in_pool(ip) {
            return;
        }
        if let Some(key) = client_key(request) {
            if self.leases.get(&key).is_some_and(|lease| lease.ip == ip) {
                self.leases.remove(&key);
            }
        }
        let now = Instant::now();
        self.declined.insert(
            ip,
            now + Duration::from_secs(u64::from(self.config.lease_time_sec)),
        );
        log::warn!("DHCPv4 client declined address {ip}");
    }

    fn handle_inform(
        &mut self,
        request: &DhcpV4Message,
    ) -> Result<Option<DhcpV4Message>, DhcpError> {
        Ok(Some(self.build_offer_or_ack(
            request,
            DhcpV4MessageType::Ack,
            None,
            false,
        )?))
    }

    fn purge_expired(&mut self, now: Instant) {
        self.leases.retain(|_, lease| lease.expires_at > now);
        self.declined.retain(|_, until| *until > now);
    }

    fn ip_in_pool(&self, ip: Ipv4Addr) -> bool {
        let ip = u32::from(ip);
        ip >= u32::from(self.config.range_start)
            && ip <= u32::from(self.config.range_end)
    }

    fn is_declined(&self, ip: Ipv4Addr, now: Instant) -> bool {
        self.declined.get(&ip).is_some_and(|until| *until > now)
    }

    fn ip_available_for(
        &self,
        key: &ClientKey,
        ip: Ipv4Addr,
        now: Instant,
    ) -> bool {
        if !self.ip_in_pool(ip)
            || ip == self.config.server_ip
            || self.is_declined(ip, now)
        {
            return false;
        }
        self.leases
            .iter()
            .all(|(owner, lease)| owner == key || lease.ip != ip)
    }

    fn choose_offer_ip(
        &self,
        key: &ClientKey,
        request: &DhcpV4Message,
        now: Instant,
    ) -> Option<Ipv4Addr> {
        if let Some(lease) = self.leases.get(key) {
            if self.ip_in_pool(lease.ip)
                && lease.ip != self.config.server_ip
                && !self.is_declined(lease.ip, now)
            {
                return Some(lease.ip);
            }
        }
        if let Some(requested) = requested_ip(request) {
            if self.ip_available_for(key, requested, now) {
                return Some(requested);
            }
        }
        let start = u32::from(self.config.range_start);
        let end = u32::from(self.config.range_end);
        for raw in start..=end {
            let ip = Ipv4Addr::from(raw);
            if self.ip_available_for(key, ip, now) {
                return Some(ip);
            }
        }
        None
    }

    fn commit_lease(&mut self, key: ClientKey, ip: Ipv4Addr, now: Instant) {
        let lease = ServerLease {
            ip,
            expires_at: now
                + Duration::from_secs(u64::from(self.config.lease_time_sec)),
            committed: true,
        };
        self.leases.insert(key, lease);
    }

    fn build_offer_or_ack(
        &self,
        request: &DhcpV4Message,
        message_type: DhcpV4MessageType,
        yiaddr: Option<Ipv4Addr>,
        include_lease: bool,
    ) -> Result<DhcpV4Message, DhcpError> {
        let mut msg = DhcpV4Message::new_server_reply(request);
        if let Some(ip) = yiaddr {
            msg.yiaddr = ip;
        }
        if message_type == DhcpV4MessageType::Ack
            && !request.ciaddr.is_unspecified()
        {
            msg.ciaddr = request.ciaddr;
        }

        let mut options = DhcpV4Options::new();
        if !self.config.subnet_mask.is_unspecified() {
            options.insert(DhcpV4Option::SubnetMask(self.config.subnet_mask));
        }
        options.insert(DhcpV4Option::BroadcastAddress(
            self.config.effective_broadcast_addr(),
        ));
        if !self.config.routers.is_empty() {
            options.insert(DhcpV4Option::Router(self.config.routers.clone()));
        }
        if !self.config.dns_servers.is_empty() {
            options.insert(DhcpV4Option::DomainNameServer(
                self.config.dns_servers.clone(),
            ));
        }
        if let Some(domain_name) = self.config.domain_name.as_ref() {
            options.insert(DhcpV4Option::DomainName(domain_name.clone()));
        }
        if !self.config.domain_search.is_empty() {
            options.insert(DhcpV4Option::DomainSearch(
                self.config.domain_search.clone(),
            ));
        }
        if !self.config.ntp_servers.is_empty() {
            options.insert(DhcpV4Option::NtpServers(
                self.config.ntp_servers.clone(),
            ));
        }
        if let Some(mtu) = self.config.interface_mtu {
            options.insert(DhcpV4Option::InterfaceMtu(mtu));
        }
        for option in &self.config.extra_options {
            options.insert(option.clone());
        }

        options.insert(DhcpV4Option::MessageType(message_type));
        options.insert(DhcpV4Option::ServerIdentifier(self.config.server_ip));
        if include_lease {
            options.insert(DhcpV4Option::IpAddressLeaseTime(
                self.config.lease_time_sec,
            ));
            options.insert(DhcpV4Option::RenewalTime(
                self.config.effective_t1_sec(),
            ));
            options.insert(DhcpV4Option::RebindingTime(
                self.config.effective_t2_sec(),
            ));
        }
        // RFC 6842 section 3: echo the Client Identifier unaltered when
        // the client sent one.
        if let Some(option @ DhcpV4Option::ClientIdentifier(_)) =
            request.options.get(DhcpV4OptionCode::ClientIdentifier)
        {
            options.insert(option.clone());
        }
        // Echo the host name sent by the client when the server does not
        // have an explicitly configured one.
        if options.get(DhcpV4OptionCode::HostName).is_none() {
            if let Some(DhcpV4Option::HostName(host_name)) =
                request.options.get(DhcpV4OptionCode::HostName)
            {
                options.insert(DhcpV4Option::HostName(host_name.clone()));
            }
        }
        msg.options = options;
        Ok(msg)
    }

    fn build_nak(&self, request: &DhcpV4Message) -> DhcpV4Message {
        let mut msg = DhcpV4Message::new_server_reply(request);
        let mut options = DhcpV4Options::new();
        options.insert(DhcpV4Option::MessageType(DhcpV4MessageType::Nack));
        options.insert(DhcpV4Option::ServerIdentifier(self.config.server_ip));
        if let Some(option @ DhcpV4Option::ClientIdentifier(_)) =
            request.options.get(DhcpV4OptionCode::ClientIdentifier)
        {
            options.insert(option.clone());
        }
        msg.options = options;
        msg
    }

    fn build_reply_frame(
        &self,
        request: &DhcpV4Message,
        reply: &DhcpV4Message,
    ) -> Result<Vec<u8>, DhcpError> {
        let server_mac = self.config.src_mac.ok_or_else(|| {
            DhcpError::new(
                ErrorKind::Bug,
                "DHCPv4 server MAC address is not resolved".to_string(),
            )
        })?;
        let client_mac = client_mac_from_request(request);
        let reply_type = reply.message_type();
        let (dst_mac, dst_ip) = if reply_type == Some(DhcpV4MessageType::Nack) {
            // RFC 2131 section 4.1: when giaddr is zero, DHCPNAK is
            // always broadcast.
            (BROADCAST_MAC_ADDRESS, Ipv4Addr::BROADCAST)
        } else if !request.ciaddr.is_unspecified() {
            (client_mac, request.ciaddr)
        } else if request.flags & BOOTREPLY_FLAG_BROADCAST != 0 {
            (BROADCAST_MAC_ADDRESS, Ipv4Addr::BROADCAST)
        } else if !reply.yiaddr.is_unspecified() {
            (client_mac, reply.yiaddr)
        } else {
            (BROADCAST_MAC_ADDRESS, Ipv4Addr::BROADCAST)
        };
        log::debug!(
            "Sending {:?} to {dst_ip}:{CLIENT_PORT} ({dst_mac:?})",
            reply_type
        );
        reply.to_eth_packet_server(
            &server_mac,
            &dst_mac,
            self.config.server_ip,
            dst_ip,
        )
    }
}

fn validate_server_config(
    config: &DhcpV4ServerConfig,
) -> Result<(), DhcpError> {
    if config.server_ip.is_unspecified() {
        return Err(DhcpError::new(
            ErrorKind::InvalidArgument,
            format!(
                "DHCPv4 server IP address on {} must be specified",
                config.iface_name
            ),
        ));
    }
    if config.range_start.is_unspecified() || config.range_end.is_unspecified()
    {
        return Err(DhcpError::new(
            ErrorKind::InvalidArgument,
            "DHCPv4 server lease range must be specified".to_string(),
        ));
    }
    if u32::from(config.range_start) > u32::from(config.range_end) {
        return Err(DhcpError::new(
            ErrorKind::InvalidArgument,
            format!(
                "DHCPv4 server lease range start {} is after end {}",
                config.range_start, config.range_end
            ),
        ));
    }
    let mask = u32::from(config.subnet_mask);
    let inv_mask = !mask;
    if mask == 0 || (inv_mask & inv_mask.wrapping_add(1)) != 0 {
        return Err(DhcpError::new(
            ErrorKind::InvalidArgument,
            format!(
                "DHCPv4 server subnet mask {} is not a contiguous mask",
                config.subnet_mask
            ),
        ));
    }
    let server_network = u32::from(config.server_ip) & mask;
    let server_broadcast = u32::from(config.server_ip) | inv_mask;
    let start = u32::from(config.range_start);
    let end = u32::from(config.range_end);
    if (start & mask) != server_network || (end & mask) != server_network {
        return Err(DhcpError::new(
            ErrorKind::InvalidArgument,
            format!(
                "DHCPv4 server lease range {}..={} is not on server subnet \
                 {}/{}",
                config.range_start,
                config.range_end,
                config.server_ip,
                config.subnet_mask
            ),
        ));
    }
    if (start..=end).contains(&server_network)
        || (start..=end).contains(&server_broadcast)
    {
        return Err(DhcpError::new(
            ErrorKind::InvalidArgument,
            format!(
                "DHCPv4 server lease range {}..={} must not include network \
                 {} or broadcast {} address",
                config.range_start,
                config.range_end,
                Ipv4Addr::from(server_network),
                Ipv4Addr::from(server_broadcast),
            ),
        ));
    }
    if config.lease_time_sec == 0 {
        return Err(DhcpError::new(
            ErrorKind::InvalidArgument,
            "DHCPv4 server lease time must be greater than 0".to_string(),
        ));
    }
    let t1 = config.effective_t1_sec();
    let t2 = config.effective_t2_sec();
    if t1 == 0 || t2 == 0 || t1 >= t2 || t2 >= config.lease_time_sec {
        return Err(DhcpError::new(
            ErrorKind::InvalidArgument,
            format!(
                "Invalid DHCPv4 lease timers: T1={t1}, T2={t2}, lease={}. \
                 Expected 0 < T1 < T2 < lease time",
                config.lease_time_sec
            ),
        ));
    }
    Ok(())
}

fn client_key(request: &DhcpV4Message) -> Option<ClientKey> {
    if let Some(DhcpV4Option::ClientIdentifier(client_id)) =
        request.options.get(DhcpV4OptionCode::ClientIdentifier)
    {
        if client_id.len() >= 2 {
            return Some(ClientKey::ClientId(client_id.clone()));
        }
    }
    let hlen = usize::from(request.hlen);
    if hlen == 0 || hlen > request.chaddr.len() {
        return None;
    }
    Some(ClientKey::Hardware(request.chaddr[..hlen].to_vec()))
}

fn requested_ip(request: &DhcpV4Message) -> Option<Ipv4Addr> {
    match request.options.get(DhcpV4OptionCode::RequestedIpAddress) {
        Some(DhcpV4Option::RequestedIpAddress(ip)) => Some(*ip),
        _ => None,
    }
}

fn server_identifier(request: &DhcpV4Message) -> Option<Ipv4Addr> {
    match request.options.get(DhcpV4OptionCode::ServerIdentifier) {
        Some(DhcpV4Option::ServerIdentifier(ip)) => Some(*ip),
        _ => None,
    }
}

fn mac_from_bytes(bytes: &[u8]) -> Option<[u8; ETH_ALEN]> {
    if bytes.len() != ETH_ALEN {
        return None;
    }
    let mut mac = [0u8; ETH_ALEN];
    mac.copy_from_slice(bytes);
    Some(mac)
}

fn client_mac_from_request(request: &DhcpV4Message) -> [u8; ETH_ALEN] {
    if let Some(mac) = mac_from_bytes(&request.srv_mac) {
        return mac;
    }
    let mut mac = [0u8; ETH_ALEN];
    let len = usize::from(request.hlen).min(ETH_ALEN);
    mac[..len].copy_from_slice(&request.chaddr[..len]);
    mac
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::DhcpV4Config;

    const TEST_SERVER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const TEST_SERVER_MAC: [u8; ETH_ALEN] = [0x02, 0, 0, 0, 0, 1];
    const TEST_CLIENT_MAC: [u8; ETH_ALEN] = [0x02, 0, 0, 0, 0, 2];
    const TEST_CLIENT2_MAC: [u8; ETH_ALEN] = [0x02, 0, 0, 0, 0, 3];

    fn test_server_config() -> DhcpV4ServerConfig {
        let mut config = DhcpV4ServerConfig::new("eth1");
        config
            .set_iface_index(2)
            .set_iface_mac_raw(&TEST_SERVER_MAC)
            .unwrap()
            .set_server_ip(TEST_SERVER_IP)
            .set_subnet_mask(Ipv4Addr::new(255, 255, 255, 0))
            .set_lease_range(
                Ipv4Addr::new(192, 0, 2, 100),
                Ipv4Addr::new(192, 0, 2, 102),
            )
            .set_lease_time_sec(100)
            .set_routers(&[TEST_SERVER_IP])
            .set_dns_servers(&[
                Ipv4Addr::new(8, 8, 8, 8),
                Ipv4Addr::new(1, 1, 1, 1),
            ]);
        config
    }

    fn test_server() -> DhcpV4Server {
        let mut server = DhcpV4Server {
            config: test_server_config(),
            leases: HashMap::new(),
            declined: HashMap::new(),
            socket: None,
        };
        validate_server_config(&server.config).unwrap();
        server.config.src_mac = Some(TEST_SERVER_MAC);
        server
    }

    fn client_config(mac: [u8; ETH_ALEN], client_id: &[u8]) -> DhcpV4Config {
        let mut config = DhcpV4Config::new("eth1");
        config.set_iface_mac_raw(&mac).unwrap();
        if !client_id.is_empty() {
            config.set_client_id(1, client_id);
        }
        config
    }

    fn discover_from(mac: [u8; ETH_ALEN], client_id: &[u8]) -> DhcpV4Message {
        let config = client_config(mac, client_id);
        let mut msg = DhcpV4Message::new_discovery(0x1234, &config, 0);
        msg.srv_mac = mac.to_vec();
        msg
    }

    fn request_selecting_from(
        mac: [u8; ETH_ALEN],
        client_id: &[u8],
        ip: Ipv4Addr,
    ) -> DhcpV4Message {
        let config = client_config(mac, client_id);
        let mut options = DhcpV4Options::new();
        options.insert(DhcpV4Option::IpAddressLeaseTime(100));
        options.insert(DhcpV4Option::ServerIdentifier(TEST_SERVER_IP));
        let lease = crate::DhcpV4Lease::new_from_msg(&DhcpV4Message {
            yiaddr: ip,
            options,
            ..Default::default()
        })
        .unwrap();
        let mut msg = DhcpV4Message::new_request(0x1234, &config, &lease, 0);
        msg.srv_mac = mac.to_vec();
        msg
    }

    fn request_renew_from(
        mac: [u8; ETH_ALEN],
        client_id: &[u8],
        ip: Ipv4Addr,
    ) -> DhcpV4Message {
        let config = client_config(mac, client_id);
        let mut lease = crate::DhcpV4Lease::default();
        lease.yiaddr = ip;
        lease.srv_id = TEST_SERVER_IP;
        lease.t1_sec = 50;
        lease.t2_sec = 80;
        lease.lease_time_sec = 100;
        let mut msg = DhcpV4Message::new_renew(0x1234, &config, &lease, 1);
        msg.srv_mac = mac.to_vec();
        msg
    }

    fn request_reboot_from(
        mac: [u8; ETH_ALEN],
        client_id: &[u8],
        ip: Ipv4Addr,
    ) -> DhcpV4Message {
        let config = client_config(mac, client_id);
        let mut lease = crate::DhcpV4Lease::default();
        lease.yiaddr = ip;
        let mut msg = DhcpV4Message::new_reboot(0x1234, &config, &lease);
        msg.srv_mac = mac.to_vec();
        msg
    }

    #[test]
    fn test_discover_offer_and_select() {
        let mut server = test_server();
        let discover = discover_from(TEST_CLIENT_MAC, b"client-a");
        let offer = server.process_message(&discover).unwrap().unwrap();
        assert_eq!(offer.message_type(), Some(DhcpV4MessageType::Offer));
        assert_eq!(offer.yiaddr, Ipv4Addr::new(192, 0, 2, 100));
        assert_eq!(
            offer.options.get(DhcpV4OptionCode::ServerIdentifier),
            Some(&DhcpV4Option::ServerIdentifier(TEST_SERVER_IP))
        );
        assert_eq!(
            offer.options.get(DhcpV4OptionCode::IpAddressLeaseTime),
            Some(&DhcpV4Option::IpAddressLeaseTime(100))
        );
        assert_eq!(
            offer.options.get(DhcpV4OptionCode::SubnetMask),
            Some(&DhcpV4Option::SubnetMask(Ipv4Addr::new(255, 255, 255, 0)))
        );
        assert_eq!(offer.chaddr[..6], TEST_CLIENT_MAC);
        assert_eq!(offer.op, 2);

        let request =
            request_selecting_from(TEST_CLIENT_MAC, b"client-a", offer.yiaddr);
        let ack = server.process_message(&request).unwrap().unwrap();
        assert_eq!(ack.message_type(), Some(DhcpV4MessageType::Ack));
        assert_eq!(ack.yiaddr, offer.yiaddr);
        let lease = server.leases.values().next().unwrap();
        assert!(lease.committed);
    }

    #[test]
    fn test_offer_echoes_client_id_and_host_name() {
        let mut server = test_server();
        let config = client_config(TEST_CLIENT_MAC, b"client-a");
        let mut discover = DhcpV4Message::new_discovery(0x1234, &config, 0);
        discover
            .options
            .insert(DhcpV4Option::HostName("host-a".to_string()));
        discover.srv_mac = TEST_CLIENT_MAC.to_vec();
        let offer = server.process_message(&discover).unwrap().unwrap();
        assert_eq!(
            offer.options.get(DhcpV4OptionCode::ClientIdentifier),
            Some(&DhcpV4Option::ClientIdentifier(vec![
                1, b'c', b'l', b'i', b'e', b'n', b't', b'-', b'a',
            ]))
        );
        assert_eq!(
            offer.options.get(DhcpV4OptionCode::HostName),
            Some(&DhcpV4Option::HostName("host-a".to_string()))
        );
    }

    #[test]
    fn test_two_clients_get_distinct_addresses() {
        let mut server = test_server();
        let d1 = discover_from(TEST_CLIENT_MAC, b"client-a");
        let offer1 = server.process_message(&d1).unwrap().unwrap();
        let d2 = discover_from(TEST_CLIENT2_MAC, b"client-b");
        let offer2 = server.process_message(&d2).unwrap().unwrap();
        assert_ne!(offer1.yiaddr, offer2.yiaddr);
    }

    #[test]
    fn test_renew_and_rebind_ack_and_update_lease() {
        let mut server = test_server();
        let discover = discover_from(TEST_CLIENT_MAC, b"client-a");
        let offer = server.process_message(&discover).unwrap().unwrap();
        let request =
            request_selecting_from(TEST_CLIENT_MAC, b"client-a", offer.yiaddr);
        server.process_message(&request).unwrap().unwrap();

        let renew =
            request_renew_from(TEST_CLIENT_MAC, b"client-a", offer.yiaddr);
        let ack = server.process_message(&renew).unwrap().unwrap();
        assert_eq!(ack.message_type(), Some(DhcpV4MessageType::Ack));
        assert_eq!(ack.yiaddr, offer.yiaddr);
        assert_eq!(ack.ciaddr, offer.yiaddr);

        let rebind =
            request_renew_from(TEST_CLIENT_MAC, b"client-a", offer.yiaddr);
        let ack = server.process_message(&rebind).unwrap().unwrap();
        assert_eq!(ack.message_type(), Some(DhcpV4MessageType::Ack));
        assert_eq!(ack.yiaddr, offer.yiaddr);
    }

    #[test]
    fn test_renew_outside_pool_is_nak() {
        let mut server = test_server();
        let renew = request_renew_from(
            TEST_CLIENT_MAC,
            b"client-a",
            Ipv4Addr::new(198, 51, 100, 1),
        );
        let nak = server.process_message(&renew).unwrap().unwrap();
        assert_eq!(nak.message_type(), Some(DhcpV4MessageType::Nack));
        assert_eq!(nak.yiaddr, Ipv4Addr::UNSPECIFIED);
        assert!(
            nak.options
                .get(DhcpV4OptionCode::IpAddressLeaseTime)
                .is_none()
        );
    }

    #[test]
    fn test_reboot_known_lease_confirms_and_wrong_lease_naks() {
        let mut server = test_server();
        let discover = discover_from(TEST_CLIENT_MAC, b"client-a");
        let offer = server.process_message(&discover).unwrap().unwrap();
        let request =
            request_selecting_from(TEST_CLIENT_MAC, b"client-a", offer.yiaddr);
        server.process_message(&request).unwrap().unwrap();

        let reboot =
            request_reboot_from(TEST_CLIENT_MAC, b"client-a", offer.yiaddr);
        let ack = server.process_message(&reboot).unwrap().unwrap();
        assert_eq!(ack.message_type(), Some(DhcpV4MessageType::Ack));
        assert_eq!(ack.yiaddr, offer.yiaddr);

        let stale = request_reboot_from(
            TEST_CLIENT_MAC,
            b"client-a",
            Ipv4Addr::new(198, 51, 100, 50),
        );
        let nak = server.process_message(&stale).unwrap().unwrap();
        assert_eq!(nak.message_type(), Some(DhcpV4MessageType::Nack));

        let wrong = request_reboot_from(
            TEST_CLIENT_MAC,
            b"client-a",
            Ipv4Addr::new(192, 0, 2, 101),
        );
        let nak = server.process_message(&wrong).unwrap().unwrap();
        assert_eq!(nak.message_type(), Some(DhcpV4MessageType::Nack));
    }

    #[test]
    fn test_reboot_unknown_client_is_silent() {
        let mut server = test_server();
        let reboot = request_reboot_from(
            TEST_CLIENT_MAC,
            b"client-a",
            Ipv4Addr::new(192, 0, 2, 100),
        );
        assert!(server.process_message(&reboot).unwrap().is_none());
    }

    #[test]
    fn test_release_frees_address_for_other_client() {
        let mut config = test_server_config();
        config.set_lease_range(
            Ipv4Addr::new(192, 0, 2, 100),
            Ipv4Addr::new(192, 0, 2, 100),
        );
        let mut server = DhcpV4Server {
            config,
            leases: HashMap::new(),
            declined: HashMap::new(),
            socket: None,
        };
        let discover = discover_from(TEST_CLIENT_MAC, b"client-a");
        let offer = server.process_message(&discover).unwrap().unwrap();
        let request =
            request_selecting_from(TEST_CLIENT_MAC, b"client-a", offer.yiaddr);
        server.process_message(&request).unwrap().unwrap();

        let mut release = discover_from(TEST_CLIENT_MAC, b"client-a");
        release
            .options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Release));
        release.ciaddr = offer.yiaddr;
        release
            .options
            .insert(DhcpV4Option::ServerIdentifier(TEST_SERVER_IP));
        assert!(server.process_message(&release).unwrap().is_none());
        assert!(server.leases.is_empty());

        let discover2 = discover_from(TEST_CLIENT2_MAC, b"client-b");
        let offer2 = server.process_message(&discover2).unwrap().unwrap();
        assert_eq!(offer2.yiaddr, Ipv4Addr::new(192, 0, 2, 100));
    }

    #[test]
    fn test_decline_marks_address_unavailable() {
        let mut server = test_server();
        let discover = discover_from(TEST_CLIENT_MAC, b"client-a");
        let offer = server.process_message(&discover).unwrap().unwrap();
        assert_eq!(offer.yiaddr, Ipv4Addr::new(192, 0, 2, 100));

        let mut decline = discover_from(TEST_CLIENT_MAC, b"client-a");
        decline
            .options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Decline));
        decline
            .options
            .insert(DhcpV4Option::RequestedIpAddress(offer.yiaddr));
        decline
            .options
            .insert(DhcpV4Option::ServerIdentifier(TEST_SERVER_IP));
        assert!(server.process_message(&decline).unwrap().is_none());

        let discover2 = discover_from(TEST_CLIENT2_MAC, b"client-b");
        let offer2 = server.process_message(&discover2).unwrap().unwrap();
        assert_eq!(offer2.yiaddr, Ipv4Addr::new(192, 0, 2, 101));
    }

    #[test]
    fn test_inform_ack_has_no_lease() {
        let mut server = test_server();
        let config = client_config(TEST_CLIENT_MAC, b"client-a");
        let mut inform = DhcpV4Message::new_discovery(0x1234, &config, 0);
        inform
            .options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Inform));
        inform.ciaddr = Ipv4Addr::new(192, 0, 2, 50);
        inform.srv_mac = TEST_CLIENT_MAC.to_vec();
        let ack = server.process_message(&inform).unwrap().unwrap();
        assert_eq!(ack.message_type(), Some(DhcpV4MessageType::Ack));
        assert_eq!(ack.yiaddr, Ipv4Addr::UNSPECIFIED);
        assert_eq!(ack.ciaddr, Ipv4Addr::new(192, 0, 2, 50));
        assert!(
            ack.options
                .get(DhcpV4OptionCode::IpAddressLeaseTime)
                .is_none()
        );
        assert!(ack.options.get(DhcpV4OptionCode::RenewalTime).is_none());
        assert_eq!(
            ack.options.get(DhcpV4OptionCode::DomainNameServer),
            Some(&DhcpV4Option::DomainNameServer(vec![
                Ipv4Addr::new(8, 8, 8, 8),
                Ipv4Addr::new(1, 1, 1, 1),
            ]))
        );
    }

    #[test]
    fn test_relayed_request_is_ignored() {
        let mut server = test_server();
        let mut discover = discover_from(TEST_CLIENT_MAC, b"client-a");
        discover.giaddr = Ipv4Addr::new(192, 0, 2, 254);
        assert!(server.process_message(&discover).unwrap().is_none());
        assert!(server.leases.is_empty());
    }

    #[test]
    fn test_release_requires_server_identifier_and_matching_ciaddr() {
        let mut server = test_server();
        let discover = discover_from(TEST_CLIENT_MAC, b"client-a");
        let offer = server.process_message(&discover).unwrap().unwrap();
        let request =
            request_selecting_from(TEST_CLIENT_MAC, b"client-a", offer.yiaddr);
        server.process_message(&request).unwrap().unwrap();

        let mut release = discover_from(TEST_CLIENT_MAC, b"client-a");
        release
            .options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Release));
        release.ciaddr = offer.yiaddr;

        // Missing server identifier.
        assert!(server.process_message(&release).unwrap().is_none());
        assert_eq!(server.leases.len(), 1);

        // Server identifier of another server.
        release
            .options
            .insert(DhcpV4Option::ServerIdentifier(Ipv4Addr::new(
                192, 0, 2, 2,
            )));
        assert!(server.process_message(&release).unwrap().is_none());
        assert_eq!(server.leases.len(), 1);

        // Correct server identifier but zero ciaddr.
        release
            .options
            .insert(DhcpV4Option::ServerIdentifier(TEST_SERVER_IP));
        release.ciaddr = Ipv4Addr::UNSPECIFIED;
        assert!(server.process_message(&release).unwrap().is_none());
        assert_eq!(server.leases.len(), 1);

        // Correct server identifier and ciaddr.
        release.ciaddr = offer.yiaddr;
        assert!(server.process_message(&release).unwrap().is_none());
        assert!(server.leases.is_empty());
    }

    #[test]
    fn test_decline_validation_and_lease_preservation() {
        let mut server = test_server();
        let discover = discover_from(TEST_CLIENT_MAC, b"client-a");
        let offer = server.process_message(&discover).unwrap().unwrap();
        let request =
            request_selecting_from(TEST_CLIENT_MAC, b"client-a", offer.yiaddr);
        server.process_message(&request).unwrap().unwrap();

        let mut decline = discover_from(TEST_CLIENT_MAC, b"client-a");
        decline
            .options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Decline));
        decline
            .options
            .insert(DhcpV4Option::RequestedIpAddress(offer.yiaddr));

        // Missing server identifier is ignored.
        assert!(server.process_message(&decline).unwrap().is_none());
        assert!(server.declined.is_empty());
        assert_eq!(server.leases.len(), 1);

        // Wrong server identifier is ignored.
        decline
            .options
            .insert(DhcpV4Option::ServerIdentifier(Ipv4Addr::new(
                192, 0, 2, 2,
            )));
        assert!(server.process_message(&decline).unwrap().is_none());
        assert!(server.declined.is_empty());
        assert_eq!(server.leases.len(), 1);

        // Declining another address must not remove the client's lease.
        decline
            .options
            .insert(DhcpV4Option::ServerIdentifier(TEST_SERVER_IP));
        decline.options.insert(DhcpV4Option::RequestedIpAddress(
            Ipv4Addr::new(192, 0, 2, 101),
        ));
        assert!(server.process_message(&decline).unwrap().is_none());
        assert_eq!(server.leases.len(), 1);
        assert!(server.declined.contains_key(&Ipv4Addr::new(192, 0, 2, 101)));

        // Declining the client's own lease removes it.
        decline
            .options
            .insert(DhcpV4Option::RequestedIpAddress(offer.yiaddr));
        assert!(server.process_message(&decline).unwrap().is_none());
        assert!(server.leases.is_empty());
        assert!(server.declined.contains_key(&offer.yiaddr));
    }

    #[test]
    fn test_offer_resets_committed_lease_when_ip_changes() {
        let mut server = test_server();
        let discover = discover_from(TEST_CLIENT_MAC, b"client-a");
        let offer = server.process_message(&discover).unwrap().unwrap();
        let request =
            request_selecting_from(TEST_CLIENT_MAC, b"client-a", offer.yiaddr);
        server.process_message(&request).unwrap().unwrap();

        // Another client declines the address held by client-a, keeping the
        // existing committed lease record in the table.
        let mut decline = discover_from(TEST_CLIENT2_MAC, b"client-b");
        decline
            .options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Decline));
        decline
            .options
            .insert(DhcpV4Option::RequestedIpAddress(offer.yiaddr));
        decline
            .options
            .insert(DhcpV4Option::ServerIdentifier(TEST_SERVER_IP));
        assert!(server.process_message(&decline).unwrap().is_none());
        assert_eq!(server.leases.len(), 1);

        let offer2 = server
            .process_message(&discover_from(TEST_CLIENT_MAC, b"client-a"))
            .unwrap()
            .unwrap();
        assert_eq!(offer2.yiaddr, Ipv4Addr::new(192, 0, 2, 101));
        let lease = server.leases.values().next().unwrap();
        assert_eq!(lease.ip, Ipv4Addr::new(192, 0, 2, 101));
        assert!(!lease.committed);
    }

    #[test]
    fn test_selecting_request_for_another_address_is_nak() {
        let mut server = test_server();
        let discover = discover_from(TEST_CLIENT_MAC, b"client-a");
        let offer = server.process_message(&discover).unwrap().unwrap();
        let request =
            request_selecting_from(TEST_CLIENT_MAC, b"client-a", offer.yiaddr);
        server.process_message(&request).unwrap().unwrap();

        let other = request_selecting_from(
            TEST_CLIENT_MAC,
            b"client-a",
            Ipv4Addr::new(192, 0, 2, 101),
        );
        let nak = server.process_message(&other).unwrap().unwrap();
        assert_eq!(nak.message_type(), Some(DhcpV4MessageType::Nack));
        let lease = server.leases.values().next().unwrap();
        assert_eq!(lease.ip, offer.yiaddr);
    }

    #[test]
    fn test_config_validation_rejects_invalid_mask_and_reserved_addresses() {
        let mut config = test_server_config();
        config.set_subnet_mask(Ipv4Addr::new(255, 0, 255, 0));
        assert_eq!(
            validate_server_config(&config).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );

        let mut config = test_server_config();
        config.set_subnet_mask(Ipv4Addr::UNSPECIFIED);
        assert_eq!(
            validate_server_config(&config).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );

        let mut config = test_server_config();
        config.set_lease_range(
            Ipv4Addr::new(192, 0, 2, 0),
            Ipv4Addr::new(192, 0, 2, 100),
        );
        assert_eq!(
            validate_server_config(&config).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );

        let mut config = test_server_config();
        config.set_lease_range(
            Ipv4Addr::new(192, 0, 2, 100),
            Ipv4Addr::new(192, 0, 2, 255),
        );
        assert_eq!(
            validate_server_config(&config).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn test_config_validation_rejects_invalid_range_and_timers() {
        let mut config = test_server_config();
        config.set_lease_range(
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 10),
        );
        assert_eq!(
            validate_server_config(&config).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );

        let mut config = test_server_config();
        config.set_lease_range(
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(192, 0, 2, 5),
        );
        assert_eq!(
            validate_server_config(&config).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );

        let mut config = test_server_config();
        config.set_lease_time_sec(0);
        assert_eq!(
            validate_server_config(&config).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );

        let mut config = test_server_config();
        config.set_lease_time_sec(10);
        config.set_t1_sec(5);
        config.set_t2_sec(5);
        assert_eq!(
            validate_server_config(&config).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn test_reply_ethernet_destination() {
        let server = test_server();
        let mut discover = discover_from(TEST_CLIENT_MAC, b"client-a");
        let offer = server
            .build_offer_or_ack(
                &discover,
                DhcpV4MessageType::Offer,
                Some(Ipv4Addr::new(192, 0, 2, 100)),
                true,
            )
            .unwrap();
        let frame = server.build_reply_frame(&discover, &offer).unwrap();
        // Unicast to yiaddr when the broadcast flag is clear.
        assert_eq!(&frame[0..6], &TEST_CLIENT_MAC);
        assert_eq!(&frame[6..12], &TEST_SERVER_MAC);
        assert_eq!(&frame[30..34], &[192, 0, 2, 100]);

        discover.flags = BOOTREPLY_FLAG_BROADCAST;
        let frame = server.build_reply_frame(&discover, &offer).unwrap();
        assert_eq!(&frame[0..6], &BROADCAST_MAC_ADDRESS);
        assert_eq!(&frame[30..34], &[255, 255, 255, 255]);

        let nak = server.build_nak(&discover);
        let frame = server.build_reply_frame(&discover, &nak).unwrap();
        assert_eq!(&frame[0..6], &BROADCAST_MAC_ADDRESS);
    }
}
