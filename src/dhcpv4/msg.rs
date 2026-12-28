// SPDX-License-Identifier: Apache-2.0

use std::net::Ipv4Addr;

use super::{
    option::DhcpV4Options,
    socket::{CLIENT_PORT, SERVER_PORT},
};
use crate::{
    Buffer, BufferMut, DhcpError, DhcpV4Config, DhcpV4Lease, DhcpV4Option,
    DhcpV4OptionCode, ErrorContext, ErrorKind, mac::BROADCAST_MAC_ADDRESS,
};

const DEFAULT_TTL: u8 = 128;

#[derive(Debug, PartialEq, Eq, Clone, Copy, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
#[non_exhaustive]
pub enum DhcpV4MessageType {
    #[default]
    Discovery = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nack = 6,
    Release = 7,
    Inform = 8,
}

impl std::fmt::Display for DhcpV4MessageType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Discovery => write!(f, "DISCOVERY"),
            Self::Offer => write!(f, "OFFER"),
            Self::Request => write!(f, "REQUEST"),
            Self::Ack => write!(f, "ACK"),
            Self::Nack => write!(f, "NACK"),
            Self::Decline => write!(f, "DECLINE"),
            Self::Release => write!(f, "RELEASE"),
            Self::Inform => write!(f, "INFORM"),
        }
    }
}

impl std::convert::TryFrom<u8> for DhcpV4MessageType {
    type Error = DhcpError;

    fn try_from(d: u8) -> Result<Self, DhcpError> {
        match d {
            d if d == Self::Discovery as u8 => Ok(Self::Discovery),
            d if d == Self::Offer as u8 => Ok(Self::Offer),
            d if d == Self::Request as u8 => Ok(Self::Request),
            d if d == Self::Decline as u8 => Ok(Self::Decline),
            d if d == Self::Ack as u8 => Ok(Self::Ack),
            d if d == Self::Nack as u8 => Ok(Self::Nack),
            d if d == Self::Release as u8 => Ok(Self::Release),
            d if d == Self::Inform as u8 => Ok(Self::Inform),
            _ => Err(DhcpError::new(
                ErrorKind::NotSupported,
                format!("DHCPv4 message type {d} is not supported"),
            )),
        }
    }
}

const MAX_CHADDR_LEN: usize = 16;
const MAX_SNAME_LEN: usize = 64;
const MAX_FILE_LEN: usize = 128;

#[derive(Debug)]
pub(crate) struct DhcpV4Message {
    /// Message op code / message type. 1 = BOOTREQUEST, 2 = BOOTREPLY
    pub(crate) op: u8,
    /// Hardware address type
    pub(crate) htype: u8,
    /// Hardware address length
    pub(crate) hlen: u8,
    /// Client sets to zero, optionally used by relay agents when booting via a
    /// relay agent.
    pub(crate) hops: u8,
    /// Transaction ID
    pub(crate) xid: u32,
    /// Filled in by client, seconds elapsed since client began address
    /// acquisition or renewal process.
    pub(crate) secs: u16,
    pub(crate) flags: u16,
    /// Client IP address; only filled in if client is in BOUND, RENEW or
    /// REBINDING state and can respond to ARP requests.
    pub(crate) ciaddr: Ipv4Addr,
    /// 'your' (client) IP address.
    pub(crate) yiaddr: Ipv4Addr,
    /// IP address of next server to use in bootstrap; returned in DHCPOFFER,
    /// DHCPACK by server.
    pub(crate) siaddr: Ipv4Addr,
    /// Relay agent IP address, used in booting via a relay agent.
    pub(crate) giaddr: Ipv4Addr,
    /// Client hardware address.
    pub(crate) chaddr: [u8; MAX_CHADDR_LEN],
    /// Optional server host name (null terminated string) or DHCP
    /// options when option overload (RFC 2132 section 9.3) is in use.
    pub(crate) sname: [u8; MAX_SNAME_LEN],
    /// Boot file name (null terminated string) or DHCP options when
    /// option overload (RFC 2132 section 9.3) is in use.
    pub(crate) file: [u8; MAX_FILE_LEN],
    /// DHCP options
    pub(crate) options: DhcpV4Options,
    /// Resolved option overload (option 52) value, 0 when unused.
    pub(crate) option_overload: u8,
    // Not defined in RFC, crate private use only
    pub(crate) srv_mac: Vec<u8>,
}

const BOOTREQUEST: u8 = 1;
const BOOTREPLY: u8 = 2;
const ARP_HW_TYPE_ETHERNET: u8 = 1;
const HW_ADDR_LEN_ETHERNET: u8 = 6;
const DHCPV4_MAGIC_COOKIE: [u8; 4] = [99u8, 130, 83, 99];

impl Default for DhcpV4Message {
    fn default() -> Self {
        Self {
            op: BOOTREQUEST,
            htype: ARP_HW_TYPE_ETHERNET,
            hlen: HW_ADDR_LEN_ETHERNET,
            hops: 0,
            xid: 0,
            secs: 0,
            flags: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: [0u8; MAX_CHADDR_LEN],
            sname: [0u8; MAX_SNAME_LEN],
            file: [0u8; MAX_FILE_LEN],
            options: DhcpV4Options::default(),
            option_overload: 0,
            srv_mac: Vec::new(),
        }
    }
}

impl DhcpV4Message {
    // The header is 236 bytes, plus 3 bytes for the mandatory option
    // `DHCP Message Type(53)`
    const MIN_LEN: usize = 239;

    /// Parse from raw DHCP message with UDP and lower layer headers purged.
    pub(crate) fn parse(raw: &[u8]) -> Result<Self, DhcpError> {
        if raw.len() < Self::MIN_LEN {
            return Err(DhcpError::new(
                ErrorKind::InvalidDhcpMessage,
                format!(
                    "RAW data length({}) is less than minimum DHCP
                    message size{}",
                    raw.len(),
                    Self::MIN_LEN
                ),
            ));
        }
        let mut buf = Buffer::new(raw);

        let mut ret = Self {
            srv_mac: Vec::new(),
            op: buf.get_u8().context("Invalid DHCPv4 header option 'op'")?,
            htype: buf
                .get_u8()
                .context("Invalid DHCPv4 header option 'htype'")?,
            hlen: buf
                .get_u8()
                .context("Invalid DHCPv4 header option 'hlen'")?,
            hops: buf
                .get_u8()
                .context("Invalid DHCPv4 header option 'hops'")?,
            xid: buf
                .get_u32_be()
                .context("Invalid DHCPv4 header option 'xid'")?,
            secs: buf
                .get_u16_be()
                .context("Invalid DHCPv4 header option 'secs'")?,
            flags: buf
                .get_u16_be()
                .context("Invalid DHCPv4 header option 'flags'")?,
            ciaddr: buf
                .get_ipv4()
                .context("Invalid DHCPv4 header option 'ciaddr'")?,
            yiaddr: buf
                .get_ipv4()
                .context("Invalid DHCPv4 header option 'yiaddr'")?,
            siaddr: buf
                .get_ipv4()
                .context("Invalid DHCPv4 header option 'siaddr'")?,
            giaddr: buf
                .get_ipv4()
                .context("Invalid DHCPv4 header option 'giaddr'")?,
            chaddr: {
                let mut chaddr = [0u8; MAX_CHADDR_LEN];
                chaddr.copy_from_slice(
                    buf.get_bytes(MAX_CHADDR_LEN)
                        .context("Invalid DHCPv4 header option 'chaddr'")?,
                );
                chaddr
            },
            sname: [0u8; MAX_SNAME_LEN],
            file: [0u8; MAX_FILE_LEN],
            options: DhcpV4Options::new(),
            option_overload: 0,
        };
        ret.sname.copy_from_slice(
            buf.get_bytes(MAX_SNAME_LEN)
                .context("Invalid DHCPv4 header option 'sname'")?,
        );
        ret.file.copy_from_slice(
            buf.get_bytes(MAX_FILE_LEN)
                .context("Invalid DHCPv4 header option 'file'")?,
        );

        let magic_cookie =
            buf.get_bytes(4).context("Invalid DHCP magic cookie")?;
        if magic_cookie != DHCPV4_MAGIC_COOKIE {
            return Err(DhcpError::new(
                ErrorKind::InvalidDhcpMessage,
                format!(
                    "DHCPv4 magic cookie not match, expected {:?}, got {:?}",
                    DHCPV4_MAGIC_COOKIE, magic_cookie
                ),
            ));
        }
        let (options, option_overload) = DhcpV4Options::parse_with_overload(
            buf.get_remains(),
            &ret.file,
            &ret.sname,
        );
        ret.options = options;
        ret.option_overload = option_overload;

        log::trace!("Parsed DHCP message {ret:?}");
        Ok(ret)
    }

    pub(crate) fn parse_eth_packet(buf: &[u8]) -> Result<Self, DhcpError> {
        let packet = match etherparse::SlicedPacket::from_ethernet(buf) {
            Err(error) => {
                return Err(DhcpError::new(
                    ErrorKind::InvalidDhcpMessage,
                    format!(
                        "Failed to parse ethernet package to DHCP message: \
                         {error}"
                    ),
                ));
            }
            Ok(v) => v,
        };
        if let Some(etherparse::TransportSlice::Udp(udp_packet)) =
            packet.transport
        {
            let mut ret = Self::parse(udp_packet.payload())?;
            // TODO(Gris Ge): Do we really need this?
            if let Some(eth_header) = packet
                .link
                .and_then(|l| l.to_header())
                .and_then(|h| h.ethernet2())
            {
                ret.srv_mac = eth_header.source.to_vec();
            }
            Ok(ret)
        } else {
            Err(DhcpError::new(
                ErrorKind::InvalidDhcpMessage,
                "Failed to parse ethernet package to DHCP message: Not UDP \
                 payload"
                    .to_string(),
            ))
        }
    }

    pub(crate) fn emit(&self, buf: &mut BufferMut) {
        buf.write_u8(self.op);
        buf.write_u8(self.htype);
        buf.write_u8(self.hlen);
        buf.write_u8(self.hops);
        buf.write_u32_be(self.xid);
        buf.write_u16_be(self.secs);
        buf.write_u16_be(self.flags);
        buf.write_ipv4(self.ciaddr);
        buf.write_ipv4(self.yiaddr);
        buf.write_ipv4(self.siaddr);
        buf.write_ipv4(self.giaddr);
        buf.write_bytes(&self.chaddr);
        buf.write_bytes(&self.sname);
        buf.write_bytes(&self.file);
        buf.write_bytes(&DHCPV4_MAGIC_COOKIE);
        self.options.emit(buf);
    }

    pub(crate) fn to_eth_packet_broadcast(&self) -> Result<Vec<u8>, DhcpError> {
        log::trace!("Generating ethernet broadcast for DHCP message {self:?}");
        let mut buf = BufferMut::new();
        self.emit(&mut buf);
        log::trace!("DHCP packet generated {:?}", buf.data);

        // RFC 2131 section 4.1: messages broadcast by a client before it
        // has obtained an address use 0.0.0.0 as the IP source address.
        // A REBINDING client already owns `ciaddr`, so it must use that
        // address as the source even though the destination is the
        // broadcast address.
        let src_ip = if self.ciaddr.is_unspecified() {
            Ipv4Addr::UNSPECIFIED
        } else {
            self.ciaddr
        };
        gen_eth_packet(
            &self.chaddr,
            &BROADCAST_MAC_ADDRESS,
            &src_ip,
            &Ipv4Addr::new(255, 255, 255, 255),
            CLIENT_PORT,
            SERVER_PORT,
            &buf.data,
        )
    }

    pub(crate) fn to_eth_packet_unicast(
        &self,
        lease: &DhcpV4Lease,
        dst_mac: &[u8],
    ) -> Result<Vec<u8>, DhcpError> {
        let dhcp_msg_buff = self.to_dhcp_packet()?;
        // RFC 2131 section 4.1: clients MUST use the address carried in
        // the 'server identifier' option for unicast requests to the DHCP
        // server.  `siaddr` is the next-server address and is unrelated
        // to the DHCP server in most deployments.
        let dst_ip = if lease.srv_id.is_unspecified() {
            lease.siaddr
        } else {
            lease.srv_id
        };
        gen_eth_packet(
            &self.chaddr,
            dst_mac,
            &lease.yiaddr,
            &dst_ip,
            CLIENT_PORT,
            SERVER_PORT,
            &dhcp_msg_buff,
        )
    }

    pub(crate) fn to_dhcp_packet(&self) -> Result<Vec<u8>, DhcpError> {
        let mut buf = BufferMut::new();
        self.emit(&mut buf);
        Ok(buf.data)
    }

    /// Build an Ethernet frame carrying this DHCP server reply to a directly
    /// attached client.
    ///
    /// The server uses a raw socket, so it has to provide the Ethernet and
    /// IPv4 headers itself.
    pub(crate) fn to_eth_packet_server(
        &self,
        src_mac: &[u8],
        dst_mac: &[u8],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
    ) -> Result<Vec<u8>, DhcpError> {
        let packet = self.to_dhcp_packet()?;
        gen_eth_packet(
            src_mac,
            dst_mac,
            &src_ip,
            &dst_ip,
            SERVER_PORT,
            CLIENT_PORT,
            &packet,
        )
    }

    fn new(xid: u32, config: &DhcpV4Config) -> Self {
        let mut ret = Self {
            xid,
            ..Default::default()
        };
        if let Some(src_mac) = config.src_mac.as_ref() {
            ret.chaddr[..src_mac.len()].copy_from_slice(src_mac);
        }
        if !config.host_name.is_empty() {
            ret.options
                .insert(DhcpV4Option::HostName(config.host_name.clone()));
        }
        // RFC 2132 section 9.14: the minimum length of the Client
        // Identifier option is 2 octets.  Do not emit an invalid option
        // when no client identifier was configured; in that case the
        // server identifies the client by `chaddr`.
        if config.client_id.len() >= 2 {
            ret.options.insert(DhcpV4Option::ClientIdentifier(
                config.client_id.to_vec(),
            ));
        } else if !config.client_id.is_empty() {
            log::warn!(
                "Ignoring DHCPv4 client identifier {:?}: RFC 2132 requires at \
                 least 2 octets",
                config.client_id
            );
        }
        ret
    }

    fn insert_request_opts(&mut self, config: &DhcpV4Config) {
        if config.request_opts.is_empty() {
            return;
        }
        self.options.insert(DhcpV4Option::ParameterRequestList(
            config.request_opts.to_vec(),
        ));
    }

    pub(crate) fn new_discovery(
        xid: u32,
        config: &DhcpV4Config,
        secs: u16,
    ) -> Self {
        let mut ret = Self::new(xid, config);
        ret.secs = secs;
        ret.options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Discovery));
        ret.insert_request_opts(config);
        ret
    }

    pub(crate) fn new_request(
        xid: u32,
        config: &DhcpV4Config,
        lease: &DhcpV4Lease,
        secs: u16,
    ) -> Self {
        let mut ret = Self::new(xid, config);
        ret.secs = secs;
        ret.options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Request));
        if lease.srv_id != Ipv4Addr::UNSPECIFIED {
            ret.options
                .insert(DhcpV4Option::ServerIdentifier(lease.srv_id));
        } else {
            ret.options
                .insert(DhcpV4Option::ServerIdentifier(lease.siaddr));
        }
        ret.options
            .insert(DhcpV4Option::RequestedIpAddress(lease.yiaddr));
        ret.insert_request_opts(config);
        ret
    }

    pub(crate) fn new_reboot(
        xid: u32,
        config: &DhcpV4Config,
        lease: &DhcpV4Lease,
    ) -> Self {
        let mut ret = Self::new(xid, config);
        ret.options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Request));
        ret.options
            .insert(DhcpV4Option::RequestedIpAddress(lease.yiaddr));
        ret.insert_request_opts(config);
        ret
    }

    pub(crate) fn new_renew(
        xid: u32,
        config: &DhcpV4Config,
        lease: &DhcpV4Lease,
        secs: u16,
    ) -> Self {
        // RFC 2131 section 4.3.2: DHCPREQUEST messages sent while RENEWING
        // or REBINDING identify the lease solely with `ciaddr`. Both the
        // server identifier and requested IP address options must be absent.
        let mut ret = Self::new(xid, config);
        ret.secs = secs;
        ret.ciaddr = lease.yiaddr;
        ret.options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Request));
        ret.insert_request_opts(config);
        ret
    }

    pub(crate) fn new_rebind(
        xid: u32,
        config: &DhcpV4Config,
        lease: &DhcpV4Lease,
        secs: u16,
    ) -> Self {
        Self::new_renew(xid, config, lease, secs)
    }

    /// Build an empty BOOTREPLY matching the client request header fields
    /// required by RFC 2131 Table 3.
    pub(crate) fn new_server_reply(request: &Self) -> Self {
        Self {
            op: BOOTREPLY,
            htype: request.htype,
            hlen: request.hlen,
            hops: 0,
            xid: request.xid,
            secs: 0,
            flags: request.flags,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: request.giaddr,
            chaddr: request.chaddr,
            ..Default::default()
        }
    }

    pub(crate) fn new_release(
        xid: u32,
        config: &DhcpV4Config,
        lease: &DhcpV4Lease,
    ) -> Self {
        // RFC 2131 4.4.1: DHCPRELEASE carries the released address in
        // ciaddr (servers like dnsmasq/udhcpd look up the lease by
        // ciaddr), plus server identifier and client identifier.
        // Do not reuse new_request(): its `RequestedIpAddress` option
        // makes dnsmasq zero ciaddr and drop the release silently.
        let mut ret = Self::new(xid, config);
        ret.ciaddr = lease.yiaddr;
        ret.options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Release));
        if lease.srv_id != Ipv4Addr::UNSPECIFIED {
            ret.options
                .insert(DhcpV4Option::ServerIdentifier(lease.srv_id));
        } else {
            ret.options
                .insert(DhcpV4Option::ServerIdentifier(lease.siaddr));
        }
        ret
    }

    pub(crate) fn message_type(&self) -> Option<DhcpV4MessageType> {
        self.options
            .get(DhcpV4OptionCode::MessageType)
            .and_then(|opt| {
                if let DhcpV4Option::MessageType(t) = opt {
                    Some(*t)
                } else {
                    None
                }
            })
    }

    /// Whether this message is a BOOTREPLY, as required for every
    /// message sent from a DHCP server to a client (RFC 2131 section 3).
    pub(crate) fn is_bootreply(&self) -> bool {
        self.op == BOOTREPLY
    }

    /// Whether this message is a BOOTREQUEST sent by a DHCP client.
    pub(crate) fn is_bootrequest(&self) -> bool {
        self.op == BOOTREQUEST
    }
    /// Whether this server reply is addressed to the configured client.
    ///
    /// RFC 2131 Table 5 requires the server to copy the client's
    /// `chaddr` into its DHCPOFFER, DHCPACK and DHCPNAK replies.
    /// RFC 6842 section 3 also requires the Client Identifier option to
    /// be echoed unaltered when the client sent one.  A missing Client
    /// Identifier is accepted for compatibility with servers that still
    /// follow the original RFC 2131 rule of not returning it.
    pub(crate) fn is_for_client(&self, config: &DhcpV4Config) -> bool {
        if let Some(mac) = config.src_mac.as_ref() {
            if usize::from(self.hlen) < mac.len()
                || self.chaddr[..mac.len()] != mac[..]
            {
                return false;
            }
        }
        if !config.client_id.is_empty() {
            if let Some(DhcpV4Option::ClientIdentifier(id)) =
                self.options.get(DhcpV4OptionCode::ClientIdentifier)
            {
                if id.as_slice() != config.client_id.as_slice() {
                    return false;
                }
            }
        }
        true
    }

    pub(crate) fn lease(&self) -> Option<DhcpV4Lease> {
        match DhcpV4Lease::new_from_msg(self) {
            Ok(l) => Some(l),
            Err(e) => {
                log::debug!("{e}");
                None
            }
        }
    }
}

fn gen_eth_packet(
    src_mac: &[u8],
    dst_mac: &[u8],
    src_ip: &Ipv4Addr,
    dst_ip: &Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, DhcpError> {
    const ETH_MAC_LEN: usize = HW_ADDR_LEN_ETHERNET as usize;
    let mut src_mac_raw = [0u8; ETH_MAC_LEN];
    let mut dst_mac_raw = [0u8; ETH_MAC_LEN];

    if src_mac.len() < ETH_MAC_LEN {
        src_mac_raw[..src_mac.len()].copy_from_slice(src_mac)
    } else {
        src_mac_raw.copy_from_slice(&src_mac[..ETH_MAC_LEN])
    }

    if dst_mac.len() < ETH_MAC_LEN {
        dst_mac_raw[..dst_mac.len()].copy_from_slice(dst_mac)
    } else {
        dst_mac_raw.copy_from_slice(&dst_mac[..ETH_MAC_LEN])
    }

    let builder =
        etherparse::PacketBuilder::ethernet2(src_mac_raw, dst_mac_raw)
            .ipv4(src_ip.octets(), dst_ip.octets(), DEFAULT_TTL)
            .udp(src_port, dst_port);

    let mut packet = Vec::<u8>::with_capacity(builder.size(payload.len()));

    builder.write(&mut packet, payload).map_err(|e| {
        DhcpError::new(
            ErrorKind::Bug,
            format!("Failed to generate ethernet packet: {e}"),
        )
    })?;

    Ok(packet)
}

#[cfg(test)]
mod test {
    use super::*;

    fn raw_dhcp_msg(
        options: &[u8],
        file: &[u8; MAX_FILE_LEN],
        sname: &[u8; MAX_SNAME_LEN],
    ) -> Vec<u8> {
        let mut raw = vec![0u8; 236];
        raw[0] = BOOTREQUEST;
        raw[1] = ARP_HW_TYPE_ETHERNET;
        raw[2] = HW_ADDR_LEN_ETHERNET;
        raw[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        raw[44..108].copy_from_slice(sname);
        raw[108..236].copy_from_slice(file);
        raw.extend_from_slice(&DHCPV4_MAGIC_COOKIE);
        raw.extend_from_slice(options);
        raw
    }

    #[test]
    fn test_parse_sname_option_overload() {
        let file = [0u8; MAX_FILE_LEN];
        let mut sname = [0u8; MAX_SNAME_LEN];
        // Router 192.0.2.1 stored in the overloaded sname field. The
        // 0xc0 octet is invalid UTF-8, so decoding this as a string must
        // not be attempted.
        sname[..7].copy_from_slice(&[3, 4, 192, 0, 2, 1, 0xff]);
        let raw = raw_dhcp_msg(&[53, 1, 5, 52, 1, 2, 0xff], &file, &sname);

        let msg = DhcpV4Message::parse(&raw).unwrap();

        assert_eq!(msg.option_overload, 2);
        assert_eq!(
            msg.options.get(DhcpV4OptionCode::Router),
            Some(&DhcpV4Option::Router(vec![Ipv4Addr::new(192, 0, 2, 1)]))
        );
    }

    #[test]
    fn test_parse_file_option_overload_with_binary_sname() {
        let mut file = [0u8; MAX_FILE_LEN];
        let mut sname = [0u8; MAX_SNAME_LEN];
        // Router 192.0.2.2 stored in the overloaded file field.
        file[..7].copy_from_slice(&[3, 4, 192, 0, 2, 2, 0xff]);
        // sname is not overloaded and is not valid UTF-8. It must not
        // make the whole message unparsable.
        sname[..3].copy_from_slice(&[0xc0, 0xc0, 0xc0]);
        let raw = raw_dhcp_msg(&[53, 1, 5, 52, 1, 1, 0xff], &file, &sname);

        let msg = DhcpV4Message::parse(&raw).unwrap();

        assert_eq!(msg.option_overload, 1);
        assert_eq!(
            msg.options.get(DhcpV4OptionCode::Router),
            Some(&DhcpV4Option::Router(vec![Ipv4Addr::new(192, 0, 2, 2)]))
        );
    }

    #[test]
    fn test_parse_non_utf8_sname_without_overload() {
        let file = [0u8; MAX_FILE_LEN];
        let mut sname = [0xc0u8; MAX_SNAME_LEN];
        sname[MAX_SNAME_LEN - 1] = 0;
        let raw = raw_dhcp_msg(&[53, 1, 2, 0xff], &file, &sname);

        assert!(DhcpV4Message::parse(&raw).is_ok());
    }

    #[test]
    fn test_parse_option_overload_concatenates_in_field_order() {
        let mut file = [0u8; MAX_FILE_LEN];
        let mut sname = [0u8; MAX_SNAME_LEN];
        // DNS server 8.8.8.8 in file, 1.1.1.1 in sname, plus another
        // instance in the options field. RFC 3396 requires them to be
        // concatenated in options, file, sname order.
        file[..8].copy_from_slice(&[6, 4, 8, 8, 8, 8, 0xff, 0]);
        sname[..8].copy_from_slice(&[6, 4, 1, 1, 1, 1, 0xff, 0]);
        let raw = raw_dhcp_msg(
            &[6, 4, 8, 8, 4, 4, 53, 1, 5, 52, 1, 3, 0xff],
            &file,
            &sname,
        );

        let msg = DhcpV4Message::parse(&raw).unwrap();

        assert_eq!(msg.option_overload, 3);
        assert_eq!(
            msg.options.get(DhcpV4OptionCode::DomainNameServer),
            Some(&DhcpV4Option::DomainNameServer(vec![
                Ipv4Addr::new(8, 8, 4, 4),
                Ipv4Addr::new(8, 8, 8, 8),
                Ipv4Addr::new(1, 1, 1, 1),
            ]))
        );
    }

    #[test]
    fn test_empty_parameter_request_list_is_not_emitted() {
        let mut config = DhcpV4Config::new("eth1");
        config.override_request_dhcp_opts(&[]);

        let msg = DhcpV4Message::new_discovery(0x1234_5678, &config, 0);

        assert!(
            msg.options
                .get(DhcpV4OptionCode::ParameterRequestList)
                .is_none()
        );
    }

    #[test]
    fn test_release_msg() {
        let mut config = DhcpV4Config::new("eth1");
        config
            .set_iface_mac_raw(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01])
            .unwrap()
            .use_mac_as_client_id();
        let mut opts = DhcpV4Options::new();
        opts.insert(DhcpV4Option::IpAddressLeaseTime(100));
        opts.insert(DhcpV4Option::ServerIdentifier(Ipv4Addr::new(
            192, 0, 2, 1,
        )));
        let lease = DhcpV4Lease::new_from_msg(&DhcpV4Message {
            yiaddr: Ipv4Addr::new(192, 0, 2, 115),
            options: opts,
            ..Default::default()
        })
        .unwrap();

        let msg = DhcpV4Message::new_release(0x20260823, &config, &lease);

        // RFC 2131 4.4.1: the released address must be in ciaddr,
        // otherwise the server cannot find the lease.
        assert_eq!(msg.ciaddr, lease.yiaddr);
        assert_eq!(msg.message_type(), Some(DhcpV4MessageType::Release));
        // RFC 2131 table 5: DHCPRELEASE carries zero in the `secs` field.
        assert_eq!(msg.secs, 0);
        assert_eq!(
            msg.options.get(DhcpV4OptionCode::ServerIdentifier),
            Some(&DhcpV4Option::ServerIdentifier(lease.srv_id))
        );
        // dnsmasq zeroes ciaddr when the Requested IP Address option is
        // present and then silently drops the RELEASE.
        assert!(
            msg.options
                .get(DhcpV4OptionCode::RequestedIpAddress)
                .is_none()
        );
        assert_eq!(
            DhcpV4Message::parse(&msg.to_dhcp_packet().unwrap())
                .unwrap()
                .ciaddr,
            lease.yiaddr
        );
    }

    #[test]
    fn test_reboot_msg() {
        let mut config = DhcpV4Config::new("eth1");
        config
            .set_iface_mac_raw(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01])
            .unwrap()
            .use_mac_as_client_id();

        let mut opts = DhcpV4Options::new();
        opts.insert(DhcpV4Option::IpAddressLeaseTime(100));
        opts.insert(DhcpV4Option::ServerIdentifier(Ipv4Addr::new(
            192, 0, 2, 1,
        )));
        let lease = DhcpV4Lease::new_from_msg(&DhcpV4Message {
            yiaddr: Ipv4Addr::new(192, 0, 2, 115),
            options: opts,
            ..Default::default()
        })
        .unwrap();

        let msg = DhcpV4Message::new_reboot(0x20260823, &config, &lease);

        assert_eq!(msg.message_type(), Some(DhcpV4MessageType::Request));
        // RFC 2131 4.3.2 INIT-REBOOT: 'requested IP address' MUST be the
        // cached address, 'ciaddr' MUST be zero and 'server identifier' MUST
        // NOT be present.
        assert_eq!(
            msg.options.get(DhcpV4OptionCode::RequestedIpAddress),
            Some(&DhcpV4Option::RequestedIpAddress(lease.yiaddr))
        );
        assert_eq!(msg.ciaddr, Ipv4Addr::UNSPECIFIED);
        assert!(
            msg.options
                .get(DhcpV4OptionCode::ServerIdentifier)
                .is_none()
        );
    }

    #[test]
    fn test_request_msg_server_identifier() {
        let mut config = DhcpV4Config::new("eth1");
        config
            .set_iface_mac_raw(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01])
            .unwrap()
            .use_mac_as_client_id();

        let mut opts = DhcpV4Options::new();
        opts.insert(DhcpV4Option::IpAddressLeaseTime(100));
        opts.insert(DhcpV4Option::ServerIdentifier(Ipv4Addr::new(
            192, 0, 2, 1,
        )));
        let lease = DhcpV4Lease::new_from_msg(&DhcpV4Message {
            yiaddr: Ipv4Addr::new(192, 0, 2, 115),
            options: opts,
            ..Default::default()
        })
        .unwrap();

        let msg = DhcpV4Message::new_request(0x20260823, &config, &lease, 0);
        assert_eq!(
            msg.options.get(DhcpV4OptionCode::ServerIdentifier),
            Some(&DhcpV4Option::ServerIdentifier(lease.srv_id))
        );

        // Without a server identifier, fall back to the next-server
        // address.
        let mut fallback_opts = DhcpV4Options::new();
        fallback_opts.insert(DhcpV4Option::IpAddressLeaseTime(100));
        let fallback_lease = DhcpV4Lease::new_from_msg(&DhcpV4Message {
            siaddr: Ipv4Addr::new(192, 0, 2, 1),
            yiaddr: Ipv4Addr::new(192, 0, 2, 115),
            options: fallback_opts,
            ..Default::default()
        })
        .unwrap();
        assert!(fallback_lease.srv_id.is_unspecified());

        let msg =
            DhcpV4Message::new_request(0x20260823, &config, &fallback_lease, 0);
        assert_eq!(
            msg.options.get(DhcpV4OptionCode::ServerIdentifier),
            Some(&DhcpV4Option::ServerIdentifier(fallback_lease.siaddr))
        );
    }

    #[test]
    fn test_renew_rebind_msg_has_only_ciaddr_lease_identity() {
        let mut config = DhcpV4Config::new("eth1");
        config
            .set_iface_mac_raw(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01])
            .unwrap()
            .use_mac_as_client_id();

        let mut opts = DhcpV4Options::new();
        opts.insert(DhcpV4Option::IpAddressLeaseTime(100));
        opts.insert(DhcpV4Option::ServerIdentifier(Ipv4Addr::new(
            192, 0, 2, 1,
        )));
        let lease = DhcpV4Lease::new_from_msg(&DhcpV4Message {
            yiaddr: Ipv4Addr::new(192, 0, 2, 115),
            options: opts,
            ..Default::default()
        })
        .unwrap();

        for msg in [
            DhcpV4Message::new_renew(0x20260918, &config, &lease, 7),
            DhcpV4Message::new_rebind(0x20260918, &config, &lease, 8),
        ] {
            let msg =
                DhcpV4Message::parse(&msg.to_dhcp_packet().unwrap()).unwrap();
            assert_eq!(msg.ciaddr, lease.yiaddr);
            assert!(
                msg.options
                    .get(DhcpV4OptionCode::ServerIdentifier)
                    .is_none()
            );
            assert!(
                msg.options
                    .get(DhcpV4OptionCode::RequestedIpAddress)
                    .is_none()
            );
            assert_eq!(
                msg.options.get(DhcpV4OptionCode::ParameterRequestList),
                Some(&DhcpV4Option::ParameterRequestList(
                    config.request_opts.to_vec()
                ))
            );
        }
    }

    #[test]
    fn test_secs_header_field() {
        let mut config = DhcpV4Config::new("eth1");
        config
            .set_iface_mac_raw(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01])
            .unwrap()
            .use_mac_as_client_id();

        let discovery = DhcpV4Message::new_discovery(0x20260918, &config, 1234);
        assert_eq!(discovery.secs, 1234);
        let raw = discovery.to_dhcp_packet().unwrap();
        assert_eq!(DhcpV4Message::parse(&raw).unwrap().secs, 1234);

        let mut opts = DhcpV4Options::new();
        opts.insert(DhcpV4Option::IpAddressLeaseTime(100));
        opts.insert(DhcpV4Option::ServerIdentifier(Ipv4Addr::new(
            192, 0, 2, 1,
        )));
        let lease = DhcpV4Lease::new_from_msg(&DhcpV4Message {
            yiaddr: Ipv4Addr::new(192, 0, 2, 115),
            options: opts,
            ..Default::default()
        })
        .unwrap();

        // RFC 2131 section 3.1: the DHCPREQUEST must reuse the
        // DHCPDISCOVER's `secs` value.
        let request =
            DhcpV4Message::new_request(0x20260918, &config, &lease, 1234);
        assert_eq!(request.secs, discovery.secs);

        let renew = DhcpV4Message::new_renew(0x20260918, &config, &lease, 7);
        assert_eq!(renew.secs, 7);

        let rebind = DhcpV4Message::new_rebind(0x20260918, &config, &lease, 8);
        assert_eq!(rebind.secs, 8);
    }

    #[test]
    fn test_client_identifier_shorter_than_two_octets_is_not_emitted() {
        // RFC 2132 9.14: the minimum Client Identifier length is 2.
        let mut config = DhcpV4Config::new("eth1");
        let msg = DhcpV4Message::new_discovery(0x1234_5678, &config, 0);
        assert!(
            msg.options
                .get(DhcpV4OptionCode::ClientIdentifier)
                .is_none()
        );

        config.set_client_id(1, &[]);
        let msg = DhcpV4Message::new_discovery(0x1234_5678, &config, 0);
        assert!(
            msg.options
                .get(DhcpV4OptionCode::ClientIdentifier)
                .is_none()
        );

        config.set_client_id(1, &[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let msg = DhcpV4Message::new_discovery(0x1234_5678, &config, 0);
        assert_eq!(
            msg.options.get(DhcpV4OptionCode::ClientIdentifier),
            Some(&DhcpV4Option::ClientIdentifier(vec![
                1, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01
            ]))
        );
    }

    #[test]
    fn test_broadcast_packet_source_ip_follows_ciaddr() {
        let mut config = DhcpV4Config::new("eth1");
        config
            .set_iface_mac_raw(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01])
            .unwrap();
        let mut opts = DhcpV4Options::new();
        opts.insert(DhcpV4Option::IpAddressLeaseTime(100));
        opts.insert(DhcpV4Option::ServerIdentifier(Ipv4Addr::new(
            192, 0, 2, 1,
        )));
        let lease = DhcpV4Lease::new_from_msg(&DhcpV4Message {
            yiaddr: Ipv4Addr::new(192, 0, 2, 115),
            options: opts,
            ..Default::default()
        })
        .unwrap();

        // Ethernet header is 14 octets; the IPv4 source address starts at
        // offset 12 of the IPv4 header, i.e. octet 26 of the frame.
        let discovery = DhcpV4Message::new_discovery(0x20260918, &config, 0);
        let frame = discovery.to_eth_packet_broadcast().unwrap();
        assert_eq!(&frame[26..30], &[0, 0, 0, 0]);

        let rebind = DhcpV4Message::new_rebind(0x20260918, &config, &lease, 8);
        let frame = rebind.to_eth_packet_broadcast().unwrap();
        assert_eq!(&frame[26..30], &[192, 0, 2, 115]);
    }

    #[test]
    fn test_unicast_packet_uses_server_identifier_as_dst_ip() {
        let mut config = DhcpV4Config::new("eth1");
        config
            .set_iface_mac_raw(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01])
            .unwrap();
        let mut opts = DhcpV4Options::new();
        opts.insert(DhcpV4Option::IpAddressLeaseTime(100));
        opts.insert(DhcpV4Option::ServerIdentifier(Ipv4Addr::new(
            192, 0, 2, 1,
        )));
        let lease = DhcpV4Lease::new_from_msg(&DhcpV4Message {
            yiaddr: Ipv4Addr::new(192, 0, 2, 115),
            siaddr: Ipv4Addr::new(192, 0, 2, 2),
            options: opts,
            ..Default::default()
        })
        .unwrap();

        let msg = DhcpV4Message::new_release(0x20260918, &config, &lease);
        let dst_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let frame = msg.to_eth_packet_unicast(&lease, &dst_mac).unwrap();

        assert_eq!(&frame[0..6], &dst_mac);
        // IPv4 destination address starts at octet 30 of the frame.
        assert_eq!(&frame[30..34], &[192, 0, 2, 1]);
    }
}
