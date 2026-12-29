// SPDX-License-Identifier: Apache-2.0

use std::{
    ffi::CString,
    future::Future,
    net::Ipv4Addr,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::io::RawFd,
    },
};

use nix::{
    errno::Errno,
    sys::socket::{AddressFamily, MsgFlags, SockFlag, SockProtocol, SockType},
};
use tokio::{io::unix::AsyncFd, net::UdpSocket};

use super::{
    bpf::{apply_dhcp_bpf, apply_dhcp_bpf_for_port},
    msg::{DhcpV4Message, DhcpV4MessageType},
    proiscuous::enable_promiscuous_mode,
};
use crate::{
    DhcpError, DhcpV4Config, DhcpV4Lease, DhcpV4Option, DhcpV4OptionCode,
    ETH_ALEN, ErrorKind, register_owned_fd,
};

const PACKET_HOST: u8 = 0; // a packet addressed to the local host
pub(crate) const SERVER_PORT: u16 = 67;
pub(crate) const CLIENT_PORT: u16 = 68;

/// Reply from a DHCP server to a DHCPREQUEST used for verifying or
/// (re)acquiring a lease.
pub(crate) enum DhcpV4Reply {
    /// DHCPACK carrying the granted lease.
    Ack(Box<DhcpV4Lease>),
    /// DHCPNAK: the server refused the request.
    Nak,
}

pub(crate) trait DhcpV4Socket {
    fn recv(&self) -> impl Future<Output = Result<Vec<u8>, DhcpError>> + Send;
    fn send(
        &self,
        buffer: &[u8],
    ) -> impl Future<Output = Result<(), DhcpError>> + Send;

    fn is_raw(&self) -> bool;

    fn recv_dhcp_lease(
        &self,
        expected: DhcpV4MessageType,
        xid: u32,
        config: &DhcpV4Config,
    ) -> impl Future<Output = Result<Option<DhcpV4Lease>, DhcpError>> + Send
    where
        Self: Sync,
    {
        async move {
            let buffer: Vec<u8> = self.recv().await?;
            log::trace!("Received DHCP reply {buffer:?}");
            let reply_dhcp_msg = if self.is_raw() {
                DhcpV4Message::parse_eth_packet(&buffer)?
            } else {
                DhcpV4Message::parse(&buffer)?
            };
            if !reply_dhcp_msg.is_bootreply() {
                log::debug!(
                    "Dropping DHCP message due to unexpected op field {}",
                    reply_dhcp_msg.op
                );
                return Ok(None);
            }
            let message_type = if let Some(t) = reply_dhcp_msg.message_type() {
                t
            } else {
                log::debug!(
                    "Dropping DHCP message due to missing message type option"
                );
                return Ok(None);
            };
            if reply_dhcp_msg.xid != xid {
                log::debug!(
                    "Dropping DHCP message due to xid miss-match. Expecting \
                     {}, got {}",
                    xid,
                    reply_dhcp_msg.xid
                );
                return Ok(None);
            }
            if !reply_dhcp_msg.is_for_client(config) {
                log::debug!(
                    "Dropping DHCP message not addressed to this client: \
                     {reply_dhcp_msg:?}"
                );
                return Ok(None);
            }
            if message_type != expected {
                log::debug!(
                    "Dropping DHCP message due to type miss-match. Expecting \
                     {expected}, got {message_type}",
                );
                return Ok(None);
            }
            if let Some(lease) = reply_dhcp_msg.lease() {
                Ok(Some(lease))
            } else {
                log::debug!(
                    "No lease found in the reply from DHCP server \
                     {reply_dhcp_msg:?}"
                );
                Ok(None)
            }
        }
    }

    /// Wait for a DHCP server reply to a DHCPREQUEST, distinguishing between
    /// DHCPACK (lease granted) and DHCPNAK (request refused). Returns `None`
    /// for packets that should be ignored (wrong xid, unexpected message type
    /// or a DHCPACK without a usable lease).
    fn recv_dhcp_reply(
        &self,
        xid: u32,
        config: &DhcpV4Config,
    ) -> impl Future<Output = Result<Option<DhcpV4Reply>, DhcpError>> + Send
    where
        Self: Sync,
    {
        self.recv_dhcp_reply_from(xid, config, None)
    }

    fn recv_dhcp_reply_from(
        &self,
        xid: u32,
        config: &DhcpV4Config,
        server: Option<Ipv4Addr>,
    ) -> impl Future<Output = Result<Option<DhcpV4Reply>, DhcpError>> + Send
    where
        Self: Sync,
    {
        async move {
            let buffer: Vec<u8> = self.recv().await?;
            log::trace!("Received DHCP reply {buffer:?}");
            let reply_dhcp_msg = if self.is_raw() {
                DhcpV4Message::parse_eth_packet(&buffer)?
            } else {
                DhcpV4Message::parse(&buffer)?
            };
            if !reply_dhcp_msg.is_bootreply() {
                log::debug!(
                    "Dropping DHCP message due to unexpected op field {}",
                    reply_dhcp_msg.op
                );
                return Ok(None);
            }
            let message_type = if let Some(t) = reply_dhcp_msg.message_type() {
                t
            } else {
                log::debug!(
                    "Dropping DHCP message due to missing message type option"
                );
                return Ok(None);
            };
            if reply_dhcp_msg.xid != xid {
                log::debug!(
                    "Dropping DHCP message due to xid miss-match. Expecting \
                     {}, got {}",
                    xid,
                    reply_dhcp_msg.xid
                );
                return Ok(None);
            }
            if !reply_dhcp_msg.is_for_client(config) {
                log::debug!(
                    "Dropping DHCP message not addressed to this client: \
                     {reply_dhcp_msg:?}"
                );
                return Ok(None);
            }
            if let Some(server) = server {
                if reply_dhcp_msg
                    .options
                    .get(DhcpV4OptionCode::ServerIdentifier)
                    != Some(&DhcpV4Option::ServerIdentifier(server))
                {
                    log::debug!(
                        "Dropping DHCP reply from an unexpected server"
                    );
                    return Ok(None);
                }
            }
            match message_type {
                DhcpV4MessageType::Ack => {
                    if let Some(lease) = reply_dhcp_msg.lease() {
                        Ok(Some(DhcpV4Reply::Ack(Box::new(lease))))
                    } else {
                        log::debug!(
                            "No lease found in the DHCPACK from DHCP server \
                             {reply_dhcp_msg:?}"
                        );
                        Ok(None)
                    }
                }
                DhcpV4MessageType::Nack => Ok(Some(DhcpV4Reply::Nak)),
                _ => {
                    log::debug!(
                        "Dropping DHCP message due to unexpected type {}, \
                         expecting DHCPACK or DHCPNAK",
                        message_type
                    );
                    Ok(None)
                }
            }
        }
    }
}

/// Wait for a DHCPACK or DHCPNAK reply to the DHCPREQUEST carrying `xid`.
///
/// Packets rejected by `DhcpV4Socket::recv_dhcp_reply_from` and receive
/// errors are ignored until a valid reply arrives, matching the behavior
/// shared by request, reboot, renew, and rebind.
pub(crate) async fn recv_dhcp_reply_loop(
    socket: &(impl DhcpV4Socket + Sync),
    xid: u32,
    config: &DhcpV4Config,
    server: Option<Ipv4Addr>,
) -> DhcpV4Reply {
    loop {
        let received = match server {
            Some(server) => {
                socket.recv_dhcp_reply_from(xid, config, Some(server)).await
            }
            None => socket.recv_dhcp_reply(xid, config).await,
        };
        match received {
            Ok(Some(reply)) => return reply,
            Ok(None) => (),
            Err(e) => log::info!("Ignoring invalid DHCP package: {e}"),
        }
    }
}

#[derive(Debug)]
pub(crate) struct DhcpRawSocket {
    fd: AsyncFd<OwnedFd>,
}

impl DhcpRawSocket {
    pub(crate) fn new(config: &DhcpV4Config) -> Result<Self, DhcpError> {
        let iface_index = config.iface_index as libc::c_int;
        let fd = create_raw_eth_socket()?;

        apply_dhcp_bpf(fd.as_raw_fd())?;

        let src_mac = config.src_mac.unwrap_or_default();
        bind_raw_socket(
            fd.as_raw_fd(),
            libc::ETH_P_ALL,
            iface_index,
            &src_mac,
        )?;

        if config.is_proxy {
            enable_promiscuous_mode(fd.as_raw_fd(), iface_index)?;
        }

        log::debug!("Raw socket created {}", fd.as_raw_fd());
        Ok(DhcpRawSocket {
            fd: register_owned_fd(fd)?,
        })
    }

    /// Create a raw socket receiving DHCPv4 requests sent to the server
    /// port (67) on `iface_index`.
    pub(crate) fn new_server(
        iface_index: u32,
        src_mac: &[u8; ETH_ALEN],
    ) -> Result<Self, DhcpError> {
        let iface_index = iface_index as libc::c_int;
        let fd = create_raw_eth_socket()?;

        apply_dhcp_bpf_for_port(
            fd.as_raw_fd(),
            super::bpf::DHCPV4_SERVER_PORT,
        )?;

        bind_raw_socket(fd.as_raw_fd(), libc::ETH_P_ALL, iface_index, src_mac)?;

        log::debug!("Server raw socket created {}", fd.as_raw_fd());
        Ok(DhcpRawSocket {
            fd: register_owned_fd(fd)?,
        })
    }
}

impl DhcpV4Socket for DhcpRawSocket {
    fn is_raw(&self) -> bool {
        true
    }

    async fn send(&self, eth_packet: &[u8]) -> Result<(), DhcpError> {
        let mut sent = 0;
        log::trace!("Sending ethernet packet: {eth_packet:?}");
        while sent < eth_packet.len() {
            let mut guard = self.fd.writable().await?;

            // `try_io()` returns `Ok(Err(_))` for every error except
            // `WouldBlock`; discarding it would hide persistent send
            // failures and spin the loop.
            match guard.try_io(|inner| {
                let n = nix::sys::socket::send(
                    inner.get_ref().as_raw_fd(),
                    &eth_packet[sent..],
                    MsgFlags::empty(),
                )?;
                Ok(n)
            }) {
                Ok(Ok(0)) => {
                    return Err(DhcpError::new(
                        ErrorKind::IoError,
                        "Raw socket send made no progress".to_string(),
                    ));
                }
                Ok(Ok(n)) => sent += n,
                Ok(Err(e)) => {
                    return Err(DhcpError::new(
                        ErrorKind::IoError,
                        format!("Failed to send packet to raw socket: {e}"),
                    ));
                }
                // WouldBlock: `try_io()` already cleared the readiness,
                // wait for the next writable event.
                Err(_) => continue,
            }
        }

        Ok(())
    }

    // TODO:
    //  * Receive till `Maximum DHCP Message Size`
    async fn recv(&self) -> Result<Vec<u8>, DhcpError> {
        let mut buffer = [0u8; 1500];
        let rc = loop {
            let mut guard = self.fd.readable().await?;

            if let Ok(s) = guard.try_io(|inner| {
                Ok(nix::sys::socket::recv(
                    inner.get_ref().as_raw_fd(),
                    &mut buffer,
                    MsgFlags::empty(),
                )?)
            }) {
                break s?;
            }
        };

        log::trace!("Raw socket received {:?}", &buffer[..rc]);
        Ok(buffer[..rc].to_vec())
    }
}

/// Look up a neighbour's Ethernet address in the kernel ARP cache.
///
/// A raw packet socket bypasses the IP stack, so it cannot ask the
/// kernel to resolve the DHCP server's link-layer address.  When the
/// server MAC was not learned from a raw-socket reply, use the ARP
/// cache instead of falling back to a broadcast frame.
pub(crate) fn get_neighbour_mac(
    iface_name: &str,
    ip: Ipv4Addr,
) -> Result<[u8; ETH_ALEN], DhcpError> {
    let iface_name_cstr = CString::new(iface_name)?;
    let iface_bytes = iface_name_cstr.as_bytes_with_nul();
    if iface_bytes.len() > 16 {
        return Err(DhcpError::new(
            ErrorKind::InvalidArgument,
            format!("Interface name {iface_name} is too long for ARP lookup"),
        ));
    }

    let fd = unsafe {
        libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
    };
    if fd < 0 {
        return Err(DhcpError::new(
            ErrorKind::IoError,
            format!(
                "Failed to create socket for ARP lookup: {}",
                Errno::last()
            ),
        ));
    }

    let mut req: libc::arpreq = unsafe { std::mem::zeroed() };
    for (dst, src) in req.arp_dev.iter_mut().zip(iface_bytes) {
        *dst = *src as libc::c_char;
    }
    // `arp_pa` is a generic sockaddr carrying a sockaddr_in for IPv4.
    unsafe {
        let pa =
            &mut req.arp_pa as *mut libc::sockaddr as *mut libc::sockaddr_in;
        (*pa).sin_family = libc::AF_INET as libc::sa_family_t;
        (*pa).sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        };
    }

    let rc = unsafe { libc::ioctl(fd, libc::SIOCGARP as _, &mut req) };
    let errno = Errno::last();
    unsafe {
        libc::close(fd);
    }
    if rc < 0 {
        return Err(DhcpError::new(
            ErrorKind::IoError,
            format!(
                "No ARP entry for DHCP server {ip} on {iface_name}: {errno}"
            ),
        ));
    }
    if req.arp_flags & libc::ATF_COM == 0 {
        return Err(DhcpError::new(
            ErrorKind::IoError,
            format!(
                "ARP entry for DHCP server {ip} on {iface_name} is incomplete"
            ),
        ));
    }

    let mut mac = [0u8; ETH_ALEN];
    for (slot, byte) in mac.iter_mut().zip(req.arp_ha.sa_data.iter()) {
        *slot = *byte as u8;
    }
    log::debug!("Resolved DHCP server {ip} MAC to {mac:?}");
    Ok(mac)
}

fn create_raw_eth_socket() -> Result<OwnedFd, DhcpError> {
    nix::sys::socket::socket(
        AddressFamily::Packet,
        SockType::Raw,
        SockFlag::SOCK_NONBLOCK,
        Some(SockProtocol::EthAll),
    )
    .map_err(|e| {
        DhcpError::new(
            ErrorKind::Bug,
            format!("Failed to create raw ethernet socket: {e}"),
        )
    })
}

fn bind_raw_socket(
    fd: RawFd,
    eth_protocol: libc::c_int,
    iface_index: libc::c_int,
    mac_address: &[u8; ETH_ALEN],
) -> Result<(), DhcpError> {
    let mut sll_addr: [libc::c_uchar; 8] = [0; 8];

    sll_addr[..ETH_ALEN].clone_from_slice(&mac_address[..ETH_ALEN]);

    let mut socket_addr = libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as libc::c_ushort,
        sll_protocol: (eth_protocol as libc::c_ushort).to_be(),
        sll_ifindex: iface_index,
        sll_hatype: libc::ARPHRD_ETHER as libc::c_ushort,
        sll_pkttype: PACKET_HOST as libc::c_uchar,
        sll_halen: libc::ETH_ALEN as libc::c_uchar,
        sll_addr,
    };

    unsafe {
        let addr_ptr = std::mem::transmute::<
            *mut libc::sockaddr_ll,
            *mut libc::sockaddr,
        >(&mut socket_addr);
        match libc::bind(
            fd,
            addr_ptr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        ) {
            0 => Ok(()),
            rc => Err(DhcpError::new(
                ErrorKind::Bug,
                format!("Failed to bind socket: {rc}"),
            )),
        }
    }
}

#[derive(Debug)]
/// Connected UDP socket used for unicast DHCPv4 messages.
///
/// Connecting the socket limits delivery to datagrams whose source address
/// and port match the DHCP server (`srv_id:67`). Replies from any other
/// source are filtered by the kernel, unlike the raw rebinding socket.
pub(crate) struct DhcpUdpV4Socket {
    socket: UdpSocket,
}

impl DhcpUdpV4Socket {
    pub(crate) async fn new(
        iface_name: &str,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
    ) -> Result<Self, DhcpError> {
        if dst_ip.is_unspecified() {
            return Err(DhcpError::new(
                ErrorKind::InvalidArgument,
                format!(
                    "Cannot create unicast DHCPv4 socket on {iface_name} \
                     without a server identifier"
                ),
            ));
        }
        log::debug!(
            "Creating UDP socket from {src_ip}:{} to {dst_ip}:{}",
            CLIENT_PORT,
            SERVER_PORT
        );
        let socket = UdpSocket::bind((src_ip, CLIENT_PORT)).await?;
        bind_socket_to_iface(socket.as_raw_fd(), iface_name)?;
        socket.connect((dst_ip, SERVER_PORT)).await?;
        log::debug!("Finished UDP socket creation");

        Ok(Self { socket })
    }
}

impl DhcpV4Socket for DhcpUdpV4Socket {
    fn is_raw(&self) -> bool {
        false
    }

    async fn send(&self, packet: &[u8]) -> Result<(), DhcpError> {
        log::trace!("Sending DHCP packet: {packet:?}");
        let mut sent = 0;
        while sent < packet.len() {
            sent += self.socket.send(&packet[sent..]).await?;
        }
        Ok(())
    }

    async fn recv(&self) -> Result<Vec<u8>, DhcpError> {
        // TODO: Add support of `Maximum DHCP Message Size` option
        let mut buffer = [0u8; 1500];
        let received = self.socket.recv(&mut buffer).await?;
        Ok(buffer[..received].to_vec())
    }
}

fn bind_socket_to_iface(fd: RawFd, iface_name: &str) -> Result<(), DhcpError> {
    let iface_name_cstr = CString::new(iface_name)?;

    unsafe {
        let rc = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            iface_name_cstr.as_ptr() as *const libc::c_void,
            bind_socket_to_iface_optlen(&iface_name_cstr),
        );
        if rc != 0 {
            return Err(DhcpError::new(
                ErrorKind::Bug,
                format!(
                    "Failed to bind socket to interface {} with error: {}",
                    iface_name,
                    Errno::last(),
                ),
            ));
        }
    }
    Ok(())
}

fn bind_socket_to_iface_optlen(iface_name_cstr: &CString) -> libc::socklen_t {
    // SO_BINDTODEVICE takes a null-terminated interface name, so the option
    // length must cover the name plus its terminating NUL.
    iface_name_cstr.as_bytes_with_nul().len() as libc::socklen_t
}

#[cfg(test)]
mod test {
    use std::future::Future;

    use super::*;

    struct MockDhcpV4Socket {
        packets: std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>,
    }

    impl MockDhcpV4Socket {
        fn new(packets: Vec<Vec<u8>>) -> Self {
            Self {
                packets: std::sync::Mutex::new(packets.into()),
            }
        }
    }

    impl DhcpV4Socket for MockDhcpV4Socket {
        fn recv(
            &self,
        ) -> impl Future<Output = Result<Vec<u8>, DhcpError>> + Send {
            let packet = self.packets.lock().unwrap().pop_front();
            async move {
                packet.ok_or_else(|| {
                    DhcpError::new(
                        ErrorKind::IoError,
                        "mock socket has no more packets".to_string(),
                    )
                })
            }
        }

        async fn send(&self, _buffer: &[u8]) -> Result<(), DhcpError> {
            Ok(())
        }

        fn is_raw(&self) -> bool {
            false
        }
    }

    #[test]
    fn test_get_neighbour_mac_reports_missing_entry() {
        // 192.0.2.254 is in the TEST-NET-1 range and must not have an ARP
        // entry on the loopback interface.
        assert!(
            get_neighbour_mac("lo", Ipv4Addr::new(192, 0, 2, 254)).is_err()
        );
    }

    #[test]
    fn test_bind_socket_to_iface_optlen_is_interface_name_length() {
        for (iface_name, expected) in
            [("", 1), ("lo", 3), ("eth0", 5), ("wlan0", 6)]
        {
            let iface_name_cstr = CString::new(iface_name).unwrap();
            assert_eq!(bind_socket_to_iface_optlen(&iface_name_cstr), expected);
        }
    }

    #[tokio::test]
    async fn test_udp_socket_rejects_unspecified_server_id() {
        let err = DhcpUdpV4Socket::new(
            "lo",
            Ipv4Addr::new(192, 0, 2, 100),
            Ipv4Addr::UNSPECIFIED,
        )
        .await
        .unwrap_err();

        assert_eq!(err.kind(), ErrorKind::InvalidArgument);
    }

    #[tokio::test]
    async fn test_recv_dhcp_reply_recognizes_nak() {
        let xid = 0x1234_5678;
        let mut msg = DhcpV4Message {
            op: 2,
            xid,
            ..Default::default()
        };
        msg.options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Nack));
        let socket = MockDhcpV4Socket::new(vec![msg.to_dhcp_packet().unwrap()]);

        let config = DhcpV4Config::new("eth1");
        let reply = socket.recv_dhcp_reply(xid, &config).await.unwrap();

        assert!(matches!(reply, Some(DhcpV4Reply::Nak)));
    }

    #[tokio::test]
    async fn test_recv_dhcp_reply_from_expected_server() {
        let xid = 0x1234_5678;
        let server = Ipv4Addr::new(192, 0, 2, 1);
        let mut msg = DhcpV4Message {
            op: 2,
            xid,
            ..Default::default()
        };
        msg.options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Nack));
        msg.options.insert(DhcpV4Option::ServerIdentifier(server));
        let packet = msg.to_dhcp_packet().unwrap();
        // The same packet is consumed twice: first dropped as coming from
        // an unexpected server, then accepted from the expected server.
        let socket = MockDhcpV4Socket::new(vec![packet.clone(), packet]);
        let config = DhcpV4Config::new("eth1");

        let reply = socket
            .recv_dhcp_reply_from(
                xid,
                &config,
                Some(Ipv4Addr::new(192, 0, 2, 2)),
            )
            .await
            .unwrap();
        assert!(reply.is_none());

        let reply = socket
            .recv_dhcp_reply_from(xid, &config, Some(server))
            .await
            .unwrap();
        assert!(matches!(reply, Some(DhcpV4Reply::Nak)));
    }

    fn nak_for_client(xid: u32, chaddr: &[u8; 6]) -> Vec<u8> {
        let mut msg = DhcpV4Message {
            op: 2,
            xid,
            ..Default::default()
        };
        msg.chaddr[..6].copy_from_slice(chaddr);
        msg.options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Nack));
        msg.to_dhcp_packet().unwrap()
    }

    #[tokio::test]
    async fn test_recv_dhcp_reply_rejects_other_chaddr() {
        let xid = 0x1234_5678;
        let mut config = DhcpV4Config::new("eth1");
        config.set_iface_mac_raw(&[0x02, 0, 0, 0, 0, 1]).unwrap();
        let socket = MockDhcpV4Socket::new(vec![nak_for_client(
            xid,
            &[0x02, 0, 0, 0, 0, 2],
        )]);

        let reply = socket.recv_dhcp_reply(xid, &config).await.unwrap();

        assert!(reply.is_none());
    }

    #[tokio::test]
    async fn test_recv_dhcp_reply_accepts_matching_chaddr() {
        let xid = 0x1234_5678;
        let mut config = DhcpV4Config::new("eth1");
        config.set_iface_mac_raw(&[0x02, 0, 0, 0, 0, 1]).unwrap();
        let socket = MockDhcpV4Socket::new(vec![nak_for_client(
            xid,
            &[0x02, 0, 0, 0, 0, 1],
        )]);

        let reply = socket.recv_dhcp_reply(xid, &config).await.unwrap();

        assert!(matches!(reply, Some(DhcpV4Reply::Nak)));
    }

    #[tokio::test]
    async fn test_recv_dhcp_reply_rejects_other_client_id() {
        let xid = 0x1234_5678;
        let mut config = DhcpV4Config::new("eth1");
        config
            .set_iface_mac_raw(&[0x02, 0, 0, 0, 0, 1])
            .unwrap()
            .set_client_id(1, &[0x02, 0, 0, 0, 0, 1]);
        let mut msg = DhcpV4Message {
            op: 2,
            xid,
            ..Default::default()
        };
        msg.chaddr[..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        msg.options.insert(DhcpV4Option::ClientIdentifier(vec![
            1, 0x02, 0, 0, 0, 0, 2,
        ]));
        msg.options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Nack));
        let socket = MockDhcpV4Socket::new(vec![msg.to_dhcp_packet().unwrap()]);

        let reply = socket.recv_dhcp_reply(xid, &config).await.unwrap();

        assert!(reply.is_none());
    }

    #[tokio::test]
    async fn test_recv_dhcp_reply_accepts_missing_client_id() {
        let xid = 0x1234_5678;
        let mut config = DhcpV4Config::new("eth1");
        config
            .set_iface_mac_raw(&[0x02, 0, 0, 0, 0, 1])
            .unwrap()
            .set_client_id(1, &[0x02, 0, 0, 0, 0, 1]);
        let socket = MockDhcpV4Socket::new(vec![nak_for_client(
            xid,
            &[0x02, 0, 0, 0, 0, 1],
        )]);

        let reply = socket.recv_dhcp_reply(xid, &config).await.unwrap();

        assert!(matches!(reply, Some(DhcpV4Reply::Nak)));
    }

    #[tokio::test]
    async fn test_recv_dhcp_reply_loop_skips_filtered_packets() {
        let xid = 0x1234_5678;
        let server = Ipv4Addr::new(192, 0, 2, 1);

        let mut other_xid = DhcpV4Message {
            op: 2,
            xid: xid + 1,
            ..Default::default()
        };
        other_xid
            .options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Nack));
        other_xid
            .options
            .insert(DhcpV4Option::ServerIdentifier(server));

        let mut other_server = DhcpV4Message {
            op: 2,
            xid,
            ..Default::default()
        };
        other_server
            .options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Nack));
        other_server.options.insert(DhcpV4Option::ServerIdentifier(
            Ipv4Addr::new(192, 0, 2, 2),
        ));

        let mut expected = DhcpV4Message {
            op: 2,
            xid,
            ..Default::default()
        };
        expected
            .options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Nack));
        expected
            .options
            .insert(DhcpV4Option::ServerIdentifier(server));

        let socket = MockDhcpV4Socket::new(vec![
            other_xid.to_dhcp_packet().unwrap(),
            other_server.to_dhcp_packet().unwrap(),
            expected.to_dhcp_packet().unwrap(),
        ]);
        let config = DhcpV4Config::new("eth1");

        let reply =
            recv_dhcp_reply_loop(&socket, xid, &config, Some(server)).await;

        assert!(matches!(reply, DhcpV4Reply::Nak));
        assert!(
            socket.packets.lock().unwrap().is_empty(),
            "loop must consume ignored packets and stop at the valid reply"
        );
    }

    #[tokio::test]
    async fn test_recv_dhcp_reply_loop_returns_ack() {
        let xid = 0x1234_5678;
        let mut ack = DhcpV4Message {
            op: 2,
            xid,
            yiaddr: Ipv4Addr::new(192, 0, 2, 100),
            ..Default::default()
        };
        ack.options
            .insert(DhcpV4Option::MessageType(DhcpV4MessageType::Ack));
        ack.options.insert(DhcpV4Option::IpAddressLeaseTime(100));
        ack.options
            .insert(DhcpV4Option::ServerIdentifier(Ipv4Addr::new(
                192, 0, 2, 1,
            )));
        let socket = MockDhcpV4Socket::new(vec![ack.to_dhcp_packet().unwrap()]);
        let config = DhcpV4Config::new("eth1");

        let reply = recv_dhcp_reply_loop(&socket, xid, &config, None).await;

        match reply {
            DhcpV4Reply::Ack(lease) => {
                assert_eq!(lease.yiaddr, Ipv4Addr::new(192, 0, 2, 100));
            }
            DhcpV4Reply::Nak => panic!("expected DHCPACK, got DHCPNAK"),
        }
    }
}
