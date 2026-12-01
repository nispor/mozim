// SPDX-License-Identifier: Apache-2.0

use std::{net::Ipv4Addr, time::Duration};

use super::{
    DhcpV4Message, DhcpV4Socket, socket::DhcpV4Reply,
    time::MIN_REBIND_RENEW_WAIT_TIME,
};
use crate::{DhcpError, DhcpV4Client, DhcpV4Config, DhcpV4State, ErrorKind};

fn renew_wait_time(remains: Duration) -> Duration {
    if remains.is_zero() {
        Duration::ZERO
    } else {
        std::cmp::min(
            remains,
            std::cmp::max(remains / 2, MIN_REBIND_RENEW_WAIT_TIME),
        )
    }
}

impl DhcpV4Client {
    // RFC 2131, section 4.4.5 Reacquisition and expiration
    //      In both RENEWING and REBINDING states, if the client receives no
    //      response to its DHCPREQUEST message, the client SHOULD wait
    //      one-half of the remaining time until T2 (in RENEWING state) and
    //      one-half of the remaining lease time (in REBINDING state), down to
    //      a minimum of 60 seconds, before retransmitting the DHCPREQUEST
    //      message.
    //
    // In practice, if there is less than 60 seconds till T2 expired, we should
    // only wait the T2 remaining time.
    //
    // Return `Duration::ZERO` if T2 expired.
    fn renew_max_wait_time(&self) -> Result<Duration, DhcpError> {
        if let Some(t2) = self.t2_timer.as_ref() {
            Ok(renew_wait_time(t2.remains()?))
        } else {
            Err(DhcpError::new(
                ErrorKind::Bug,
                format!(
                    "renew_max_wait_time() invoked without T2 timer: {self:?}"
                ),
            ))
        }
    }

    /// Unicast renewal is impossible without a server identifier. Preserve
    /// connectivity by using the broadcast rebinding path instead of
    /// connecting a UDP socket to 0.0.0.0.
    fn fallback_to_rebind_without_server_id(&mut self) -> bool {
        let Some(lease) = self.lease.as_ref() else {
            return false;
        };
        if !lease.srv_id.is_unspecified() {
            return false;
        }

        log::warn!(
            "Server identifier is unspecified (Option 54), skipping unicast \
             renewal and entering rebinding state"
        );
        self.enter_rebinding();
        true
    }

    // Unicast DHCPREQUEST to DHCP server
    pub(crate) async fn renew(&mut self) -> Result<(), DhcpError> {
        if self.fallback_to_rebind_without_server_id() {
            return Ok(());
        }

        // The renewal exchange (xid and `secs` start) was initialized when
        // entering Renewing, so transient `run()` timeouts reuse it.
        loop {
            let max_wait_time = self.renew_max_wait_time()?;

            if max_wait_time.is_zero() {
                log::debug!("DHCP lease T2 expired, entering rebinding state");
                self.enter_rebinding();
                return Ok(());
            }

            match tokio::time::timeout(max_wait_time, self._renew()).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => {
                    if max_wait_time < MIN_REBIND_RENEW_WAIT_TIME {
                        log::info!(
                            "Renew failed with {e}, will fallback to \
                             rebinding in {} seconds",
                            max_wait_time.as_secs()
                        );
                    } else {
                        log::info!(
                            "Retrying on error {e} after {} seconds",
                            max_wait_time.as_secs()
                        );
                    }
                    // We assume the failure is instant, so will not consider
                    // the time elapsed.
                    tokio::time::sleep(max_wait_time).await;
                }
                Err(_) => {
                    log::info!(
                        "Timeout({}s) on waiting DHCP server DHCPACK/DHCPNAK \
                         reply for DHCPREQUEST renew, retrying",
                        max_wait_time.as_secs(),
                    );
                }
            }
        }
    }

    async fn _renew(&mut self) -> Result<(), DhcpError> {
        // Defensive check for callers which enter the exchange directly.
        if self.fallback_to_rebind_without_server_id() {
            return Ok(());
        }

        let secs = self.trans_elapsed_secs();
        let lease = match self.lease.as_ref() {
            Some(l) => l,
            None => {
                log::error!(
                    "BUG: Got empty lease but in DhcpV4State::Renewing, \
                     rollback to DhcpV4State::InitReboot"
                );
                self.timeout_timer = None;
                self.state = DhcpV4State::InitReboot;
                return Ok(());
            }
        };
        let dhcp_msg =
            DhcpV4Message::new_renew(self.xid, &self.config, lease, secs);
        let xid = self.xid;
        let config = self.config.clone();
        let reply = if config.is_proxy {
            // The leased address belongs to the proxied client, so the
            // proxy cannot bind a UDP socket to it on the host interface.
            let packet = self.raw_unicast_packet(&dhcp_msg, lease)?;
            let server =
                (!lease.srv_id.is_unspecified()).then_some(lease.srv_id);
            let socket = self.get_raw_socket_or_init().await?;
            exchange_renewal(socket, &packet, xid, &config, server).await?
        } else {
            let packet = dhcp_msg.to_dhcp_packet()?;
            let socket = self.get_udp_socket_or_init().await?;
            exchange_renewal(socket, &packet, xid, &config, None).await?
        };

        match reply {
            DhcpV4Reply::Ack(lease) => self.done(*lease)?,
            DhcpV4Reply::Nak => self.restart_after_nak(),
        }
        Ok(())
    }
}

async fn exchange_renewal(
    socket: &(impl DhcpV4Socket + Sync),
    packet: &[u8],
    xid: u32,
    config: &DhcpV4Config,
    server: Option<Ipv4Addr>,
) -> Result<DhcpV4Reply, DhcpError> {
    log::debug!("Sending unicast DHCPREQUEST for renew");
    socket.send(packet).await?;
    log::debug!("Waiting server reply with DHCPACK or DHCPNAK");
    loop {
        match socket.recv_dhcp_reply_from(xid, config, server).await {
            Ok(Some(reply)) => return Ok(reply),
            Ok(None) => (),
            Err(e) => log::info!("Ignoring invalid DHCP package: {e}"),
        }
    }
}

#[cfg(test)]
mod test {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::{DhcpTimer, DhcpV4Lease};

    fn lease_with_server_id(srv_id: Ipv4Addr) -> DhcpV4Lease {
        let mut lease = DhcpV4Lease::default();
        lease.srv_id = srv_id;
        lease.t1_sec = 30;
        lease.t2_sec = 60;
        lease.lease_time_sec = 100;
        lease
    }

    #[test]
    fn test_renew_max_wait_time_boundaries() {
        assert_eq!(
            renew_wait_time(Duration::from_secs(240)),
            Duration::from_secs(120)
        );
        assert_eq!(
            renew_wait_time(Duration::from_secs(90)),
            MIN_REBIND_RENEW_WAIT_TIME
        );
        assert_eq!(
            renew_wait_time(Duration::from_secs(30)),
            Duration::from_secs(30)
        );
        assert_eq!(renew_wait_time(Duration::ZERO), Duration::ZERO);
    }

    #[tokio::test]
    async fn test_renew_t2_expiry_enters_rebinding() {
        let mut cli = DhcpV4Client::default();
        cli.lease = Some(lease_with_server_id(Ipv4Addr::new(192, 0, 2, 1)));
        cli.state = DhcpV4State::Renewing;
        cli.t2_timer = Some(DhcpTimer::new(Duration::ZERO).unwrap());

        cli.renew().await.unwrap();

        assert_eq!(cli.state, DhcpV4State::Rebinding);
        assert_eq!(cli.retry_count, 0);
    }

    #[tokio::test]
    async fn test_missing_server_id_skips_unicast_renew() {
        let mut cli = DhcpV4Client::default();
        cli.lease = Some(lease_with_server_id(Ipv4Addr::UNSPECIFIED));
        cli.state = DhcpV4State::Renewing;
        cli.t2_timer = Some(DhcpTimer::new(Duration::from_secs(30)).unwrap());

        cli.renew().await.unwrap();

        assert_eq!(cli.state, DhcpV4State::Rebinding);
        assert!(
            cli.udp_socket.is_none(),
            "renewal must not create a UDP socket without a server ID"
        );
    }
}
