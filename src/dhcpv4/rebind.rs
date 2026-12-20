// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use super::{
    socket::DhcpV4Reply, time::MIN_REBIND_RENEW_WAIT_TIME, DhcpV4Message,
    DhcpV4Socket,
};
use crate::{DhcpError, DhcpV4Client, DhcpV4State, ErrorKind};

fn rebind_wait_time(remains: Duration) -> Duration {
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
    // Broadcast to all DHCP servers requesting lease extension with ciaddr.
    pub(crate) async fn rebind(&mut self) -> Result<(), DhcpError> {
        // The rebinding exchange id was allocated when entering Rebinding,
        // so retries after transient `run()` timeouts keep the same xid.
        loop {
            let max_wait_time = self.rebind_max_wait_time()?;

            if max_wait_time.is_zero() {
                log::debug!("DHCP lease expired, entering init_reboot state");
                self.lease = None;
                self.retry_count = 0;
                self.timeout_timer = None;
                self.state = DhcpV4State::InitReboot;
                return Ok(());
            }

            match tokio::time::timeout(max_wait_time, self._rebind()).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => {
                    if max_wait_time < MIN_REBIND_RENEW_WAIT_TIME {
                        log::info!(
                            "Rebind fails with error {e}, will fallback to
                            init_reboot state after {} seconds",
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
                    if max_wait_time < MIN_REBIND_RENEW_WAIT_TIME {
                        log::info!(
                            "Timeout on rebinding, fallback to init_reboot \
                             state",
                        );
                    } else {
                        log::info!(
                            "Timeout({}s) on waiting DHCP server \
                             DHCPACK/DHCPNAK reply for DHCPREQUEST rebind, \
                             retrying",
                            max_wait_time.as_secs(),
                        );
                    }
                }
            }
        }
    }

    // RFC 2131, section 4.4.5 Reacquisition and expiration
    //      In both RENEWING and REBINDING states, if the client receives no
    //      response to its DHCPREQUEST message, the client SHOULD wait
    //      one-half of the remaining time until T2 (in RENEWING state) and
    //      one-half of the remaining lease time (in REBINDING state), down to
    //      a minimum of 60 seconds, before retransmitting the DHCPREQUEST
    //      message.
    //
    // In practice, if there is less than 60 seconds till lease expired, we
    // should only wait the lease remaining time.
    //
    // Return `Duration::ZERO` if lease expired.
    fn rebind_max_wait_time(&self) -> Result<Duration, DhcpError> {
        if let Some(lease) = self.lease_timer.as_ref() {
            Ok(rebind_wait_time(lease.remains()?))
        } else {
            Err(DhcpError::new(
                ErrorKind::Bug,
                format!(
                    "rebind_max_wait_time() invoked without lease timer: \
                     {self:?}"
                ),
            ))
        }
    }

    async fn _rebind(&mut self) -> Result<(), DhcpError> {
        // RFC 2131 section 2 and Table 5: `secs` counts the seconds since
        // the DHCP process started. Rebinding continues the process which
        // began when the T1 timer expired, hence the counter is not
        // restarted here.
        let secs = self.trans_elapsed_secs();
        let lease = match self.lease.as_ref() {
            Some(l) => l,
            None => {
                log::error!(
                    "BUG: Got empty lease but in DhcpV4State::Rebinding, \
                     rollback to DhcpV4State::InitReboot"
                );
                self.timeout_timer = None;
                self.state = DhcpV4State::InitReboot;
                return Ok(());
            }
        };
        let dhcp_msg =
            DhcpV4Message::new_rebind(self.xid, &self.config, lease, secs);
        let xid = self.xid;
        let config = self.config.clone();
        let raw_socket = self.get_raw_socket_or_init().await?;

        log::debug!("Sending broadcast DHCPREQUEST for rebind");

        raw_socket
            .send(&dhcp_msg.to_eth_packet_broadcast()?)
            .await?;
        log::debug!("Waiting server reply with DHCPACK or DHCPNAK");
        loop {
            match raw_socket.recv_dhcp_reply(xid, &config).await {
                Ok(Some(DhcpV4Reply::Ack(l))) => {
                    self.done(*l)?;
                    return Ok(());
                }
                Ok(Some(DhcpV4Reply::Nak)) => {
                    self.restart_after_nak();
                    return Ok(());
                }
                Ok(None) => (),
                Err(e) => {
                    log::info!("Ignoring invalid DHCP package: {e}");
                }
            };
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{DhcpTimer, DhcpV4Lease};

    #[test]
    fn test_rebind_max_wait_time_boundaries() {
        assert_eq!(
            rebind_wait_time(Duration::from_secs(240)),
            Duration::from_secs(120)
        );
        assert_eq!(
            rebind_wait_time(Duration::from_secs(90)),
            MIN_REBIND_RENEW_WAIT_TIME
        );
        assert_eq!(
            rebind_wait_time(Duration::from_secs(30)),
            Duration::from_secs(30)
        );
        assert_eq!(rebind_wait_time(Duration::ZERO), Duration::ZERO);
    }

    #[tokio::test]
    async fn test_rebind_preserves_preallocated_xid() {
        let mut cli = DhcpV4Client::default();
        cli.state = DhcpV4State::Rebinding;
        cli.xid = 0x1234_5678;
        cli.lease = None;
        cli.lease_timer =
            Some(DhcpTimer::new(Duration::from_secs(30)).unwrap());

        cli.rebind().await.unwrap();

        assert_eq!(cli.xid, 0x1234_5678);
        assert_eq!(cli.state, DhcpV4State::InitReboot);
    }

    #[tokio::test]
    async fn test_rebind_expiry_enters_init_reboot_with_clean_retry_state() {
        let mut cli = DhcpV4Client::default();
        cli.lease = Some(DhcpV4Lease::default());
        cli.state = DhcpV4State::Rebinding;
        cli.retry_count = 3;
        cli.lease_timer = Some(DhcpTimer::new(Duration::ZERO).unwrap());
        cli.timeout_timer =
            Some(DhcpTimer::new(Duration::from_secs(30)).unwrap());

        cli.rebind().await.unwrap();

        assert_eq!(cli.state, DhcpV4State::InitReboot);
        assert!(cli.lease.is_none());
        assert_eq!(
            cli.retry_count, 0,
            "expiry must not leak rebinding retries into discovery backoff"
        );
        assert!(
            cli.timeout_timer.is_none(),
            "expiry must not reuse the refresh timeout"
        );
        let wait_time = cli.discovery_max_wait_time();
        assert!(
            (Duration::from_secs(3)..Duration::from_secs(5))
                .contains(&wait_time),
            "new discovery backoff should restart at its initial base, got \
             {wait_time:?}"
        );
    }
}
