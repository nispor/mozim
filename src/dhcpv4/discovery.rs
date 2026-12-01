// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use super::{
    DhcpV4Message, DhcpV4MessageType, DhcpV4Socket, DhcpV4State, InitMode,
};
use crate::{DhcpError, DhcpV4Client};

impl DhcpV4Client {
    pub(crate) async fn discovery(&mut self) -> Result<(), DhcpError> {
        // RFC 2131 section 2: `secs` is the number of seconds elapsed
        // since the client began address acquisition. Start a new counter
        // for every new acquisition process.
        self.new_xid();
        self.start_trans_timer();
        self.discovery_secs = None;
        // RFC 2131 4.4.1 Initialization and allocation of network address
        // ```
        // The client begins in INIT state and forms a DHCPDISCOVER message.
        // The client SHOULD wait a random time between one and ten seconds to
        // desynchronize the use of DHCP at startup.
        // ```
        // RFC 2131 recommends a random 1-10 second delay to desynchronize
        // DHCP clients at startup. Such a long delay is not acceptable in
        // real usage, so mozim uses a random 1-200 ms delay instead.
        if self.retry_count == 0 {
            let wait_time: u64 = rand::random_range(1..=200);
            tokio::time::sleep(std::time::Duration::from_millis(wait_time))
                .await;
        }
        loop {
            let max_wait_time = self.discovery_max_wait_time();

            match tokio::time::timeout(max_wait_time, self._discovery()).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => {
                    log::info!(
                        "Retrying on error {e} after {} seconds",
                        max_wait_time.as_secs()
                    );
                    // We assume the failure is instant, so will not consider
                    // the time elapsed.
                    self.retry_count += 1;
                    tokio::time::sleep(max_wait_time).await;
                }
                Err(_) => {
                    log::info!(
                        "Timeout({}s) on waiting DHCP server DHCPOFFER reply \
                         for DHCPDISCOVER, retrying",
                        max_wait_time.as_secs(),
                    );
                    self.retry_count += 1;
                }
            }
        }
    }

    // RFC 2131, section 4.1 "Constructing and sending DHCP messages":
    //      Clients with clocks that provide resolution granularity of less
    //      than one second may choose a non-integer randomization value.  The
    //      delay before the next retransmission SHOULD be 8 seconds randomized
    //      by the value of a uniform number chosen from the range -1 to +1.
    //      The retransmission delay SHOULD be doubled with subsequent
    //      retransmissions up to a maximum of 64 seconds.
    pub(crate) fn discovery_max_wait_time(&self) -> Duration {
        // Cap the exponent before `pow()`, otherwise it overflows when
        // `retry_count` >= 62. The cap is chosen so that the result is
        // unchanged for any `retry_count` < 62: the base is capped at 62
        // below anyway.
        let mut base = 2u64.pow(self.retry_count.min(4) + 2) - 1;
        if base > 62 {
            base = 62;
        }
        let ms: u64 = rand::random_range(0..2000);
        Duration::from_secs(base) + Duration::from_millis(ms)
    }

    async fn _discovery(&mut self) -> Result<(), DhcpError> {
        self.state = DhcpV4State::InitReboot;
        self.init_mode = InitMode::Discover;
        self.lease = None;
        let secs = self.trans_elapsed_secs();
        // RFC 2131 section 3.1: the DHCPREQUEST must use the same
        // `secs` value as the DHCPDISCOVER whose DHCPOFFER the client
        // accepts.
        self.discovery_secs = Some(secs);
        let dhcp_msg =
            DhcpV4Message::new_discovery(self.xid, &self.config, secs);
        let xid = self.xid;
        let config = self.config.clone();
        let raw_socket = self.get_raw_socket_or_init().await?;

        log::debug!("Sending DHCPDISCOVER");

        raw_socket
            .send(&dhcp_msg.to_eth_packet_broadcast()?)
            .await?;
        log::debug!("Waiting server reply with DHCPOFFER");
        // Make sure we wait all reply from DHCP server instead of
        // failing on first DHCP invalid reply
        loop {
            match raw_socket
                .recv_dhcp_lease(DhcpV4MessageType::Offer, xid, &config)
                .await
            {
                Ok(Some(l)) => {
                    // TODO(Gris Ge): It is possible for malicious DHCP server
                    // send out DHCPOFFER and do not ack on follow up
                    // DHCPREQUEST. With current code, user will never get a
                    // valid DHCP lease. Even it might be user's fault on
                    // malicious environment, but we should provide a
                    // way to handle this in the future.
                    self.pending_lease = Some(l);
                    self.state = DhcpV4State::Selecting;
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

    #[test]
    fn test_discovery_max_wait_time_no_panic_on_high_retry_count() {
        let mut cli = DhcpV4Client::default();
        for retry_count in [62u32, 1000, u32::MAX] {
            cli.retry_count = retry_count;
            let wait_time = cli.discovery_max_wait_time();
            assert!(
                (Duration::from_secs(62)..Duration::from_secs(64))
                    .contains(&wait_time),
                "retry_count {retry_count}: wait time {wait_time:?} not \
                 within expected 62-64s range"
            );
        }
    }

    #[test]
    fn test_discovery_max_wait_time_backoff_sequence() {
        let mut cli = DhcpV4Client::default();
        for (retry_count, base) in
            [(0u32, 3u64), (1, 7), (2, 15), (3, 31), (4, 62), (5, 62)]
        {
            cli.retry_count = retry_count;
            let wait_time = cli.discovery_max_wait_time();
            assert!(
                (Duration::from_secs(base)..Duration::from_secs(base + 2))
                    .contains(&wait_time),
                "retry_count {retry_count}: wait time {wait_time:?}, expected \
                 base {base}s plus 0-2s jitter"
            );
        }
    }
}
