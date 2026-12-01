// SPDX-License-Identifier: Apache-2.0

use std::time::{Duration, Instant};

use super::{
    DEFAULT_SOL_MAX_RT,
    msg::{DhcpV6Message, DhcpV6MessageType},
    socket::DhcpUdpV6Socket,
    time::gen_retransmit_time,
};
use crate::{
    DhcpError, DhcpTimer, DhcpV6Config, DhcpV6Lease, DhcpV6Mode, DhcpV6Option,
    DhcpV6OptionCode, DhcpV6OptionStatusCode, DhcpV6State, ErrorKind,
};

// RFC 8415 section 7.6 transmission parameters for Release.
const REL_TIMEOUT: Duration = Duration::from_secs(1);
const REL_MAX_RC: u32 = 4;

/// DHCPv6 Client
///
/// Implementation require tokio runtime with these features enabled:
///  * `tokio::runtime::Builder::enable_time()`
///  * `tokio::runtime::Builder::enable_io()`
///
/// Example code:
/// ```no_run
/// #[tokio::main(flavor = "current_thread")]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let config = mozim::DhcpV6Config::new(
///         "eth1", mozim::DhcpV6Mode::NonTemporaryAddresses);
///     let mut cli = mozim::DhcpV6Client::init(config, None).await.unwrap();
///
///     loop {
///         let state = cli.run().await?;
///         println!("DHCP state {state}");
///         if let mozim::DhcpV6State::Done(lease) = state {
///             println!("Got lease {lease:?}");
///         }
///     }
/// }
/// ```
#[derive(Debug)]
pub struct DhcpV6Client {
    pub(crate) config: DhcpV6Config,
    pub(crate) lease: Option<DhcpV6Lease>,
    pub(crate) state: DhcpV6State,
    pub(crate) xid: u32,
    pub(crate) pending_lease: Option<DhcpV6Lease>,
    pub(crate) udp_socket: Option<DhcpUdpV6Socket>,
    pub(crate) retransmit_count: u32,
    pub(crate) trans_begin_time: Instant,
    pub(crate) retransmit_timeout: Duration,
    /// Maximum retransmission timeout for Solicit, from SOL_MAX_RT
    /// (RFC 8415 section 21.24), retained for the lifetime of the client.
    pub(crate) sol_max_rt: Duration,
    pub(crate) t1_timer: Option<DhcpTimer>,
    pub(crate) t2_timer: Option<DhcpTimer>,
    pub(crate) valid_timer: Option<DhcpTimer>,
    error: Option<DhcpError>,
    timeout_timer: Option<DhcpTimer>,
}

impl DhcpV6Client {
    pub async fn init(
        mut config: DhcpV6Config,
        lease: Option<DhcpV6Lease>,
    ) -> Result<Self, DhcpError> {
        // RFC 8415 section 21.22: the "prefix-length" field of an
        // OPTION_IAPREFIX is a bit length and cannot exceed 128.
        if let DhcpV6Mode::PrefixDelegation(prefix_len) = config.mode {
            if prefix_len > 128 {
                return Err(DhcpError::new(
                    ErrorKind::InvalidArgument,
                    format!(
                        "Invalid DHCPv6 prefix delegation length hint \
                         {prefix_len}, should be 0 - 128"
                    ),
                ));
            }
        }
        if config.need_resolve() {
            config.resolve().await?;
        }
        // RFC 8415 section 21.2: every client message carries a Client
        // Identifier option containing a DUID.  `resolve()` initializes
        // it, but it is also required when the caller supplied the
        // interface index and link-local address manually, in which case
        // `need_resolve()` is false.
        config.get_duid_or_init();
        // RFC 8415 section 11.1: a 2-byte type code followed by 1 to 128
        // octets of identifier, for 3 to 130 bytes total.
        let duid_len = config.duid.to_bytes().len();
        if !(3..=130).contains(&duid_len) {
            return Err(DhcpError::new(
                ErrorKind::InvalidArgument,
                format!("DHCPv6 DUID length {duid_len} must be 3 to 130 bytes"),
            ));
        }

        let mut lease = lease;
        if let Some(cached_lease) = lease.as_mut() {
            if let Err(e) = cached_lease.sanitize_lease() {
                log::info!(
                    "Ignoring invalid cached DHCPv6 lease ({e}), starting \
                     Solicit"
                );
                lease = None;
            } else if cached_lease.remaining_valid_time().is_zero() {
                log::info!(
                    "Cached DHCPv6 lease {} is no longer valid, starting \
                     Solicit",
                    cached_lease.address
                );
                lease = None;
            }
        }

        let state = match lease.as_ref() {
            None => DhcpV6State::Solicit,
            Some(cached_lease) => {
                if cached_lease.remaining_t2_time().is_zero() {
                    log::info!(
                        "Cached DHCPv6 lease is past T2, entering Rebind"
                    );
                    DhcpV6State::Rebind
                } else {
                    DhcpV6State::Renew
                }
            }
        };

        let mut ret = Self {
            config,
            lease,
            state,
            // In RFC 8415, the `transaction-id` is a 3-octet field
            xid: rand::random_range(0..0x00FFFFFF),
            pending_lease: Default::default(),
            udp_socket: Default::default(),
            retransmit_count: Default::default(),
            trans_begin_time: Instant::now(),
            retransmit_timeout: Duration::new(0, 0),
            sol_max_rt: DEFAULT_SOL_MAX_RT,
            t1_timer: Default::default(),
            t2_timer: Default::default(),
            valid_timer: Default::default(),
            error: Default::default(),
            timeout_timer: None,
        };
        if let Some(cached_lease) = ret.lease.clone() {
            ret.set_lease_timer(&cached_lease)?;
        }
        Ok(ret)
    }

    pub(crate) fn regen_xid(&mut self) {
        self.xid = rand::random_range(0..0x00FFFFFF);
    }

    /// Please run this function in a loop so it could refresh the lease with
    /// DHCP server.
    /// Return whenever state change or error.
    /// Repeat run() after error will emit the same error again until
    /// [DhcpV6Client::clean_up()] been invoked.
    pub async fn run(&mut self) -> Result<DhcpV6State, DhcpError> {
        if let Some(e) = self.error.as_ref() {
            log::error!(
                "Previous error found, please run DhcpV6Client::clean_up() if \
                 you want to start the DHCP process again"
            );
            // Sleep 5 seconds to prevent infinite loop
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            Err(e.clone())
        } else if !self.state.is_done() && self.config.timeout_sec != 0 {
            let remains = self.get_timeout_remains()?;
            tokio::select! {
                _ = tokio::time::sleep(remains) => {
                    let e = DhcpError::new(
                        ErrorKind::Timeout,
                        format!(
                            "Timeout on acquiring DHCPv6 lease on {}",
                            self.config.iface_name
                        )
                    );
                    self.error = Some(e.clone());
                    Err(e)
                },
                result = self.run_without_timeout() => {
                    result
                }
            }
        } else {
            self.run_without_timeout().await
        }
    }

    fn get_timeout_remains(
        &mut self,
    ) -> Result<std::time::Duration, DhcpError> {
        if self.timeout_timer.is_none() {
            self.timeout_timer = Some(DhcpTimer::new(
                std::time::Duration::from_secs(self.config.timeout_sec.into()),
            )?);
        }
        self.timeout_timer.as_ref().unwrap().remains()
    }

    async fn run_without_timeout(&mut self) -> Result<DhcpV6State, DhcpError> {
        let result = match self.state {
            DhcpV6State::Solicit => self.solicit().await,
            DhcpV6State::Request => self.request().await,
            DhcpV6State::Renew => self.renew().await,
            DhcpV6State::Rebind => self.rebind().await,
            DhcpV6State::Done(_) => self.wait_timer().await,
        };
        if let Err(e) = result {
            self.error = Some(e.clone());
            Err(e)
        } else {
            Ok(self.state.clone())
        }
    }

    pub async fn release(
        &mut self,
        lease: &DhcpV6Lease,
    ) -> Result<(), DhcpError> {
        // RFC 8415 section 18.2.7: Release is a new message exchange and
        // requires a fresh transaction ID.
        self.regen_xid();
        self.trans_begin_time = Instant::now();
        self.retransmit_count = 0;
        self.retransmit_timeout = Duration::ZERO;
        let xid = self.xid;
        let client_duid = self.config.duid.clone();

        // RFC 8415 section 18.2.7 recommends retransmitting the Release
        // while no Reply arrives, using REL_TIMEOUT and REL_MAX_RC from
        // section 7.6.  The exchange is best effort: once the retries are
        // exhausted, the lease is released from the client's point of view.
        loop {
            let Some(retransmit_timeout) = gen_retransmit_time(
                self.trans_begin_time,
                self.retransmit_count,
                self.retransmit_timeout,
                REL_TIMEOUT,
                Duration::ZERO,
                REL_MAX_RC,
                Duration::ZERO,
            ) else {
                log::warn!(
                    "No Reply for DHCPv6 Release after {REL_MAX_RC} \
                     retransmissions"
                );
                break;
            };
            self.retransmit_timeout = retransmit_timeout;

            let mut dhcp_msg = DhcpV6Message::new(
                DhcpV6MessageType::Release,
                xid,
                &client_duid,
                &self.trans_begin_time,
            );
            dhcp_msg.load_lease(lease);
            let packet = dhcp_msg.emit();

            let udp_socket = self.get_udp_socket_or_init().await?;
            udp_socket.send_multicast(&packet).await?;

            let reply = tokio::time::timeout(retransmit_timeout, async {
                loop {
                    match udp_socket
                        .recv_dhcp_msg(
                            DhcpV6MessageType::Reply,
                            xid,
                            &client_duid,
                        )
                        .await
                    {
                        Ok(Some(reply)) => return reply,
                        Ok(None) => (),
                        Err(e) => {
                            log::info!(
                                "Ignoring invalid DHCPv6 package during \
                                 Release: {e}"
                            );
                        }
                    }
                }
            })
            .await;

            match reply {
                Ok(reply) => {
                    // RFC 8415 section 18.2.10.2: any valid Reply completes
                    // the Release, including a NoBinding status.
                    if let Some(DhcpV6Option::StatusCode(status)) =
                        reply.options.get_first(DhcpV6OptionCode::StatusCode)
                    {
                        if status.status != DhcpV6OptionStatusCode::NoBinding
                            && !status.is_success()
                        {
                            log::info!(
                                "DHCPv6 server replied to Release with {}: {}",
                                status.status,
                                status.message
                            );
                        }
                    }
                    break;
                }
                Err(_) => {
                    log::info!(
                        "Timeout({}s) on waiting DHCP server Reply for \
                         Release, retrying",
                        retransmit_timeout.as_secs()
                    );
                    self.retransmit_count += 1;
                }
            }
        }
        self.clean_up();
        Ok(())
    }

    pub fn clean_up(&mut self) {
        self.state = DhcpV6State::Solicit;
        self.lease = None;
        self.pending_lease = None;
        self.udp_socket = None;
        self.t1_timer = None;
        self.t2_timer = None;
        self.valid_timer = None;
        self.timeout_timer = None;
        self.error = None;
        self.retransmit_count = 0;
        self.retransmit_timeout = Duration::new(0, 0);
        self.regen_xid();
    }

    pub fn reset_retransmit_counters(&mut self) {
        self.retransmit_count = 0;
        self.retransmit_timeout = Duration::new(0, 0);
        self.trans_begin_time = Instant::now();
    }

    pub fn done(&mut self, lease: DhcpV6Lease) -> Result<(), DhcpError> {
        let mut lease = lease;
        // A server may include SOL_MAX_RT in the Advertise but not repeat
        // it in the Reply.  Preserve the value learned during Solicit.
        if lease.sol_max_rt.is_none() {
            lease.sol_max_rt =
                self.pending_lease.as_ref().and_then(|l| l.sol_max_rt);
        }
        lease.sanitize_lease()?;
        if let Some(sol_max_rt) = lease.sol_max_rt {
            self.sol_max_rt = Duration::from_secs(sol_max_rt.into());
        }
        self.set_lease_timer(&lease)?;
        self.reset_retransmit_counters();
        self.timeout_timer = None;
        self.udp_socket = None;
        self.pending_lease = None;
        self.lease = Some(lease.clone());
        self.state = DhcpV6State::Done(Box::new(lease));
        Ok(())
    }

    pub(crate) async fn get_udp_socket_or_init(
        &mut self,
    ) -> Result<&mut DhcpUdpV6Socket, DhcpError> {
        if self.udp_socket.is_none() {
            self.udp_socket = Some(
                DhcpUdpV6Socket::new(
                    self.config.iface_name.as_str(),
                    self.config.iface_index,
                    self.config.src_ip,
                )
                .await?,
            );
        }
        Ok(self.udp_socket.as_mut().unwrap())
    }

    async fn wait_timer(&mut self) -> Result<(), DhcpError> {
        let timer = if self.config.mode == DhcpV6Mode::TemporaryAddresses {
            self.valid_timer.as_ref()
        } else {
            self.t1_timer.as_ref()
        };
        if let Some(timer) = timer {
            timer.wait().await?;
            self.reset_retransmit_counters();
            if self.config.mode == DhcpV6Mode::TemporaryAddresses {
                self.regen_xid();
                self.state = DhcpV6State::Solicit;
            } else {
                self.state = DhcpV6State::Renew;
            }
        } else {
            log::error!("BUG: wait_timer() got no timer: {self:?}");
            self.reset_retransmit_counters();
            self.regen_xid();
            self.state = DhcpV6State::Solicit;
        }
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use std::{
        net::Ipv6Addr,
        time::{Duration, SystemTime},
    };

    use super::*;
    use crate::{DhcpV6Duid, DhcpV6IaType};

    async fn test_client() -> DhcpV6Client {
        let mut config =
            DhcpV6Config::new("eth1", DhcpV6Mode::NonTemporaryAddresses);
        config
            .set_iface_index(1)
            .set_link_local_ip(Ipv6Addr::LOCALHOST)
            .set_timeout_sec(1);
        DhcpV6Client::init(config, None).await.unwrap()
    }

    fn manual_lease() -> DhcpV6Lease {
        let mut lease = DhcpV6Lease::default();
        lease.address = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        lease.ia_type = Some(DhcpV6IaType::NonTemporaryAddresses);
        lease.preferred_time_sec = 120;
        lease.valid_time_sec = 240;
        lease
    }

    fn cached_lease(elapsed_secs: u64) -> DhcpV6Lease {
        let mut lease = manual_lease();
        lease.ia_type = Some(DhcpV6IaType::NonTemporaryAddresses);
        lease.iaid = 1;
        lease.acquired_at =
            SystemTime::now().checked_sub(Duration::from_secs(elapsed_secs));
        lease
    }

    #[tokio::test]
    async fn test_init_uses_valid_cached_lease_for_renew() {
        let mut config =
            DhcpV6Config::new("eth1", DhcpV6Mode::NonTemporaryAddresses);
        config
            .set_iface_index(1)
            .set_link_local_ip(Ipv6Addr::LOCALHOST);

        let cli = DhcpV6Client::init(config, Some(cached_lease(10)))
            .await
            .unwrap();

        assert_eq!(cli.state, DhcpV6State::Renew);
        assert!(cli.lease.is_some());
        let t1_remains = cli.t1_timer.as_ref().unwrap().remains().unwrap();
        assert!(
            t1_remains > Duration::from_secs(40)
                && t1_remains <= Duration::from_secs(50),
            "T1 timer should use the remaining lifetime, got {t1_remains:?}"
        );
        assert!(cli.t2_timer.is_some());
        assert!(cli.valid_timer.is_some());
    }

    #[tokio::test]
    async fn test_init_discards_expired_cached_lease() {
        let mut config =
            DhcpV6Config::new("eth1", DhcpV6Mode::NonTemporaryAddresses);
        config
            .set_iface_index(1)
            .set_link_local_ip(Ipv6Addr::LOCALHOST);

        let cli = DhcpV6Client::init(config, Some(cached_lease(241)))
            .await
            .unwrap();

        assert_eq!(cli.state, DhcpV6State::Solicit);
        assert!(cli.lease.is_none());
        assert!(cli.t1_timer.is_none());
        assert!(cli.t2_timer.is_none());
        assert!(cli.valid_timer.is_none());
    }

    #[tokio::test]
    async fn test_init_uses_rebind_for_cached_lease_past_t2() {
        let mut config =
            DhcpV6Config::new("eth1", DhcpV6Mode::NonTemporaryAddresses);
        config
            .set_iface_index(1)
            .set_link_local_ip(Ipv6Addr::LOCALHOST);

        let cli = DhcpV6Client::init(config, Some(cached_lease(100)))
            .await
            .unwrap();

        assert_eq!(cli.state, DhcpV6State::Rebind);
        assert!(cli.lease.is_some());
        assert!(cli.t2_timer.as_ref().unwrap().remains().unwrap().is_zero());
        assert!(cli.valid_timer.is_some());
    }

    #[tokio::test]
    async fn test_init_discards_structurally_invalid_cached_lease() {
        let mut config =
            DhcpV6Config::new("eth1", DhcpV6Mode::NonTemporaryAddresses);
        config
            .set_iface_index(1)
            .set_link_local_ip(Ipv6Addr::LOCALHOST);
        let mut lease = cached_lease(10);
        lease.t1_sec = 200;
        lease.t2_sec = 100;

        let cli = DhcpV6Client::init(config, Some(lease)).await.unwrap();

        assert_eq!(cli.state, DhcpV6State::Solicit);
        assert!(cli.lease.is_none());
    }

    #[tokio::test]
    async fn test_init_discards_cached_lease_without_ia_type() {
        let mut config =
            DhcpV6Config::new("eth1", DhcpV6Mode::NonTemporaryAddresses);
        config
            .set_iface_index(1)
            .set_link_local_ip(Ipv6Addr::LOCALHOST);
        let mut lease = cached_lease(10);
        lease.ia_type = None;

        let cli = DhcpV6Client::init(config, Some(lease)).await.unwrap();

        assert_eq!(cli.state, DhcpV6State::Solicit);
        assert!(cli.lease.is_none());
    }

    #[tokio::test]
    async fn test_init_accepts_cached_lease_without_timestamp() {
        let mut config =
            DhcpV6Config::new("eth1", DhcpV6Mode::NonTemporaryAddresses);
        config
            .set_iface_index(1)
            .set_link_local_ip(Ipv6Addr::LOCALHOST);
        let mut lease = cached_lease(10);
        lease.acquired_at = None;

        let cli = DhcpV6Client::init(config, Some(lease)).await.unwrap();

        assert_eq!(cli.state, DhcpV6State::Renew);
        assert!(cli.lease.is_some());
    }

    #[tokio::test]
    async fn test_timeout_timer_spans_run_calls() {
        let mut cli = test_client().await;
        let first = cli.get_timeout_remains().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let second = cli.get_timeout_remains().unwrap();
        assert!(
            second < first,
            "timeout should decrease across run() calls: {first:?} -> \
             {second:?}"
        );
    }

    #[tokio::test]
    async fn test_clean_up_regenerates_xid() {
        let mut cli = test_client().await;
        // `regen_xid()` uses `0..0x00FF_FFFF`, so this value guarantees
        // a visible change.
        cli.xid = 0x00FF_FFFF;
        let old_xid = cli.xid;

        cli.clean_up();

        assert_ne!(cli.xid, old_xid);
    }

    #[tokio::test]
    async fn test_clean_up_retains_sol_max_rt() {
        let mut cli = test_client().await;
        let mut lease = manual_lease();
        lease.sol_max_rt = Some(120);
        cli.done(lease).unwrap();

        cli.clean_up();

        assert_eq!(cli.sol_max_rt, Duration::from_secs(120));
    }

    #[tokio::test]
    async fn test_clean_up_resets_timeout_timer() {
        let mut cli = test_client().await;
        cli.get_timeout_remains().unwrap();
        assert!(cli.timeout_timer.is_some());
        cli.clean_up();
        assert!(cli.timeout_timer.is_none());
    }

    #[tokio::test]
    async fn test_done_defaults_zero_t1_t2() {
        let mut cli = test_client().await;
        cli.done(manual_lease()).unwrap();
        let lease = cli.lease.as_ref().unwrap();
        assert_eq!(lease.t1_sec, 60);
        assert_eq!(lease.t2_sec, 90);
        assert!(cli.t1_timer.is_some());
        assert!(cli.t2_timer.is_some());
        assert!(cli.valid_timer.is_some());
        assert!(matches!(cli.state, DhcpV6State::Done(_)));
    }

    #[tokio::test]
    async fn test_done_rejects_invalid_manual_lease() {
        let mut lease = manual_lease();
        lease.t1_sec = 200;
        lease.t2_sec = 100;
        let mut cli = test_client().await;
        let err = cli.done(lease).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidDhcpMessage);
        assert!(
            err.msg().contains("T1"),
            "unexpected error message: {}",
            err.msg()
        );
        assert!(cli.t1_timer.is_none());
        assert!(cli.t2_timer.is_none());
        assert!(cli.valid_timer.is_none());
        assert_eq!(cli.state, DhcpV6State::Solicit);
    }

    #[tokio::test]
    async fn test_done_rejects_zero_timers_without_preferred_lifetime() {
        let mut lease = manual_lease();
        lease.preferred_time_sec = 0;
        let mut cli = test_client().await;
        let err = cli.done(lease).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidDhcpMessage);
        assert!(
            err.msg().contains("T1"),
            "unexpected error message: {}",
            err.msg()
        );
        assert!(cli.t1_timer.is_none());
        assert!(cli.t2_timer.is_none());
    }

    #[tokio::test]
    async fn test_init_validates_configured_duid_length() {
        for (duid, should_pass) in [
            (DhcpV6Duid::Raw(vec![1]), false),
            (DhcpV6Duid::Raw(vec![0, 2]), false),
            (DhcpV6Duid::Raw(vec![0, 2, 0]), true),
            (DhcpV6Duid::Raw(vec![0; 130]), true),
            (DhcpV6Duid::Raw(vec![0; 131]), false),
        ] {
            let mut config =
                DhcpV6Config::new("eth1", DhcpV6Mode::NonTemporaryAddresses);
            config
                .set_iface_index(1)
                .set_link_local_ip(Ipv6Addr::LOCALHOST)
                .set_duid(duid);

            let result = DhcpV6Client::init(config, None).await;

            if should_pass {
                result.unwrap();
            } else {
                let err = result.unwrap_err();
                assert_eq!(err.kind(), ErrorKind::InvalidArgument);
            }
        }
    }

    #[tokio::test]
    async fn test_init_rejects_invalid_prefix_delegation_hint() {
        let mut config =
            DhcpV6Config::new("eth1", DhcpV6Mode::PrefixDelegation(129));
        config
            .set_iface_index(1)
            .set_link_local_ip(Ipv6Addr::LOCALHOST);

        let err = DhcpV6Client::init(config, None).await.unwrap_err();

        assert_eq!(err.kind(), ErrorKind::InvalidArgument);
        assert!(
            err.msg().contains("129"),
            "unexpected error message: {}",
            err.msg()
        );
    }

    #[tokio::test]
    async fn test_init_accepts_prefix_delegation_hint_128() {
        let mut config =
            DhcpV6Config::new("eth1", DhcpV6Mode::PrefixDelegation(128));
        config
            .set_iface_index(1)
            .set_link_local_ip(Ipv6Addr::LOCALHOST);

        DhcpV6Client::init(config, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_init_initializes_duid_without_resolve() {
        let mut config =
            DhcpV6Config::new("eth1", DhcpV6Mode::NonTemporaryAddresses);
        config
            .set_iface_index(1)
            .set_link_local_ip(Ipv6Addr::LOCALHOST);
        assert!(config.duid.is_empty());

        let cli = DhcpV6Client::init(config, None).await.unwrap();

        assert!(!cli.config.duid.is_empty());
    }

    #[tokio::test]
    async fn test_done_applies_sol_max_rt() {
        let mut lease = manual_lease();
        lease.sol_max_rt = Some(120);
        let mut cli = test_client().await;

        cli.done(lease).unwrap();

        assert_eq!(cli.sol_max_rt, Duration::from_secs(120));
    }

    #[tokio::test]
    async fn test_wait_timer_temporary_expiry_regenerates_xid() {
        let mut cli = test_client().await;
        cli.config.mode = DhcpV6Mode::TemporaryAddresses;
        cli.valid_timer = Some(DhcpTimer::new(Duration::ZERO).unwrap());
        cli.xid = 0x00FF_FFFF;

        cli.wait_timer().await.unwrap();

        assert_eq!(cli.state, DhcpV6State::Solicit);
        assert_ne!(cli.xid, 0x00FF_FFFF);
    }

    #[tokio::test]
    async fn test_rebind_expiry_regenerates_xid() {
        let mut cli = test_client().await;
        cli.lease = Some(cached_lease(0));
        cli.valid_timer = Some(DhcpTimer::new(Duration::ZERO).unwrap());
        cli.retransmit_count = 1;
        cli.xid = 0x00FF_FFFF;

        cli.rebind().await.unwrap();

        assert_eq!(cli.state, DhcpV6State::Solicit);
        assert!(cli.lease.is_none());
        assert_ne!(cli.xid, 0x00FF_FFFF);
    }
}
