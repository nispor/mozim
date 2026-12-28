// SPDX-License-Identifier: Apache-2.0

use std::{net::Ipv4Addr, time::Instant};

use tokio::time::{Duration, timeout};

use super::env::{
    DhcpV4Sniffer, FOO1_HOSTNAME, FOO1_STATIC_IP_HOSTNAME_AS_CLIENT_ID,
    TEST_CLS_DST, TEST_CLS_DST_LEN, TEST_CLS_RT_ADDR, TEST_DHCP_SRV_ADDR,
    TEST_NIC_CLI, TEST_NIC_SRV, init_log, set_client_ip, start_dhcp_server,
    stop_udhcpd, with_dhcp_env, with_dhcp_env_no_server, with_mozim_server_env,
    with_udhcpd_env, with_udhcpd_env_lease,
};
use crate::{
    DhcpV4ClasslessRoute, DhcpV4Client, DhcpV4Config, DhcpV4Lease,
    DhcpV4MessageType, DhcpV4Option, DhcpV4Server, DhcpV4ServerConfig,
    DhcpV4State, ErrorKind, dhcpv4::InitMode,
};

const FOO2_HOSTNAME: &str = "foo2";
const TEST_MOZIM_POOL_START: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 100);
const TEST_MOZIM_POOL_END: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 102);

/// RFC 2131 section 3.1:
///     To help ensure that any BOOTP relay agents forward the DHCPREQUEST
///     message to the same set of DHCP servers that received the original
///     DHCPDISCOVER message, the DHCPREQUEST message MUST use the same
///     value in the DHCP message header's 'secs' field and be sent to the
///     same IP broadcast address as the original DHCPDISCOVER message.
#[test]
fn test_dhcpv4_secs_field() {
    init_log();
    with_dhcp_env_no_server(|| {
        // Sniff before the client starts, so the first DHCPDISCOVER which
        // is sent before any DHCP server is available gets captured.
        let mut sniffer = DhcpV4Sniffer::new(TEST_NIC_CLI);

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .enable_io()
                .build()
                .unwrap();
            let lease = rt.block_on(async {
                let config = DhcpV4Config::new(TEST_NIC_CLI);
                let mut cli = DhcpV4Client::init(config, None).await.unwrap();
                loop {
                    if let DhcpV4State::Done(lease) = cli.run().await.unwrap() {
                        break *lease;
                    }
                }
            });
            let _ = tx.send(lease);
        });

        // The first DHCPDISCOVER message of the address acquisition
        // process carries 0 seconds.
        let msg = sniffer
            .recv_timeout(Duration::from_secs(2))
            .expect("first DHCPDISCOVER");
        assert_eq!(msg.message_type(), Some(DhcpV4MessageType::Discovery));
        assert_eq!(msg.secs, 0);

        // Let dnsmasq answer a retransmitted DHCPDISCOVER, which carries
        // the seconds elapsed since the acquisition process started.
        start_dhcp_server();

        let mut discover_secs = None;
        loop {
            let msg = sniffer
                .recv_timeout(Duration::from_secs(20))
                .expect("DHCP message from client");
            match msg.message_type() {
                Some(DhcpV4MessageType::Discovery) => {
                    assert!(
                        msg.secs >= 3,
                        "retransmitted DHCPDISCOVER should count the seconds \
                         since the process started, got {}",
                        msg.secs
                    );
                    discover_secs = Some(msg.secs);
                }
                Some(DhcpV4MessageType::Request) => {
                    assert_eq!(
                        discover_secs,
                        Some(msg.secs),
                        "DHCPREQUEST must reuse the 'secs' value of the \
                         DHCPDISCOVER which triggered the DHCPOFFER"
                    );
                    break;
                }
                _ => (),
            }
        }

        let lease = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("client result");
        assert!(!lease.yiaddr.is_unspecified());
    })
}

#[test]
fn test_dhcpv4() {
    init_log();
    with_dhcp_env(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .unwrap();

        let lease = rt.block_on(get_lease());
        assert!(lease.is_some());
        if let Some(lease) = lease {
            // We should get FOO2_HOSTNAME as the hostname since that's what we
            // sent in option 12 in the DHCP request.
            assert_eq!(
                lease.host_name.as_ref(),
                Some(&FOO2_HOSTNAME.to_string())
            );
            // If the client id was set correctly to FOO1_HOSTNAME via the
            // call to use_host_name_as_client_id(), then the server should
            // return FOO1_STATIC_IP_HOSTNAME_AS_CLIENT_ID.
            assert_eq!(lease.yiaddr, FOO1_STATIC_IP_HOSTNAME_AS_CLIENT_ID,);

            // dnsmasq encodes option 119 as an RFC 3397 domain list.
            assert_eq!(
                lease.domain_search,
                Some(vec![
                    "example.com".to_string(),
                    "internal.example.com".to_string(),
                ])
            );

            assert_eq!(
                lease.classless_routes.as_deref().unwrap(),
                &[DhcpV4ClasslessRoute {
                    destination: TEST_CLS_DST,
                    prefix_length: TEST_CLS_DST_LEN,
                    router: TEST_CLS_RT_ADDR,
                }]
            );

            assert_eq!(
                lease.get_option_raw(249).unwrap(),
                &[249, 8, 24, 203, 0, 113, 192, 0, 2, 40]
            );
        }
    })
}

#[test]
fn test_dhcpv4_unicast_renew_uses_srv_id() {
    // test with udhcpd from busybox. Its a quite old server implementation
    // but simple and reliable. It does not set siaddr automatically like
    // dnsmasq which makes it a good candidate for a renew test so see that
    // srv_id is used for the unicast renew and not siaddr.
    init_log();

    with_udhcpd_env(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .unwrap();

        rt.block_on(async {
            let cfg = DhcpV4Config::new(TEST_NIC_CLI);
            let mut cli = DhcpV4Client::init(cfg, None).await.unwrap();

            let lease = loop {
                if let DhcpV4State::Done(l) = cli.run().await.unwrap() {
                    break l;
                }
            };

            assert_eq!(lease.srv_id, TEST_DHCP_SRV_ADDR);
            assert_eq!(lease.yiaddr, Ipv4Addr::new(192, 0, 2, 100));
            set_client_ip(lease.yiaddr);

            // Wait until we are safely past T1 (50% lease time)
            tokio::time::sleep(Duration::from_secs(6)).await;

            // Renew phase
            let state = cli.run().await.unwrap();
            assert_eq!(state, DhcpV4State::Renewing);

            // The unicast DHCPREQUEST must be accepted and install a new
            // lease. Rebinding would happen at T2 (85% of the lease time)
            // if renewal via srv_id failed.
            let renewed = timeout(Duration::from_secs(4), async {
                loop {
                    match cli.run().await.unwrap() {
                        DhcpV4State::Done(lease) => break lease,
                        DhcpV4State::Rebinding => {
                            panic!(
                                "entered Rebinding state – Renew via srv_id \
                                 failed"
                            );
                        }
                        _ => (),
                    }
                }
            })
            .await
            .expect("Timed out waiting for the renewed DHCPv4 lease");

            assert_eq!(renewed.yiaddr, lease.yiaddr);
            assert_eq!(renewed.srv_id, TEST_DHCP_SRV_ADDR);
            cli.release(&renewed).await.unwrap();
        });
    });
}

// A transient timeout while renewing must fail only the current `run()`
// call: the lease and exchange state stay intact, and the next `run()`
// call must start a fresh timeout budget instead of reusing the expired
// timer or returning a latched error.
#[test]
fn test_dhcpv4_refresh_timeout_is_transient() {
    init_log();
    // A 16s lease gives T1 = 8s and T2 = 14s, leaving room for two 1s
    // refresh timeouts between T1 and T2.
    with_udhcpd_env_lease(16, || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .unwrap();

        rt.block_on(async {
            let cfg = DhcpV4Config::new(TEST_NIC_CLI);
            let mut cli = DhcpV4Client::init(cfg, None).await.unwrap();

            let lease = loop {
                if let DhcpV4State::Done(l) = cli.run().await.unwrap() {
                    break l;
                }
            };
            assert_eq!(lease.srv_id, TEST_DHCP_SRV_ADDR);
            assert_eq!(lease.yiaddr, Ipv4Addr::new(192, 0, 2, 100));
            set_client_ip(lease.yiaddr);

            // The timeout applies to the upcoming renewal exchanges only;
            // `run()` in Done state waits for T1 without a timeout.
            cli.config.set_timeout_sec(1);

            // Enter RENEWING when T1 expires.
            assert_eq!(cli.run().await.unwrap(), DhcpV4State::Renewing);
            let xid = cli.xid;

            // Make the server unavailable before the renewal DHCPREQUEST
            // is sent.
            stop_udhcpd();

            let started = Instant::now();
            let err = cli.run().await.unwrap_err();
            let first_elapsed = started.elapsed();

            assert_eq!(err.kind(), ErrorKind::Timeout);
            assert!(
                err.msg().contains("refreshing"),
                "unexpected timeout error: {}",
                err.msg()
            );
            assert!(
                first_elapsed >= Duration::from_millis(800),
                "renewal timeout should wait the configured 1s budget, got \
                 {first_elapsed:?}"
            );
            assert_eq!(cli.state, DhcpV4State::Renewing);
            assert_eq!(cli.xid, xid);
            assert!(cli.lease.is_some(), "lease must survive the timeout");
            assert!(
                cli.timeout_timer.is_none(),
                "expired timeout timer must be discarded"
            );

            // The next run() call must get a fresh timeout budget: a stale
            // timer would time out immediately, while a latched error
            // would sleep 5s before returning it.
            let started = Instant::now();
            let err = cli.run().await.unwrap_err();
            let second_elapsed = started.elapsed();

            assert_eq!(err.kind(), ErrorKind::Timeout);
            assert!(
                err.msg().contains("refreshing"),
                "unexpected timeout error: {}",
                err.msg()
            );
            assert!(
                second_elapsed >= Duration::from_millis(800),
                "next run() must wait a fresh 1s timeout budget, got \
                 {second_elapsed:?}"
            );
            assert!(
                second_elapsed < Duration::from_secs(4),
                "next run() must not sleep for a latched error, got \
                 {second_elapsed:?}"
            );
            assert_eq!(cli.state, DhcpV4State::Renewing);
            assert_eq!(cli.xid, xid);
            assert!(cli.lease.is_some());
        });
    });
}

// RFC 2131 4.4.2: when a previously allocated lease is supplied to
// DhcpV4Client::init(), the client must begin in INIT-REBOOT state and
// broadcast a DHCPREQUEST to verify the lease. A server holding that lease
// confirms it with a DHCPACK, so the client should reuse the very same
// address without falling back to DHCPDISCOVER.
#[test]
fn test_dhcpv4_reboot_confirms_valid_lease() {
    init_log();
    with_dhcp_env(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .unwrap();

        rt.block_on(async {
            let mut config = DhcpV4Config::new(TEST_NIC_CLI);
            config.set_host_name(FOO1_HOSTNAME);
            config.use_host_name_as_client_id();

            // First acquire a lease the normal way so the server has a
            // record of it.
            let lease = acquire_lease(config.clone()).await;
            assert_eq!(lease.yiaddr, FOO1_STATIC_IP_HOSTNAME_AS_CLIENT_ID);

            // Re-init with the cached lease: the client must verify it via
            // INIT-REBOOT instead of jumping straight into DHCPDISCOVER.
            let mut cli = DhcpV4Client::init(config, Some(lease.clone()))
                .await
                .unwrap();
            assert_eq!(cli.init_mode, InitMode::Reboot);

            let confirmed = timeout(Duration::from_secs(30), async {
                loop {
                    if let DhcpV4State::Done(l) = cli.run().await.unwrap() {
                        break *l;
                    }
                }
            })
            .await
            .expect("Timed out verifying cached lease via INIT-REBOOT");

            // The server confirmed (DHCPACK) the cached lease, so the same
            // address is kept.
            assert_eq!(confirmed.yiaddr, lease.yiaddr);
            cli.release(&confirmed).await.unwrap();
        });
    })
}

// RFC 2131 4.4.2 / 4.3.2: if the cached lease is no longer valid (here it is
// on the wrong network), the server replies with a DHCPNAK and the client
// must restart the acquisition process from INIT state (DHCPDISCOVER) to
// obtain a fresh lease.
#[test]
fn test_dhcpv4_reboot_falls_back_on_invalid_lease() {
    init_log();
    with_dhcp_env(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .unwrap();

        rt.block_on(async {
            let mut config = DhcpV4Config::new(TEST_NIC_CLI);
            config.set_host_name(FOO1_HOSTNAME);
            config.use_host_name_as_client_id();

            // Start from a real lease, then move it to a subnet the server
            // does not serve. The server serves 192.0.2.0/24, so an
            // INIT-REBOOT for a 198.51.100.0/24 address must be rejected
            // with a DHCPNAK.
            let mut stale_lease = acquire_lease(config.clone()).await;
            stale_lease.yiaddr = Ipv4Addr::new(198, 51, 100, 50);

            let mut cli = DhcpV4Client::init(config, Some(stale_lease.clone()))
                .await
                .unwrap();
            assert_eq!(cli.init_mode, InitMode::Reboot);

            let lease = timeout(Duration::from_secs(30), async {
                loop {
                    if let DhcpV4State::Done(l) = cli.run().await.unwrap() {
                        break *l;
                    }
                }
            })
            .await
            .expect("Timed out falling back to DHCPDISCOVER after DHCPNAK");

            // The stale address was rejected, so the client fell back to
            // requesting a brand new lease.
            assert_ne!(lease.yiaddr, stale_lease.yiaddr);
            assert_eq!(lease.yiaddr, FOO1_STATIC_IP_HOSTNAME_AS_CLIENT_ID);
            cli.release(&lease).await.unwrap();
        });
    })
}

fn mozim_server_config(lease_time_sec: u32) -> DhcpV4ServerConfig {
    let mut config = DhcpV4ServerConfig::new(TEST_NIC_SRV);
    config
        .set_server_ip(TEST_DHCP_SRV_ADDR)
        .set_subnet_mask(Ipv4Addr::new(255, 255, 255, 0))
        .set_lease_range(TEST_MOZIM_POOL_START, TEST_MOZIM_POOL_END)
        .set_lease_time_sec(lease_time_sec)
        .set_routers(&[TEST_DHCP_SRV_ADDR])
        .set_dns_servers(&[
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(1, 1, 1, 1),
        ])
        .set_domain_name("example.com")
        .set_domain_search(&["example.com", "internal.example.com"])
        .set_ntp_servers(&[TEST_DHCP_SRV_ADDR])
        .set_interface_mtu(1492)
        .add_option(DhcpV4Option::ClasslessStaticRoute(vec![
            DhcpV4ClasslessRoute {
                destination: TEST_CLS_DST,
                prefix_length: TEST_CLS_DST_LEN,
                router: TEST_CLS_RT_ADDR,
            },
        ]));
    config
}

async fn spawn_mozim_server(
    config: DhcpV4ServerConfig,
) -> tokio::task::JoinHandle<()> {
    let mut server = DhcpV4Server::init(config).await.unwrap();
    tokio::spawn(async move {
        if let Err(e) = server.run().await {
            log::error!("Mozim DHCPv4 server exited with error: {e}");
        }
    })
}

async fn acquire_lease_with_timeout(config: DhcpV4Config) -> DhcpV4Lease {
    timeout(Duration::from_secs(10), acquire_lease(config))
        .await
        .expect("Timed out acquiring DHCPv4 lease")
}

#[test]
fn test_dhcpv4_mozim_server_lease_and_options() {
    init_log();
    with_mozim_server_env(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .unwrap();

        rt.block_on(async {
            let server_task = spawn_mozim_server(mozim_server_config(60)).await;

            let mut config = DhcpV4Config::new(TEST_NIC_CLI);
            config.set_host_name("mozim-client");
            config.use_host_name_as_client_id();
            let mut cli = DhcpV4Client::init(config, None).await.unwrap();
            let lease = timeout(Duration::from_secs(10), async {
                loop {
                    if let DhcpV4State::Done(lease) = cli.run().await.unwrap() {
                        break lease;
                    }
                }
            })
            .await
            .expect("Timed out acquiring lease from mozim server");

            assert_eq!(lease.srv_id, TEST_DHCP_SRV_ADDR);
            assert!(lease.yiaddr >= TEST_MOZIM_POOL_START);
            assert!(lease.yiaddr <= TEST_MOZIM_POOL_END);
            assert_eq!(lease.lease_time_sec, 60);
            assert_eq!(lease.t1_sec, 30);
            assert_eq!(lease.t2_sec, 52);
            assert_eq!(lease.subnet_mask, Ipv4Addr::new(255, 255, 255, 0));
            assert_eq!(
                lease.broadcast_addr,
                Some(Ipv4Addr::new(192, 0, 2, 255))
            );
            assert_eq!(lease.gateways, Some(vec![TEST_DHCP_SRV_ADDR]));
            assert_eq!(
                lease.dns_srvs,
                Some(vec![
                    Ipv4Addr::new(8, 8, 8, 8),
                    Ipv4Addr::new(1, 1, 1, 1),
                ])
            );
            assert_eq!(lease.domain_name.as_deref(), Some("example.com"));
            assert_eq!(
                lease.domain_search,
                Some(vec![
                    "example.com".to_string(),
                    "internal.example.com".to_string(),
                ])
            );
            assert_eq!(lease.ntp_srvs, Some(vec![TEST_DHCP_SRV_ADDR]));
            assert_eq!(lease.mtu, Some(1492));
            assert_eq!(
                lease.classless_routes,
                Some(vec![DhcpV4ClasslessRoute {
                    destination: TEST_CLS_DST,
                    prefix_length: TEST_CLS_DST_LEN,
                    router: TEST_CLS_RT_ADDR,
                }])
            );
            assert_eq!(lease.host_name.as_deref(), Some("mozim-client"));

            cli.release(&lease).await.unwrap();
            server_task.abort();
        });
    });
}

#[test]
fn test_dhcpv4_mozim_server_unicast_renew() {
    init_log();
    with_mozim_server_env(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .unwrap();

        rt.block_on(async {
            let server_task = spawn_mozim_server(mozim_server_config(4)).await;

            let mut config = DhcpV4Config::new(TEST_NIC_CLI);
            config.set_host_name(FOO1_HOSTNAME);
            config.use_host_name_as_client_id();
            let mut cli = DhcpV4Client::init(config, None).await.unwrap();
            let lease = timeout(Duration::from_secs(10), async {
                loop {
                    if let DhcpV4State::Done(lease) = cli.run().await.unwrap() {
                        break lease;
                    }
                }
            })
            .await
            .expect("Timed out acquiring lease from mozim server");
            assert_eq!(lease.srv_id, TEST_DHCP_SRV_ADDR);
            set_client_ip(lease.yiaddr);

            let state = timeout(Duration::from_secs(5), cli.run())
                .await
                .expect("Timed out waiting for T1")
                .unwrap();
            assert_eq!(state, DhcpV4State::Renewing);

            let renewed = timeout(Duration::from_secs(5), async {
                loop {
                    match cli.run().await.unwrap() {
                        DhcpV4State::Done(lease) => break lease,
                        DhcpV4State::Rebinding => {
                            panic!(
                                "entered Rebinding state: unicast renew \
                                 against mozim server failed"
                            );
                        }
                        _ => (),
                    }
                }
            })
            .await
            .expect("Timed out waiting for renewed lease");
            assert_eq!(renewed.yiaddr, lease.yiaddr);
            assert_eq!(renewed.srv_id, TEST_DHCP_SRV_ADDR);
            cli.release(&renewed).await.unwrap();
            server_task.abort();
        });
    });
}

#[test]
fn test_dhcpv4_mozim_server_broadcast_rebind() {
    init_log();
    with_mozim_server_env(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .unwrap();

        rt.block_on(async {
            let server_task = spawn_mozim_server(mozim_server_config(4)).await;

            let mut config = DhcpV4Config::new(TEST_NIC_CLI);
            config.set_host_name(FOO1_HOSTNAME);
            config.use_host_name_as_client_id();
            let mut cli = DhcpV4Client::init(config, None).await.unwrap();
            let lease = timeout(Duration::from_secs(10), async {
                loop {
                    if let DhcpV4State::Done(lease) = cli.run().await.unwrap() {
                        break lease;
                    }
                }
            })
            .await
            .expect("Timed out acquiring lease from mozim server");

            // Deliberately do not assign the leased address to the client
            // interface, so unicast renewal cannot bind its UDP socket and
            // the client has to fall back to broadcast rebinding.
            let state = timeout(Duration::from_secs(5), cli.run())
                .await
                .expect("Timed out waiting for T1")
                .unwrap();
            assert_eq!(state, DhcpV4State::Renewing);

            let mut saw_rebinding = false;
            let rebound = timeout(Duration::from_secs(8), async {
                loop {
                    match cli.run().await.unwrap() {
                        DhcpV4State::Renewing => (),
                        DhcpV4State::Rebinding => saw_rebinding = true,
                        DhcpV4State::Done(lease) => {
                            assert!(saw_rebinding);
                            break lease;
                        }
                        state => panic!("unexpected DHCPv4 state {state}"),
                    }
                }
            })
            .await
            .expect("Timed out waiting for rebound lease");
            assert_eq!(rebound.yiaddr, lease.yiaddr);
            assert_eq!(rebound.srv_id, TEST_DHCP_SRV_ADDR);
            cli.release(&rebound).await.unwrap();
            server_task.abort();
        });
    });
}

#[test]
fn test_dhcpv4_mozim_server_reboot_confirms_valid_lease() {
    init_log();
    with_mozim_server_env(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .unwrap();

        rt.block_on(async {
            let server_task = spawn_mozim_server(mozim_server_config(60)).await;

            let mut config = DhcpV4Config::new(TEST_NIC_CLI);
            config.set_host_name(FOO1_HOSTNAME);
            config.use_host_name_as_client_id();
            let lease = acquire_lease_with_timeout(config.clone()).await;

            let mut cli = DhcpV4Client::init(config, Some(lease.clone()))
                .await
                .unwrap();
            assert_eq!(cli.init_mode, InitMode::Reboot);
            let confirmed = timeout(Duration::from_secs(10), async {
                loop {
                    if let DhcpV4State::Done(lease) = cli.run().await.unwrap() {
                        break lease;
                    }
                }
            })
            .await
            .expect("Timed out verifying cached lease against mozim server");
            assert_eq!(confirmed.yiaddr, lease.yiaddr);
            cli.release(&confirmed).await.unwrap();
            server_task.abort();
        });
    });
}

#[test]
fn test_dhcpv4_mozim_server_reboot_falls_back_on_invalid_lease() {
    init_log();
    with_mozim_server_env(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .unwrap();

        rt.block_on(async {
            let server_task = spawn_mozim_server(mozim_server_config(60)).await;

            let mut config = DhcpV4Config::new(TEST_NIC_CLI);
            config.set_host_name(FOO1_HOSTNAME);
            config.use_host_name_as_client_id();
            let mut stale_lease =
                acquire_lease_with_timeout(config.clone()).await;
            stale_lease.yiaddr = Ipv4Addr::new(198, 51, 100, 50);

            let mut cli = DhcpV4Client::init(config, Some(stale_lease.clone()))
                .await
                .unwrap();
            assert_eq!(cli.init_mode, InitMode::Reboot);
            let lease = timeout(Duration::from_secs(10), async {
                loop {
                    if let DhcpV4State::Done(lease) = cli.run().await.unwrap() {
                        break lease;
                    }
                }
            })
            .await
            .expect("Timed out falling back to DHCPDISCOVER after DHCPNAK");
            assert_ne!(lease.yiaddr, stale_lease.yiaddr);
            assert!(lease.yiaddr >= TEST_MOZIM_POOL_START);
            assert!(lease.yiaddr <= TEST_MOZIM_POOL_END);
            cli.release(&lease).await.unwrap();
            server_task.abort();
        });
    });
}

#[test]
fn test_dhcpv4_mozim_server_release_frees_address() {
    init_log();
    with_mozim_server_env(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .unwrap();

        rt.block_on(async {
            let mut server_config = mozim_server_config(60);
            server_config
                .set_lease_range(TEST_MOZIM_POOL_START, TEST_MOZIM_POOL_START);
            let server_task = spawn_mozim_server(server_config).await;

            let mut config_a = DhcpV4Config::new(TEST_NIC_CLI);
            config_a.set_host_name("client-a");
            config_a.use_host_name_as_client_id();
            let mut cli_a = DhcpV4Client::init(config_a, None).await.unwrap();
            let lease_a = timeout(Duration::from_secs(10), async {
                loop {
                    if let DhcpV4State::Done(lease) = cli_a.run().await.unwrap()
                    {
                        break lease;
                    }
                }
            })
            .await
            .expect("Timed out acquiring lease from mozim server");
            cli_a.release(&lease_a).await.unwrap();
            // Give the server time to process the fire-and-forget release.
            tokio::time::sleep(Duration::from_millis(200)).await;

            let mut config_b = DhcpV4Config::new(TEST_NIC_CLI);
            config_b.set_host_name("client-b");
            config_b.use_host_name_as_client_id();
            let lease_b = acquire_lease_with_timeout(config_b).await;
            assert_eq!(lease_b.yiaddr, lease_a.yiaddr);
            server_task.abort();
        });
    });
}

// Acquire a DHCP lease through the normal DHCPDISCOVER/DHCPREQUEST flow.
async fn acquire_lease(config: DhcpV4Config) -> DhcpV4Lease {
    let mut cli = DhcpV4Client::init(config, None).await.unwrap();
    loop {
        if let DhcpV4State::Done(lease) = cli.run().await.unwrap() {
            return *lease;
        }
    }
}

async fn get_lease() -> Option<DhcpV4Lease> {
    let mut config = DhcpV4Config::new(TEST_NIC_CLI);
    // Since hostname hasn't been set yet, client_id should be empty.
    config.use_host_name_as_client_id();
    assert_eq!(config.client_id.len(), 0);

    config.set_host_name(FOO1_HOSTNAME);
    config.use_host_name_as_client_id();
    // Now client id should be set to 0 + hostname.
    let mut client_id = vec![0];
    client_id.extend_from_slice(FOO1_HOSTNAME.as_bytes());
    assert_eq!(config.client_id, client_id);
    // config.use_host_name_as_client_id() copies the current hostname to
    // client_id at the time it was called.  We should now change the
    // hostname to something dnsmasq doesn't know about so we're sure we get
    // the correct ip address based on the client id (original hostname) and
    // not the hostname we're now sending in option 12.
    config.set_host_name(FOO2_HOSTNAME);

    let mut cli = DhcpV4Client::init(config, None).await.unwrap();

    while let Ok(state) = cli.run().await {
        if let DhcpV4State::Done(lease) = state {
            cli.release(&lease).await.unwrap();
            return Some(*lease);
        } else {
            println!("DHCP state {state}");
        }
    }
    None
}
