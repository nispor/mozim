// SPDX-License-Identifier: Apache-2.0

use std::{
    net::Ipv6Addr,
    time::{Duration, SystemTime},
};

use super::env::{init_log, with_dhcp_env, FOO1_STATIC_IPV6, TEST_NIC_CLI};
use crate::{DhcpV6Client, DhcpV6Config, DhcpV6Lease, DhcpV6Mode, DhcpV6State};

#[test]
fn test_dhcpv6() {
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
            // If the client id was set correctly to FOO1_HOSTNAME via the
            // call to use_host_name_as_client_id(), then the server should
            // return FOO1_STATIC_IP_HOSTNAME_AS_CLIENT_ID.
            assert_eq!(lease.address, FOO1_STATIC_IPV6);
            assert_eq!(
                lease.domain_list,
                vec!["example.com".to_string(), "example.org".to_string()]
            );
            assert_eq!(
                lease.ntp_srvs,
                vec![
                    "ntp.example.com".to_string(),
                    "ntp2.example.com".to_string(),
                ]
            );
            assert_eq!(
                lease.dns_srvs,
                vec![
                    Ipv6Addr::new(0x2001, 0xdb8, 0xa, 0, 0, 0, 0, 1),
                    Ipv6Addr::new(0x2001, 0xdb8, 0xa, 0, 0, 0, 0, 2),
                ]
            );
        }
    })
}

#[test]
fn test_dhcpv6_init_with_valid_cached_lease_renews() {
    init_log();
    with_dhcp_env(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .unwrap();

        rt.block_on(async {
            let config = DhcpV6Config::new(
                TEST_NIC_CLI,
                DhcpV6Mode::NonTemporaryAddresses,
            );
            let mut cli =
                DhcpV6Client::init(config.clone(), None).await.unwrap();
            let lease = loop {
                if let DhcpV6State::Done(lease) = cli.run().await.unwrap() {
                    break *lease;
                }
            };

            let mut cli = DhcpV6Client::init(config, Some(lease.clone()))
                .await
                .unwrap();
            assert_eq!(cli.state, DhcpV6State::Renew);

            let renewed =
                tokio::time::timeout(Duration::from_secs(30), async {
                    loop {
                        if let DhcpV6State::Done(lease) =
                            cli.run().await.unwrap()
                        {
                            break *lease;
                        }
                    }
                })
                .await
                .expect("Timed out renewing cached DHCPv6 lease");
            assert_eq!(renewed.address, lease.address);
            cli.release(&renewed).await.unwrap();
        });
    })
}

#[test]
fn test_dhcpv6_init_with_expired_cached_lease_solicits() {
    init_log();
    with_dhcp_env(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
            .unwrap();

        rt.block_on(async {
            let config = DhcpV6Config::new(
                TEST_NIC_CLI,
                DhcpV6Mode::NonTemporaryAddresses,
            );
            let mut cli =
                DhcpV6Client::init(config.clone(), None).await.unwrap();
            let mut lease = loop {
                if let DhcpV6State::Done(lease) = cli.run().await.unwrap() {
                    break *lease;
                }
            };
            assert_ne!(lease.valid_time_sec, 0);
            lease.acquired_at = SystemTime::now().checked_sub(
                Duration::from_secs(u64::from(lease.valid_time_sec) + 1),
            );

            let mut cli =
                DhcpV6Client::init(config, Some(lease)).await.unwrap();
            assert_eq!(cli.state, DhcpV6State::Solicit);

            let new_lease =
                tokio::time::timeout(Duration::from_secs(30), async {
                    loop {
                        if let DhcpV6State::Done(lease) =
                            cli.run().await.unwrap()
                        {
                            break *lease;
                        }
                    }
                })
                .await
                .expect("Timed out acquiring a new DHCPv6 lease");
            cli.release(&new_lease).await.unwrap();
        });
    })
}

async fn get_lease() -> Option<DhcpV6Lease> {
    let config =
        DhcpV6Config::new(TEST_NIC_CLI, DhcpV6Mode::NonTemporaryAddresses);
    let mut cli = DhcpV6Client::init(config, None).await.unwrap();

    while let Ok(state) = cli.run().await {
        if let DhcpV6State::Done(lease) = state {
            cli.release(&lease).await.unwrap();
            return Some(*lease);
        } else {
            println!("DHCP state {state}");
        }
    }
    None
}
