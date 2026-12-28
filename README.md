# Mozim -- DHCP Client and Server Library

## DHCPv4 client

Example code:

```rust
use mozim::{DhcpV4Client, DhcpV4Config, DhcpV4State, ErrorKind};

const TEST_NIC: &str = "dhcpcli";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = DhcpV4Config::new(TEST_NIC);
    config.set_host_name("mozim-test");
    config.use_host_name_as_client_id();
    config.set_timeout_sec(300);
    let mut cli = DhcpV4Client::init(config, None).await?;
    let mut got_lease = None;
    let mut refreshing = false;

    loop {
        let state = match cli.run().await {
            Ok(state) => state,
            Err(e) if refreshing && e.kind() == ErrorKind::Timeout => {
                println!("Transient DHCPv4 refresh timeout: {e}; retrying");
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        refreshing =
            matches!(&state, DhcpV4State::Renewing | DhcpV4State::Rebinding);
        println!("DHCP state {state}");
        if let DhcpV4State::Done(lease) = state {
            println!("Got DHCPv4 lease {lease:?}");
            got_lease = Some(lease);
        } else {
            println!("DHCPv4 on {TEST_NIC} enter {state}");
        }
    }
}
```

## DHCPv4 server

```rust
use std::net::Ipv4Addr;

use mozim::{DhcpV4Server, DhcpV4ServerConfig};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = DhcpV4ServerConfig::new("eth1");
    config
        .set_server_ip(Ipv4Addr::new(192, 0, 2, 1))
        .set_subnet_mask(Ipv4Addr::new(255, 255, 255, 0))
        .set_lease_range(
            Ipv4Addr::new(192, 0, 2, 100),
            Ipv4Addr::new(192, 0, 2, 150),
        )
        .set_lease_time_sec(3600);
    let mut server = DhcpV4Server::init(config).await?;
    server.run().await?;
    Ok(())
}
```

# Try out

```bash
# Below script will create veth eth1/eth1.ep.
# The `eth1.ep` is DHCP server interface running dnsmasq in `mozim` network
# namespace.
sudo ./utils/test_env_mozim &
cargo run --example mozim_dhcpv4
cargo run --example mozim_dhcpv6
cargo run --example mozim_dhcpv6_duid
```

## Known issues

- Mozim does not support VLAN interfaces created with `reorder_hdr off`.
  DHCP over VLAN is only supported with the default `reorder_hdr on`,
  where the kernel strips the VLAN tag before delivering frames to the
  raw socket.
- Multiple simultaneous `IA_NA`, `IA_TA`, and `IA_PD` bindings are not
  supported. A client instance currently manages one binding selected by
  `DhcpV6Mode` and only uses the first matching IA option in server
  replies.
