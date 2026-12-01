// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

use mozim::{DhcpV6Client, DhcpV6Config, DhcpV6Duid, DhcpV6Mode, DhcpV6State};

const TEST_NIC: &str = "dhcpcli";
// Choose a path in the caller's persistent state directory.
const DUID_FILE: &str = "/tmp/mozim_duid";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    enable_log();
    let mut config =
        DhcpV6Config::new(TEST_NIC, DhcpV6Mode::NonTemporaryAddresses);
    config.set_duid(load_or_create_duid()?);
    config.set_timeout_sec(10);
    let mut cli = DhcpV6Client::init(config, None).await?;

    loop {
        let state = cli.run().await?;
        println!("DHCP state {state}");
        if let DhcpV6State::Done(lease) = state {
            println!("Got lease {lease:?}");
            cli.release(&lease).await?;
            return Ok(());
        }
    }
}

/// Load the persisted DUID, generating and storing one on first use.
///
/// mozim does not persist the DUID itself.  The caller must keep these
/// bytes stable across restarts so the DHCPv6 server recognizes the same
/// client and keeps its bindings.
fn load_or_create_duid() -> std::io::Result<DhcpV6Duid> {
    let path = Path::new(DUID_FILE);
    match std::fs::read(path) {
        Ok(raw) => Ok(DhcpV6Duid::from_bytes(&raw)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let duid = DhcpV6Duid::new_random();
            std::fs::write(path, duid.to_bytes())?;
            Ok(duid)
        }
        Err(e) => Err(e),
    }
}

fn enable_log() {
    env_logger::Builder::new()
        .filter(Some("mozim"), log::LevelFilter::Trace)
        .init();
}
