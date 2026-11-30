// SPDX-License-Identifier: Apache-2.0

use std::time::{Duration, Instant};

use crate::{DhcpError, DhcpTimer, DhcpV6Client, DhcpV6Lease, DhcpV6Mode};

// RFC 8415 section 15.  Reliability of Client-Initiated Message Exchanges
//  RT      Retransmission timeout
//  IRT     Initial retransmission time
//  MRC     Maximum retransmission count
//  MRT     Maximum retransmission time
//  MRD     Maximum retransmission duration
//  RAND    Randomization factor
pub(crate) fn gen_retransmit_time(
    trans_begin_time: Instant,
    retransmit_count: u32,
    rt: Duration,
    irt: Duration,
    mrt: Duration,
    mrc: u32,
    mrd: Duration,
) -> Option<Duration> {
    if mrc != 0 && mrc < retransmit_count {
        return None;
    }
    if mrd != Duration::new(0, 0) && mrd < trans_begin_time.elapsed() {
        return None;
    }

    let rt = if rt.is_zero() {
        randomized_duration(irt, 900)
    } else {
        randomized_duration(rt, 1900)
    };

    if !mrt.is_zero() && rt > mrt {
        Some(randomized_duration(mrt, 900))
    } else {
        Some(rt)
    }
}

fn randomized_duration(duration: Duration, min_factor: u32) -> Duration {
    duration.saturating_mul(rand::random_range(min_factor..min_factor + 200))
        / 1000
}

impl DhcpV6Client {
    pub(crate) fn set_lease_timer(
        &mut self,
        lease: &DhcpV6Lease,
    ) -> Result<(), DhcpError> {
        if self.config.mode != DhcpV6Mode::TemporaryAddresses {
            log::info!("Setting timer for T1: {} seconds", lease.t1_sec);
            log::info!("Setting timer for T2: {} seconds", lease.t2_sec);
            self.t1_timer =
                Some(DhcpTimer::new(Duration::from_secs(lease.t1_sec.into()))?);
            self.t2_timer =
                Some(DhcpTimer::new(Duration::from_secs(lease.t2_sec.into()))?);
        }
        log::info!(
            "Setting timer for lease valid: {} seconds",
            lease.valid_time_sec
        );
        self.valid_timer = Some(DhcpTimer::new(Duration::from_secs(
            lease.valid_time_sec.into(),
        ))?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_retransmit_backoff_preserves_subsecond_timeout() {
        let previous = Duration::from_millis(909);

        let next = gen_retransmit_time(
            Instant::now(),
            1,
            previous,
            Duration::from_secs(1),
            Duration::from_secs(30),
            10,
            Duration::ZERO,
        )
        .unwrap();

        assert!(
            next >= Duration::from_millis(1727),
            "next timeout {next:?} collapsed instead of backing off from \
             {previous:?}"
        );
        assert!(
            next < Duration::from_millis(1908),
            "next timeout {next:?} exceeded the randomized backoff range"
        );
    }
}
