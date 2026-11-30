- DHCPv6 retransmission backoff collapses due to integer
  truncation. `gen_retransmit_time()` (`src/dhcpv6/time.rs`)
  computes `duration.as_millis() / 1000` before multiplying by
  the jitter factor; whenever the running timeout is under
  1000ms (common for Solicit/Request, whose base is 1s +/-10%),
  the result truncates to exactly 0 and the backoff resets to the
  baseline instead of doubling (RFC 8415 section 15). Simulating
  the exact algorithm: 200/200 runs hit a zero-collapse, and only
  ~49% of Solicit runs and ~66% of Request runs approached their
  max backoff (3600s/30s) within their retry budget. Renew/Rebind
  (10s base) are unaffected.
