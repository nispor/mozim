# TODO

## DHCPv4 renewal follow-ups

- [ ] Decide whether to implement the raw-socket renewal fallback when
      `lease.yiaddr` is not assigned to the interface. Currently
      `DhcpUdpV4Socket::new()` fails to bind with `EADDRNOTAVAIL`, so renewal
      retries until T2 and then falls back to broadcast rebinding. Option A:
      try the connected UDP socket first, fall back to raw unicast using the
      server MAC stored in the lease or ARP resolution, and keep rebinding
      available when the MAC cannot be resolved. Option B: keep the current
      fail-to-rebind behavior and document it. Add root-only integration
      tests for the assigned and unassigned address paths if Option A is
      approved.
- [ ] Decide whether to reject DHCPACK messages without option 54 (server
      identifier) instead of keeping the compatibility behavior. Currently
      `DhcpV4Lease::new_from_msg()` accepts `srv_id == 0.0.0.0` with a
      warning; `renew()` then skips unicast renewal and falls back to
      broadcast rebinding, and `release()` relies on the `siaddr` fallback.
      Option A: reject, matching RFC 2131 Table 3 where server identifier is
      mandatory in DHCPACK. Option B: keep accepting to support old servers,
      at the cost of skipping unicast renewal.
- [ ] Review the `siaddr` fallback used by `new_request()`, `new_release()`,
      and `raw_unicast_packet()`. RFC 2131 defines `siaddr` as the next-server
      bootstrap address, while option 54 is the DHCP server identifier; a
      server may set them to different hosts. Currently the fallback keeps
      compatibility with servers that fill `siaddr` but omit option 54
      (dnsmasq fills both; udhcpd sets only option 54). Decide whether to
      keep it, restrict it to release only, or require option 54 and return
      an error when it is missing.
- [ ] Add a public early-renewal API if required. RFC 2131 section 4.4.5
      permits renewing before T1, but the API contract and timer semantics
      need to be designed first: an explicit `renew_now()`-style method must
      coordinate with a `run()` blocked in `wait_t1_timer()`, decide whether
      it restarts `secs`/`xid`, and document how T1/T2/lease timers are
      recomputed on DHCPACK. No public API is added until this is decided.
- [ ] Decide whether to align lease expiration with the DHCPREQUEST send
      time instead of the DHCPACK receipt time. RFC 2131 section 4.4.5
      computes expiration from the time the DHCPREQUEST was sent, so the
      current behavior extends the effective lease by one round trip.
      Option A: record the send time per exchange and use it in `done()`
      (requires deciding how the public `done()` API behaves). Option B: keep
      the one-RTT deviation documented in `DhcpV4Client::done()`.
