# TODO

## DHCPv4 renewal follow-ups

- [ ] Decide whether to implement the raw-socket renewal fallback for the case
      where `lease.yiaddr` is not assigned to the interface. If approved, try
      the connected UDP socket first, fall back to raw unicast using the server
      MAC or ARP resolution, and keep rebinding available when the MAC cannot
      be resolved. Add root-only integration tests for the assigned and
      unassigned address paths.
- [ ] Decide whether to reject DHCPACK messages without option 54 instead of
      keeping the current compatibility behavior, which skips unicast renewal
      and falls back to broadcast rebinding.
- [ ] Add a deterministic integration test for a transient refresh timeout:
      acquire a short lease, make the server unavailable after T1, verify the
      timeout is returned without latching, then verify the next `run()` call
      starts a fresh timeout budget.
- [ ] Refactor the duplicated DHCPREQUEST ACK/NAK receive loops used by
      request, reboot, renew, and rebind into a shared helper. Keep discovery
      and the different retry policies separate, and do not change reply
      filtering or public API behavior.
- [ ] Review the `siaddr` fallback used by `release()` and raw unicast packet
      generation. RFC 2131 defines `siaddr` as a next-server address, not a
      DHCP server identifier, so the fallback needs a separate compatibility
      decision.
- [ ] Add a public early-renewal API if required. RFC 2131 permits renewing
      before T1, but the API contract and user-facing timer semantics need to
      be designed first.
- [ ] Decide whether to align lease expiration with the DHCPREQUEST send time
      instead of the DHCPACK receipt time. The current one-RTT deviation is
      documented in `DhcpV4Client::done()`.
