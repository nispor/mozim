# RFC compliance TODOs

## DHCPv4

- [ ] Increase the initial DHCPDISCOVER delay from 0-200 ms to the random
      1-10 seconds recommended by RFC 2131 section 4.4.1.
- [ ] Generate a new transaction ID for each new DHCPv4 message exchange.
      The current client reuses one `xid` for Discover, Request, Renew,
      Rebind, and Release.
- [ ] Validate that DHCPOFFER and DHCPACK replies match the client's
      `chaddr` or client identifier.
- [ ] Split option values longer than 255 octets in `DhcpV4Options::emit()`
      as required by RFC 3396. `get_option_raw()` already splits them, and
      client-emitted options are now bounded, but re-emitting a large
      received option would still produce an invalid length.
- [ ] Ensure the raw-socket DHCPRELEASE fallback uses a unicast destination.
      When the server MAC address is unknown it currently falls back to the
      broadcast MAC address.

## DHCPv6

- [ ] Retransmit DHCPv6 Release messages and wait for a Reply, as
      recommended by RFC 8415 section 18.2.7.
- [ ] Validate a cached lease before entering Renew in
      `DhcpV6Client::init()`. RFC 8415 section 18.2.4 forbids renewing
      addresses that are no longer valid.
- [ ] Reject `DhcpV6Mode::PrefixDelegation(len)` when `len > 128` instead
      of emitting an invalid IA Prefix hint (RFC 8415 section 21.22).
- [ ] Persist the fallback DUID when no interface MAC address is available.
      RFC 8415 section 11 says the DUID SHOULD be stable across restarts,
      but `DhcpV6Duid::default()` generates a new random value each time.
- [ ] When an IA_NA or IA_PD carries T1 greater than T2, discard only that
      IA option and continue processing the rest of the message, as
      required by RFC 8415 sections 21.4 and 21.21.
- [ ] Verify that the IAID and IA type in server replies match the IAID and
      IA type requested by the client.
- [ ] Support multiple simultaneous IA_NA, IA_TA, and IA_PD bindings. The
      current lease model keeps only one lease and uses `get_first()` for
      each IA type.
