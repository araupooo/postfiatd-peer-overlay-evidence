# Postfiatd peer overlay and routing evidence

Pinned commit: `0085a1ff885d6a446369cf73a4430f75af22be55`
(postfiatorg/postfiatd). Every line citation below was verified with
`grep -n` / direct reads on a local checkout at that pin
(`git rev-parse HEAD` equal to the pin). Labels: **verified** =
citation plus harness case; **modelled** = arithmetic or taxonomy
reproduced in `harness/model.py`; **documented-only** = cited in
source, not modelled; **unproven** = not established by this pack.

Limits, stated plainly: no live node was run, no socket was opened,
no TLS session was established, and no peer was contacted. Live
handshake, slot, charging, and relay behaviour is **unproven**.
The harness is a synthetic Python-stdlib model over the cited
rules; it does not execute postfiatd code, OpenSSL, HTTP upgrade
handling, peerfinder endpoint caches, or message serialization.
Those paths are **documented-only** where cited and otherwise
**unproven**. Any node's configured peer counts, feature flags,
resource balances, and relay topology are **unproven**.

File shorthands: Handshake.cpp =
`src/xrpld/overlay/detail/Handshake.cpp`; Handshake.h =
`src/xrpld/overlay/detail/Handshake.h`; ProtocolVersion.cpp =
`src/xrpld/overlay/detail/ProtocolVersion.cpp`; Counts.h =
`src/xrpld/peerfinder/detail/Counts.h`; PeerfinderConfig.cpp =
`src/xrpld/peerfinder/detail/PeerfinderConfig.cpp`;
PeerTuning.h = `src/xrpld/peerfinder/detail/Tuning.h`;
Logic.h = `include/xrpl/resource/detail/Logic.h`;
HashRouter.h = `src/xrpld/app/misc/HashRouter.h`;
HashRouter.cpp = `src/xrpld/app/misc/HashRouter.cpp`;
Slot.h = `src/xrpld/overlay/Slot.h`;
OverlayImpl.cpp = `src/xrpld/overlay/detail/OverlayImpl.cpp`.

## 1. Handshake and shared value (F1)

- The session value binds the TLS finished messages: each side
  hashes its local and peer finished messages with SHA-512
  (rejecting a finished message shorter than 12 bytes), XORs the
  two 512-bit cookies, rejects a zero XOR (identical finished
  messages), and takes the SHA-512-half of the result
  (`Handshake.cpp:124-176`). The value is symmetric: both sides
  compute the same 256 bits when there is no intermediary
  (`Handshake.h:53-62`). **verified / modelled**
  (`shared_value_*`)
- `buildHandshake` always sends Network-Time, Public-Key,
  Session-Signature (a signature over the shared value), and
  Instance-Cookie; Network-ID, Server-Domain, Remote-IP,
  Local-IP, and Closed-Ledger/Previous-Ledger are conditional on
  configuration, public/unspecified address checks, and a closed
  ledger existing (`Handshake.cpp:178-225`). **verified**
  (`build_headers_*`)
- `verifyHandshake` throws, in source order, on: a malformed
  Server-Domain; a non-numeric Network-ID or one that differs
  from the locally configured network (an unconfigured local
  network ignores the peer's value); junk Network-Time or a
  clock offset strictly over 20 seconds (exactly 20 passes);
  a missing/unparseable Public-Key or a non-secp256k1 key type;
  a missing Session-Signature or one that fails verification
  against the shared value; a self connection; and invalid or
  mismatched Local-IP/Remote-IP, where the mismatch checks only
  bind when the remote address is public (and, for Remote-IP,
  the local public address is known) (`Handshake.cpp:227-363`).
  Absent optional headers are not errors. **verified**
  (`verify_*`)
- Feature negotiation rides in `X-Protocol-Ctl` as
  `feature=value;` pairs: `compr=lz4`, `ledgerreplay=1`,
  `txrr=1`, `vprr=1` (`Handshake.h:141-152`;
  `Handshake.cpp:75-117`). The response echoes a feature only
  when local config enables it AND the request advertised the
  matching value; compression matches the token `lz4`, not `1`,
  and a superstring token such as `lz4x` does not match, while
  a comma token list containing `lz4` does
  (`Handshake.cpp:38-73`). One softness: the feature lookup
  regex is unanchored, so `xtxrr=1;` still yields a `txrr`
  value of `1`. **verified** (`features_*`, `feature_*`)
- The outbound request is an HTTP GET upgrade advertising the
  supported protocol list; the response is 101 Switching
  Protocols carrying the single negotiated version
  (`Handshake.cpp:365-424`). **documented-only** for the HTTP
  mechanics; the header values are covered above.

## 2. Protocol version (F2)

- Exactly two versions are supported, XRPL/2.1 and XRPL/2.2, in
  a strictly ascending list guarded by a static assert
  (`ProtocolVersion.cpp:40-73`). **verified**
  (`supported_versions`, `supported_string`)
- Parsing is strict: `XRPL/<major>.<minor>` with major at least
  2, no leading zeroes in either component (minor zero itself
  is allowed), each component fitting in 16 bits, and a
  round-trip string equality check; unparseable tokens are
  silently excluded, and the result is sorted with duplicates
  removed (`ProtocolVersion.cpp:81-126`). XRPL/1.9, XRPL/02.1,
  XRPL/2.01, and XRPL/65536.1 all parse to nothing, while
  XRPL/2.0 and XRPL/65535.65535 parse. **verified**
  (`parse_*`)
- Negotiation picks the largest version in the intersection of
  the peer's list and the supported list, or nothing when the
  intersection is empty; there is no fallback to an unsupported
  version (`ProtocolVersion.cpp:128-186`). **verified**
  (`negotiate_*`, `is_supported_*`)

## 3. Peer slots (F3)

- A peerfinder slot is in one of accept, connect, connected,
  active, or closing, and carries inbound/fixed/reserved
  properties; reserved status (cluster or reservation) is only
  known after the handshake (`src/xrpld/peerfinder/Slot.h:36-84`).
  **documented-only** for the interface; counting is modelled
  below.
- Defaults: max peers 21, outbound share 15 percent with a hard
  minimum of 10 outbound, at most 20 simultaneous connect
  attempts, a connect batch every 10 seconds, at most 30
  redirects from one connection, fixed-peer backoff
  1,1,2,3,5,8,13,21,34,55 seconds, bootcache trim above 1000
  entries pruning 10 percent, endpoint gossip capped at 6 hops,
  12 endpoints sent, 64 accepted, 10 per redirect
  (`PeerTuning.h:36-140`). **verified** (`pf_*`)
- Outbound count is `max((maxPeers * 15 + 50) / 100, 10)` in
  integer arithmetic, so the default 21 peers split 10 outbound
  / 11 inbound (the minimum binds, not the percentage), 100
  splits 15/85, and 70 rounds to 11 outbound. A configured
  max below 10 is floored to 10; a peer that wants no incoming
  connections puts every slot outbound; explicit in/out maxima
  bypass the split and zero the combined maximum
  (`PeerfinderConfig.cpp:26-130`). **verified**
  (`calc_out_*`, `peer_config_*`)
- The per-IP inbound limit defaults to 2, grows by
  `min(5, inPeers / 21)` once inbound slots exceed 21, and is
  always clamped to at most half the inbound slots and at
  least 1 (`PeerfinderConfig.cpp:45-63`). **verified**
  (`ip_limit_*`)
- Activation: fixed and reserved slots always activate, even
  when the relevant direction is full; ordinary inbound and
  outbound slots activate only below their maxima. Fixed and
  reserved active peers do not consume inbound/outbound slot
  counts, though they do count in the total active count.
  Attempts needed is capped by the 20-attempt ceiling and free
  slots floor at zero (`Counts.h:33-210,255-320`).
  **verified / modelled** (`can_activate_*`, `attempts_needed`,
  `slots_free`, `counts_*`)
- Negative finding: `isConnectedToNetwork` as written returns
  false whenever the outbound maximum is positive, regardless
  of how many outbound peers are active, and true only when
  the outbound maximum is zero; the comment above it describes
  reaching the desired outbound count, which the code does not
  check (`Counts.h:212-224`). **verified**
  (`is_connected_*`)

## 4. Resource charges (F4)

- Thresholds: warn at balance 5000, drop at 25000, decay window
  32 seconds, gossip only balances of at least 1000, inactive
  entries expire after 300 seconds, imported gossip after 30
  seconds (`include/xrpl/resource/detail/Tuning.h:28-51`).
  Consumer kinds are inbound, outbound, and unlimited
  (`include/xrpl/resource/detail/Kind.h:26-34`). **verified**
  (`resource_thresholds`)
- The fee schedule spans three orders of magnitude: trivial
  peer request 1, moderate 250, heavy 2000; malformed request
  200, invalid signature and malformed data 2000 each; warning
  received 4000, dropped 6000 (`src/libxrpl/resource/Fees.cpp:26-44`;
  `include/xrpl/resource/Fees.h:28-59`). **verified**
  (`fees_*`)
- Balances are normalized: the local balance is a decaying
  sample whose reported value is the accumulated charge divided
  by the 32-second window, so a single 2000-cost invalid
  signature moves the balance by only 62 and a trivial peer
  charge by 0; imported remote balance is added unnormalized
  (`include/xrpl/basics/DecayingSample.h:32-101`;
  `include/xrpl/resource/detail/Entry.h:51-95`). Decay is
  exponential per second and resets outright after more than
  four windows (128 seconds). **verified / modelled**
  (`charge_normalized_*`, `charge_remote_*`, `decay_*`)
- Disposition is a pure threshold function of balance: ok below
  5000, warn from 5000, drop from 25000, boundaries inclusive
  (`Logic.h:387-400`). Warning additionally requires the
  balance at or over the warning threshold and charges
  `feeWarning` at most once per distinct timestamp;
  disconnect requires the drop threshold and charges `feeDrop`
  to keep the consumer from reconnecting immediately
  (`Logic.h:484-532`). Unlimited consumers bypass charging,
  warning, and disconnect entirely
  (`src/libxrpl/resource/Consumer.cpp:95-140`; `Logic.h:484-532`).
  **verified** (`disposition_boundaries`, `warn_*`,
  `charge_unlimited_bypass`)
- Gossip exports only inbound balances at or over 1000 and
  imports add to the remote balance with a 30-second expiry
  (`Logic.h:255-385`). **verified** for the inclusion rule
  (`gossip_minimum`); import bookkeeping is **documented-only**.

## 5. Forwarding and suppression (F5)

- HashRouter suppression: each hash entry tracks the set of
  peers already known to have it (peer id 0 is ignored,
  duplicates collapse), flags (BAD 0x02, SAVED 0x04, HELD 0x08,
  TRUSTED 0x10), and last relay/process times
  (`HashRouter.h:33-45,116-200`). `shouldRelay` returns the
  skip set and resets it only when the relay interval (default
  30 seconds) has fully elapsed; strictly inside the interval
  it returns unseated and nothing is relayed, and at exactly
  the interval boundary relaying resumes. `shouldProcess` has
  the same strict-boundary shape. Setting flags that are
  already set is a no-op returning false
  (`HashRouter.h:160-200`; `HashRouter.cpp:43-134`).
  **verified / modelled** (`hr_*`)
- HashRouter timing is validated at startup: hold time at
  least 12 seconds, relay time at least 8 seconds, and relay
  time no greater than hold time, with defaults 300 and 30
  (`HashRouter.cpp:136-169`; `HashRouter.h:100-115`).
  **verified** (`hr_setup_*`)
- Proposal and validation relay send to every peer except the
  HashRouter skip set, and send nothing at all when suppression
  returns unseated; broadcast variants skip suppression
  entirely (`OverlayImpl.cpp:1207-1255`). **documented-only**
  for the send loop; the suppression decision is modelled
  above.
- Transaction reduce-relay is off by default, as is validation/
  proposal base squelch (`src/xrpld/core/Config.h:265-288`;
  `src/xrpld/core/detail/Config.cpp:740-790`). When enabled,
  relay floods to all non-skip peers while the total is at or
  under `tx_min_peers` (default 20) plus disabled-feature
  peers; above that, disabled peers always receive the
  transaction, enabled peers are randomly selected up to
  `min_peers + (total - min_relay) * tx_relay_percentage / 100`
  (default 25 percent), and the rest receive only the hash in
  a queue capped at 10000 entries. Config validation requires
  percentage 10-100 and min peers at least 10; a transaction
  that cannot be parsed, or a pseudo-transaction, is not
  relayed as a transaction (`OverlayImpl.cpp:1268-1360`;
  `src/xrpld/overlay/ReduceRelayCommon.h:60-64`).
  **verified / modelled** for the target arithmetic
  (`tx_relay_*`); selection randomness and queue draining are
  **documented-only**.
- Squelch: a squelch duration is accepted only between 300 and
  3600 seconds inclusive; an invalid duration removes any
  existing squelch and returns false rather than clamping.
  Expiry is inclusive: at exactly the expiry time the squelch
  counts as expired (`src/xrpld/overlay/Squelch.h:70-125`).
  **verified** (`squelch_*`, `expire_squelch`)
- Validator slot selection counts messages per peer: a peer
  enters the considered pool when its count exceeds 19 (the
  20th counted message) and increments the reached-threshold
  counter at exactly 21; selection fires when the reached
  count equals the maximum selected peers (default 5, config
  minimum 3), randomly selects that many non-idled (under
  8 seconds) considered peers, squelches the rest for a random
  duration between 300 and
  `min(max(600, 10 * npeers), 3600)` seconds, and stops
  counting until a squelch expires, a selected peer idles or
  disconnects, or 1200 seconds pass since the last selection
  (`Slot.h:49-65,105-230,285-440`;
  `src/xrpld/overlay/ReduceRelayCommon.h:39-59`).
  **verified / modelled** for thresholds and duration bounds
  (`slot_counting_thresholds`, `squelch_duration_bounds_*`);
  the selection round itself is **documented-only**.

## Findings

- F1. The handshake binds node identity to the TLS session:
  the shared value is the SHA-512-half of the XOR of both
  finished-message hashes (short or identical finished
  messages rejected), verification throws in a fixed order
  with a strict 20-second clock tolerance, optional-header
  absence is not an error, and feature echo requires both
  local config and peer advertisement, with an unanchored
  feature regex as a softness.
- F2. Only XRPL/2.1 and XRPL/2.2 are supported; parsing
  silently drops malformed, leading-zero, pre-2.0, and
  over-16-bit tokens, and negotiation takes the largest common
  version or fails closed with no fallback.
- F3. Default slots split 10 outbound / 11 inbound because the
  minimum-outbound rule binds over the 15 percent share;
  fixed and reserved peers bypass activation limits and slot
  accounting; and `isConnectedToNetwork` as written is false
  for any positive outbound maximum.
- F4. Resource balances are window-normalized, so single fees
  move the balance by cost/32 while imported remote balance
  counts raw; warn/drop boundaries are inclusive at 5000 and
  25000, and unlimited consumers bypass charge, warn, and
  disconnect.
- F5. Forwarding suppression is time-boxed and boundary-exact:
  HashRouter relay/process suppression lifts at exactly the
  interval, tx reduce-relay floods at or under the minimum
  peer count and queues hashes for unselected peers above it,
  invalid squelch durations unsquelch instead of clamping,
  and slot selection counts to 20/21 before squelching
  non-selected peers for 300-3600 seconds.

## Unproven

Live peer connections and TLS sessions, any node's configured
peer maxima, IP limits, feature flags, or reduce-relay settings,
actual resource balances and warn/drop events, gossip import
behaviour against real peers, relay topology and suppression
hit rates, squelch selection outcomes under load, and behaviour
during connect storms or clock skew are all **unproven** by
this pack. The harness proves the cited parsing, negotiation,
slot, charging, and suppression arithmetic in a synthetic model
only.
