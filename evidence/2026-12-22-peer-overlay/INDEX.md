# Index — 2026-12-22 peer overlay and routing

Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
Every claim in REPORT.md maps to a pinned citation or a harness case
(`harness/model.py`, output in `logs/harness.json` / `logs/harness.log`).
Handshake.cpp = `src/xrpld/overlay/detail/Handshake.cpp`;
Handshake.h = `src/xrpld/overlay/detail/Handshake.h`;
ProtocolVersion.cpp = `src/xrpld/overlay/detail/ProtocolVersion.cpp`;
Counts.h = `src/xrpld/peerfinder/detail/Counts.h`;
PeerfinderConfig.cpp = `src/xrpld/peerfinder/detail/PeerfinderConfig.cpp`;
PeerTuning.h = `src/xrpld/peerfinder/detail/Tuning.h`;
Logic.h = `include/xrpl/resource/detail/Logic.h`;
HashRouter.h = `src/xrpld/app/misc/HashRouter.h`;
HashRouter.cpp = `src/xrpld/app/misc/HashRouter.cpp`;
Slot.h = `src/xrpld/overlay/Slot.h`;
OverlayImpl.cpp = `src/xrpld/overlay/detail/OverlayImpl.cpp`.

| Claim | Source / case | Label |
|---|---|---|
| shared value XOR, short/identical rejected (F1) | Handshake.cpp:124-176; Handshake.h:53-62; shared_value_* | verified |
| buildHandshake conditional headers (F1) | Handshake.cpp:178-225; build_headers_* | verified |
| verifyHandshake throw order, 20s clock (F1) | Handshake.cpp:227-363; verify_* | verified |
| feature echo config+peer, lz4 token (F1) | Handshake.h:141-152; Handshake.cpp:38-117; features_*, feature_* | verified |
| HTTP upgrade request/response (F1) | Handshake.cpp:365-424 | documented-only |
| supported XRPL/2.1, XRPL/2.2 (F2) | ProtocolVersion.cpp:40-73; supported_* | verified |
| strict parse, silent exclusion, dedup/sort (F2) | ProtocolVersion.cpp:81-126; parse_* | verified |
| negotiate largest common, fail closed (F2) | ProtocolVersion.cpp:128-186; negotiate_*, is_supported_* | verified |
| slot states and properties (F3) | src/xrpld/peerfinder/Slot.h:36-84 | documented-only |
| peerfinder tuning constants (F3) | PeerTuning.h:36-140; pf_* | verified |
| outbound split, floor, explicit maxima (F3) | PeerfinderConfig.cpp:26-130; calc_out_*, peer_config_* | verified |
| per-IP limit growth and clamp (F3) | PeerfinderConfig.cpp:45-63; ip_limit_* | verified |
| activation bypass, fixed/reserved accounting (F3) | Counts.h:33-210,255-320; can_activate_*, counts_*, attempts_needed, slots_free | verified |
| isConnectedToNetwork negative (F3) | Counts.h:212-224; is_connected_* | verified |
| resource thresholds and kinds (F4) | include/xrpl/resource/detail/Tuning.h:28-51; Kind.h:26-34; resource_thresholds | verified |
| fee schedule (F4) | src/libxrpl/resource/Fees.cpp:26-44; fees_* | verified |
| window-normalized balance, decay (F4) | include/xrpl/basics/DecayingSample.h:32-101; Entry.h:51-95; charge_*, decay_* | verified |
| disposition, warn/disconnect, unlimited (F4) | Logic.h:387-400,484-532; Consumer.cpp:95-140; disposition_*, warn_* | verified |
| gossip minimum and import expiry (F4) | Logic.h:255-385; gossip_minimum | verified rule; import documented-only |
| HashRouter suppression boundaries (F5) | HashRouter.h:33-200; HashRouter.cpp:43-134; hr_* | verified |
| HashRouter setup validation (F5) | HashRouter.cpp:136-169; hr_setup_* | verified |
| proposal/validation relay skip set (F5) | OverlayImpl.cpp:1207-1255 | documented-only |
| tx reduce-relay target arithmetic (F5) | OverlayImpl.cpp:1268-1360; Config.h:265-288; tx_relay_* | verified arithmetic; selection documented-only |
| squelch duration accept/remove, expiry (F5) | src/xrpld/overlay/Squelch.h:70-125; squelch_*, expire_squelch | verified |
| slot counting thresholds, duration bounds (F5) | Slot.h:49-440; ReduceRelayCommon.h:39-64; slot_counting_*, squelch_duration_bounds_* | verified thresholds; round documented-only |
| constants digest | harness/model.py; constants_canonical_sha256_full | verified |
