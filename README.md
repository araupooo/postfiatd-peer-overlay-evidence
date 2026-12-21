# Postfiatd peer overlay and routing evidence pack

Peer handshake and shared value, protocol-version negotiation,
peerfinder slot accounting, resource charges and disposition, and
forwarding suppression (HashRouter, squelch, reduce-relay) at a
pinned commit.
Evidence: `evidence/2026-12-22-peer-overlay/` (REPORT.md,
INDEX.md, harness/model.py, scripts/verify-upstream-pin.sh,
unedited logs, MANIFEST.sha256, clean-clone transcript). CI:
harness, upstream pin, manifest, tamper detection, clean clone;
separate tamper-abort expected-failure workflow.
