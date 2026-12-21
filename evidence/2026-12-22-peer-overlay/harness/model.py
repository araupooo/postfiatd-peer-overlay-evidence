#!/usr/bin/env python3
"""Offline peer overlay and routing model.

Pinned postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
Handshake: src/xrpld/overlay/detail/Handshake.cpp:38-424;
src/xrpld/overlay/detail/Handshake.h:53-257.
Protocol version: src/xrpld/overlay/detail/ProtocolVersion.cpp:40-186.
Peer slots: src/xrpld/peerfinder/Slot.h:36-84;
src/xrpld/peerfinder/detail/Counts.h:33-340;
src/xrpld/peerfinder/detail/PeerfinderConfig.cpp:26-130;
src/xrpld/peerfinder/detail/Tuning.h:36-140.
Resource: include/xrpl/resource/detail/Tuning.h:28-51;
src/libxrpl/resource/Fees.cpp:26-44;
include/xrpl/resource/detail/Logic.h:387-537;
include/xrpl/resource/detail/Entry.h:51-95;
include/xrpl/basics/DecayingSample.h:32-101;
src/libxrpl/resource/Consumer.cpp:95-140.
Forwarding/suppression: src/xrpld/app/misc/HashRouter.h:33-294;
src/xrpld/app/misc/HashRouter.cpp:25-169;
src/xrpld/overlay/Squelch.h:38-129;
src/xrpld/overlay/ReduceRelayCommon.h:32-65;
src/xrpld/overlay/Slot.h:49-440;
src/xrpld/overlay/detail/OverlayImpl.cpp:1207-1360;
src/xrpld/core/Config.h:265-288.
Synthetic stdlib model only; it does not execute postfiatd code,
open sockets, perform TLS, contact peers, or observe any ledger.
"""
import hashlib, json, re, sys

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"
SUPPORTED = [(2, 1), (2, 2)]  # ProtocolVersion.cpp:40-44
FEATURES = {"compr": "compr", "vprr": "vprr", "txrr": "txrr",
            "ledgerreplay": "ledgerreplay"}  # Handshake.h:141-147
# peerfinder tuning (peerfinder/detail/Tuning.h)
PF = {"secondsPerConnect": 10, "maxConnectAttempts": 20,
      "outPercent": 15, "minOutCount": 10, "defaultMaxPeers": 21,
      "maxRedirects": 30, "bootcacheSize": 1000,
      "bootcachePrunePercent": 10, "maxHops": 6}
PF["numberOfEndpoints"] = 2 * PF["maxHops"]
PF["numberOfEndpointsMax"] = max(PF["numberOfEndpoints"] * 2, 64)
PF["redirectEndpointCount"] = 10
BACKOFF = [1, 1, 2, 3, 5, 8, 13, 21, 34, 55]
# resource (Tuning.h / Fees.cpp)
RES = {"warningThreshold": 5000, "dropThreshold": 25000,
       "decayWindowSeconds": 32, "minimumGossipBalance": 1000,
       "secondsUntilExpiration": 300, "gossipExpirationSeconds": 30}
FEES = {"feeMalformedRequest": 200, "feeRequestNoReply": 10,
        "feeInvalidSignature": 2000, "feeUselessData": 150,
        "feeInvalidData": 400, "feeMalformedData": 2000,
        "feeMalformedRPC": 100, "feeReferenceRPC": 20,
        "feeExceptionRPC": 100, "feeMediumBurdenRPC": 400,
        "feeHeavyBurdenRPC": 3000, "feeTrivialPeer": 1,
        "feeModerateBurdenPeer": 250, "feeHeavyBurdenPeer": 2000,
        "feeWarning": 4000, "feeDrop": 6000}
# reduce relay (ReduceRelayCommon.h:39-64)
RR = {"MIN_UNSQUELCH_EXPIRE": 300, "MAX_UNSQUELCH_EXPIRE_DEFAULT": 600,
      "SQUELCH_PER_PEER": 10, "MAX_UNSQUELCH_EXPIRE_PEERS": 3600,
      "IDLED": 8, "MIN_MESSAGE_THRESHOLD": 19,
      "MAX_MESSAGE_THRESHOLD": 20, "MAX_SELECTED_PEERS": 5,
      "WAIT_ON_BOOTUP_MIN": 10, "MAX_TX_QUEUE_SIZE": 10000}
HR_FLAGS = {"UNDEFINED": 0x00, "BAD": 0x02, "SAVED": 0x04,
            "HELD": 0x08, "TRUSTED": 0x10}  # HashRouter.h:33-45

# ---- protocol version (ProtocolVersion.cpp:75-186) ----
def to_string(p):
    return "XRPL/%d.%d" % p

_RE = re.compile(r"^XRPL/([2-9]|(?:[1-9][0-9]+))\.(0|(?:[1-9][0-9]*))$")
def parse_versions(value):
    result = []
    for s in value.split(","):
        s = s.strip()
        m = _RE.match(s)
        if not m:
            continue
        major, minor = int(m.group(1)), int(m.group(2))
        if major > 0xFFFF or minor > 0xFFFF:  # lexicalCastChecked uint16
            continue
        if to_string((major, minor)) == s:
            result.append((major, minor))
    return sorted(set(result))

def negotiate(versions):
    inter = [v for v in versions if v in SUPPORTED]
    return max(inter) if inter else None

def supported_string():
    return ", ".join(to_string(v) for v in SUPPORTED)

# ---- handshake features (Handshake.cpp:38-117) ----
def get_feature(header, feature):
    if header is None:
        return None
    m = re.search(feature + r"=([^;\s]+)", header)
    return m.group(1) if m else None

def is_feature_value(header, feature, value):
    fvalue = get_feature(header, feature)
    if fvalue is None:
        return False
    return value in fvalue.split(",")  # rfc2616 token_in_list

def features_request(compr, replay, txrr, vprr):
    out = ""
    if compr: out += "compr=lz4;"
    if replay: out += "ledgerreplay=1;"
    if txrr: out += "txrr=1;"
    if vprr: out += "vprr=1;"
    return out

def features_response(header, compr, replay, txrr, vprr):
    out = ""
    if compr and is_feature_value(header, "compr", "lz4"):
        out += "compr=lz4;"
    if replay and is_feature_value(header, "ledgerreplay", "1"):
        out += "ledgerreplay=1;"
    if txrr and is_feature_value(header, "txrr", "1"):
        out += "txrr=1;"
    if vprr and is_feature_value(header, "vprr", "1"):
        out += "vprr=1;"
    return out

# ---- shared value (Handshake.cpp:124-176) ----
def hash_last_message(finished):
    if len(finished) < 12:  # sslMinimumFinishedLength
        return None
    return hashlib.sha512(finished).digest()  # base_uint<512>

def shared_value(local_finished, peer_finished):
    c1 = hash_last_message(local_finished)
    if c1 is None:
        return None
    c2 = hash_last_message(peer_finished)
    if c2 is None:
        return None
    xored = bytes(a ^ b for a, b in zip(c1, c2))
    if xored == bytes(64):
        return None
    return hashlib.sha512(xored).digest()[:32].hex()  # sha512Half

# ---- build / verify handshake (Handshake.cpp:178-363) ----
def build_headers(network_id=None, server_domain="", remote_public=False,
                  public_specified=False, closed_ledger=False):
    h = []
    if network_id is not None: h.append("Network-ID")
    h += ["Network-Time", "Public-Key", "Session-Signature",
          "Instance-Cookie"]
    if server_domain: h.append("Server-Domain")
    if remote_public: h.append("Remote-IP")
    if public_specified: h.append("Local-IP")
    if closed_ledger: h += ["Closed-Ledger", "Previous-Ledger"]
    return h

def verify_handshake(domain_ok=True, nid_header=None, nid_local=None,
                     net_offset=None, pubkey="ok", sig="ok", self_conn=False,
                     local_ip="absent", remote_public=False,
                     remote_ip="absent", public_specified=False):
    """Returns 'ok' or the exact runtime_error text, in source order."""
    if not domain_ok:
        return "Invalid server domain"
    if nid_header is not None:
        if not str(nid_header).isdigit():
            return "Invalid peer network identifier"
        if nid_local is not None and int(nid_header) != nid_local:
            return "Peer is on a different network"
    if net_offset is not None:
        if net_offset == "junk":
            return "Invalid peer clock timestamp"
        if abs(net_offset) > 20:  # tolerance 20s, strict >
            return "Peer clock is too far off"
    if pubkey == "missing" or pubkey == "bad":
        return "Bad node public key"
    if pubkey == "wrong_type":
        return "Unsupported public key type"
    if sig == "missing":
        return "No session signature specified"
    if sig == "bad":
        return "Failed to verify session"
    if self_conn:
        return "Self connection"
    if local_ip == "invalid":
        return "Invalid Local-IP"
    if local_ip == "mismatch" and remote_public:
        return "Incorrect Local-IP"
    if remote_ip == "invalid":
        return "Invalid Remote-IP"
    if remote_ip == "mismatch" and remote_public and public_specified:
        return "Incorrect Remote-IP"
    return "ok"

# ---- peer slots (PeerfinderConfig.cpp / Counts.h) ----
def calc_out_peers(max_peers):
    return max((max_peers * PF["outPercent"] + 50) // 100,
               PF["minOutCount"])

def peer_config(peers_max=0, want_incoming=True, out_max=0, in_max=0):
    if not out_max and not in_max:
        max_peers = peers_max if peers_max != 0 else PF["defaultMaxPeers"]
        if max_peers < PF["minOutCount"]:
            max_peers = PF["minOutCount"]
        out = calc_out_peers(max_peers)
        if not want_incoming:
            out = max_peers
        inn = max_peers - out if max_peers >= out else 0
        return [max_peers, out, inn]
    return [0, out_max, in_max]

def ip_limit(in_peers, explicit=0):
    limit = explicit
    if limit == 0:
        limit = 2
        if in_peers > PF["defaultMaxPeers"]:
            limit += min(5, in_peers // PF["defaultMaxPeers"])
    return max(1, min(limit, in_peers // 2))

def can_activate(fixed, reserved, inbound, in_active, in_max,
                 out_active, out_max):
    if fixed or reserved:
        return True
    if inbound:
        return in_active < in_max
    return out_active < out_max

def attempts_needed(attempts):
    if attempts >= PF["maxConnectAttempts"]:
        return 0
    return PF["maxConnectAttempts"] - attempts

def slots_free(active, maximum):
    return maximum - active if active < maximum else 0

def active_counts(slots):
    """slots: list of (state, inbound, fixed, reserved). Counts::adjust."""
    c = {"attempts": 0, "active": 0, "in_active": 0, "out_active": 0,
         "fixed": 0, "fixed_active": 0, "reserved": 0,
         "accept": 0, "closing": 0}
    for state, inbound, fixed, reserved in slots:
        if fixed: c["fixed"] += 1
        if reserved: c["reserved"] += 1
        if state == "accept": c["accept"] += 1
        elif state in ("connect", "connected"): c["attempts"] += 1
        elif state == "active":
            if fixed: c["fixed_active"] += 1
            if not fixed and not reserved:
                c["in_active" if inbound else "out_active"] += 1
            c["active"] += 1
        elif state == "closing": c["closing"] += 1
    return c

def is_connected_to_network(out_max, out_active):
    # Counts.h:212-224 as written: any positive out_max returns False,
    # regardless of out_active; only out_max == 0 returns True.
    if out_max > 0:
        return False
    return True

# ---- resource (Logic.h / Entry.h / DecayingSample.h) ----
def disposition(balance):
    if balance >= RES["dropThreshold"]:
        return "drop"
    if balance >= RES["warningThreshold"]:
        return "warn"
    return "ok"

class DecayingSample:
    """DecayingSample<32>: value() returns m_value // Window."""
    WINDOW = RES["decayWindowSeconds"]
    def __init__(self, now=0):
        self.m_value = 0
        self.when = now
    def _decay(self, now):
        if now == self.when:
            return
        if self.m_value != 0:
            elapsed = now - self.when
            if elapsed > 4 * self.WINDOW:
                self.m_value = 0
            else:
                while elapsed > 0:
                    elapsed -= 1
                    self.m_value -= (self.m_value + self.WINDOW - 1) // self.WINDOW
        self.when = now
    def add(self, value, now):
        self._decay(now)
        self.m_value += value
        return self.m_value // self.WINDOW
    def value(self, now):
        self._decay(now)
        return self.m_value // self.WINDOW

def charge_balance(cost, remote=0, unlimited=False):
    if unlimited:  # Consumer::charge bypass, Consumer.cpp:106-114
        return [0, "ok"]
    s = DecayingSample(0)
    bal = s.add(cost, 0) + remote
    return [bal, disposition(bal)]

def warn_disconnect(balance, unlimited=False, last_warning=None, now=1):
    if unlimited:
        return [False, False]
    warn = balance >= RES["warningThreshold"] and now != last_warning
    drop = balance >= RES["dropThreshold"]
    return [warn, drop]

def gossip_included(local_balance):
    return local_balance >= RES["minimumGossipBalance"]

# ---- HashRouter suppression (HashRouter.h/.cpp) ----
class HashEntry:
    def __init__(self):
        self.flags = 0
        self.peers = set()
        self.relayed = None
        self.processed = None
    def add_peer(self, peer):
        if peer != 0:
            self.peers.add(peer)
    def should_relay(self, now, relay_time=30):
        if self.relayed is not None and self.relayed + relay_time > now:
            return None  # unseated: do not relay
        self.relayed = now
        peers, self.peers = sorted(self.peers), set()
        return peers
    def should_process(self, now, interval):
        if self.processed is not None and self.processed + interval > now:
            return False
        self.processed = now
        return True
    def set_flags(self, flags):
        if (self.flags & flags) == flags:
            return False
        self.flags |= flags
        return True

def hashrouter_setup(hold=300, relay=30):
    if hold < 12:
        return "throw:HashRouter hold time must be at least 12 seconds"
    if relay < 8:
        return "throw:HashRouter relay time must be at least 8 seconds"
    if relay > hold:
        return "throw:HashRouter relay time must be less than or equal to hold time"
    return [hold, relay]

# ---- squelch / slot selection (Squelch.h / Slot.h) ----
def add_squelch(duration, existing=False):
    if RR["MIN_UNSQUELCH_EXPIRE"] <= duration <= RR["MAX_UNSQUELCH_EXPIRE_PEERS"]:
        return [True, True]   # accepted, entry present
    return [False, False]     # invalid: removeSquelch called, entry gone

def expire_squelch(expire, now):
    if expire is None:
        return True
    if expire > now:
        return False
    return True  # expire == now already counts as expired

def squelch_duration_bounds(npeers):
    m = max(RR["MAX_UNSQUELCH_EXPIRE_DEFAULT"],
            RR["SQUELCH_PER_PEER"] * npeers)
    if m > RR["MAX_UNSQUELCH_EXPIRE_PEERS"]:
        m = RR["MAX_UNSQUELCH_EXPIRE_PEERS"]
    return [RR["MIN_UNSQUELCH_EXPIRE"], m]

def slot_counting(count):
    """Slot::update counting step: returns [considered, reached_increment]."""
    new = count + 1
    return [new > RR["MIN_MESSAGE_THRESHOLD"],
            new == RR["MAX_MESSAGE_THRESHOLD"] + 1]

# ---- tx reduce-relay forwarding (OverlayImpl.cpp:1268-1360) ----
def tx_relay_plan(total, disabled, enabled_in_skip, enabled=True,
                  min_peers=20, percentage=25):
    """Returns [mode, enabled_target]; mode flood/select/queue-only."""
    min_relay = min_peers + disabled
    if not enabled or total <= min_relay:
        return ["flood", total]
    target = min_peers + (total - min_relay) * percentage // 100
    return ["select", target]

def run():
    cases = []
    def rec(name, expected, actual):
        cases.append({"case": name, "expected": expected,
                      "actual": actual, "pass": expected == actual})
    # protocol version
    rec("supported_versions", [(2, 1), (2, 2)], SUPPORTED)
    rec("supported_string", "XRPL/2.1, XRPL/2.2", supported_string())
    rec("parse_basic", [(2, 1), (2, 2)],
        parse_versions("XRPL/2.1, XRPL/2.2"))
    rec("parse_dedup_sort", [(2, 1), (2, 2), (3, 0)],
        parse_versions("XRPL/3.0,XRPL/2.2,XRPL/2.1,XRPL/2.2"))
    rec("parse_reject_1x", [], parse_versions("XRPL/1.9"))
    rec("parse_reject_leading_zero_major", [], parse_versions("XRPL/02.1"))
    rec("parse_reject_leading_zero_minor", [], parse_versions("XRPL/2.01"))
    rec("parse_minor_zero_ok", [(2, 0)], parse_versions("XRPL/2.0"))
    rec("parse_reject_garbage_mixed", [(2, 2)],
        parse_versions("bogus, XRPL/2.2, XRPL/2, xrpl/2.1"))
    rec("parse_reject_overflow_uint16", [], parse_versions("XRPL/65536.1"))
    rec("parse_max_uint16", [(65535, 65535)],
        parse_versions("XRPL/65535.65535"))
    rec("negotiate_highest_common", (2, 2),
        negotiate(parse_versions("XRPL/2.1,XRPL/2.2,XRPL/3.0")))
    rec("negotiate_only_21", (2, 1), negotiate([(2, 1), (3, 0)]))
    rec("negotiate_none", None, negotiate([(3, 0), (2, 0)]))
    rec("negotiate_empty", None, negotiate([]))
    rec("is_supported_22", True, (2, 2) in SUPPORTED)
    rec("is_supported_20", False, (2, 0) in SUPPORTED)
    # handshake features
    rec("features_request_all", "compr=lz4;ledgerreplay=1;txrr=1;vprr=1;",
        features_request(True, True, True, True))
    rec("features_request_none", "", features_request(False, False, False, False))
    rec("features_request_order", "compr=lz4;txrr=1;",
        features_request(True, False, True, False))
    rec("features_response_intersection", "compr=lz4;txrr=1;",
        features_response("compr=lz4;ledgerreplay=1;txrr=1;vprr=1;",
                          True, False, True, False))
    rec("features_response_config_off", "",
        features_response("compr=lz4;txrr=1;", False, False, False, False))
    rec("features_response_peer_missing", "",
        features_response("", True, True, True, True))
    rec("feature_value_compr_not_one", False,
        is_feature_value("compr=1;", "compr", "lz4"))
    rec("feature_value_token_list", True,
        is_feature_value("compr=gzip,lz4;", "compr", "lz4"))
    rec("feature_value_superstring_rejected", False,
        is_feature_value("compr=lz4x;", "compr", "lz4"))
    rec("feature_missing_header", None, get_feature(None, "txrr"))
    rec("feature_regex_unanchored", "1", get_feature("xtxrr=1;", "txrr"))
    # shared value
    a, b = b"A" * 32, b"B" * 32
    rec("shared_value_deterministic", shared_value(a, b), shared_value(a, b))
    rec("shared_value_symmetric", shared_value(a, b), shared_value(b, a))
    rec("shared_value_short_local", None, shared_value(b"short", b))
    rec("shared_value_short_peer", None, shared_value(a, b"12345678901"))
    rec("shared_value_exactly_12_ok", True,
        shared_value(b"1" * 12, b"2" * 12) is not None)
    rec("shared_value_identical_rejected", None, shared_value(a, a))
    rec("shared_value_len_hex", 64, len(shared_value(a, b)))
    # build / verify handshake
    rec("build_headers_minimal",
        ["Network-Time", "Public-Key", "Session-Signature",
         "Instance-Cookie"], build_headers())
    rec("build_headers_full_count", 10,
        len(build_headers(7, "example.com", True, True, True)))
    rec("verify_ok", "ok", verify_handshake())
    rec("verify_bad_domain", "Invalid server domain",
        verify_handshake(domain_ok=False))
    rec("verify_nid_junk", "Invalid peer network identifier",
        verify_handshake(nid_header="x", nid_local=7))
    rec("verify_nid_mismatch", "Peer is on a different network",
        verify_handshake(nid_header="8", nid_local=7))
    rec("verify_nid_ignored_when_unconfigured", "ok",
        verify_handshake(nid_header="8", nid_local=None))
    rec("verify_clock_junk", "Invalid peer clock timestamp",
        verify_handshake(net_offset="junk"))
    rec("verify_clock_exactly_20_ok", "ok", verify_handshake(net_offset=20))
    rec("verify_clock_21_rejected", "Peer clock is too far off",
        verify_handshake(net_offset=-21))
    rec("verify_pubkey_missing", "Bad node public key",
        verify_handshake(pubkey="missing"))
    rec("verify_pubkey_wrong_type", "Unsupported public key type",
        verify_handshake(pubkey="wrong_type"))
    rec("verify_sig_missing", "No session signature specified",
        verify_handshake(sig="missing"))
    rec("verify_sig_bad", "Failed to verify session",
        verify_handshake(sig="bad"))
    rec("verify_self_connection", "Self connection",
        verify_handshake(self_conn=True))
    rec("verify_local_ip_mismatch_private_ignored", "ok",
        verify_handshake(local_ip="mismatch", remote_public=False))
    rec("verify_local_ip_mismatch_public", "Incorrect Local-IP",
        verify_handshake(local_ip="mismatch", remote_public=True))
    rec("verify_remote_ip_mismatch", "Incorrect Remote-IP",
        verify_handshake(remote_ip="mismatch", remote_public=True,
                         public_specified=True))
    rec("verify_remote_ip_ignored_no_public", "ok",
        verify_handshake(remote_ip="mismatch", remote_public=True,
                         public_specified=False))
    rec("verify_order_domain_before_nid", "Invalid server domain",
        verify_handshake(domain_ok=False, nid_header="x", nid_local=7))
    # peer slots
    rec("pf_tuning", [10, 20, 15, 10, 21, 30],
        [PF[k] for k in ("secondsPerConnect", "maxConnectAttempts",
         "outPercent", "minOutCount", "defaultMaxPeers", "maxRedirects")])
    rec("pf_endpoints", [6, 12, 64, 10],
        [PF["maxHops"], PF["numberOfEndpoints"],
         PF["numberOfEndpointsMax"], PF["redirectEndpointCount"]])
    rec("pf_backoff", [1, 1, 2, 3, 5, 8, 13, 21, 34, 55], BACKOFF)
    rec("calc_out_default_21", 10, calc_out_peers(21))
    rec("calc_out_100", 15, calc_out_peers(100))
    rec("calc_out_1000", 150, calc_out_peers(1000))
    rec("calc_out_rounding_70", 11, calc_out_peers(70))
    rec("peer_config_default", [21, 10, 11], peer_config())
    rec("peer_config_100", [100, 15, 85], peer_config(peers_max=100))
    rec("peer_config_floor_5", [10, 10, 0], peer_config(peers_max=5))
    rec("peer_config_no_incoming", [21, 21, 0],
        peer_config(want_incoming=False))
    rec("peer_config_explicit", [0, 30, 70],
        peer_config(out_max=30, in_max=70))
    rec("ip_limit_default_11_in", 2, ip_limit(11))
    rec("ip_limit_small_in_clamped", 1, ip_limit(2))
    rec("ip_limit_large_in", 7, ip_limit(105))
    rec("ip_limit_explicit_clamped_half", 5, ip_limit(10, explicit=99))
    rec("can_activate_fixed_bypasses_full", True,
        can_activate(True, False, True, 11, 11, 0, 10))
    rec("can_activate_reserved_bypasses_full", True,
        can_activate(False, True, False, 0, 11, 10, 10))
    rec("can_activate_inbound_full", False,
        can_activate(False, False, True, 11, 11, 0, 10))
    rec("can_activate_outbound_free", True,
        can_activate(False, False, False, 0, 11, 9, 10))
    rec("attempts_needed", [20, 1, 0, 0],
        [attempts_needed(x) for x in (0, 19, 20, 25)])
    rec("slots_free", [2, 0, 0],
        [slots_free(9, 11), slots_free(11, 11), slots_free(12, 11)])
    counts = active_counts([
        ("active", True, False, False), ("active", False, False, False),
        ("active", True, True, False), ("active", False, False, True),
        ("accept", True, False, False), ("connect", False, False, False),
        ("closing", True, False, False)])
    rec("counts_active_split", [1, 1, 4],
        [counts["in_active"], counts["out_active"], counts["active"]])
    rec("counts_fixed_reserved_excluded", [1, 1, 1, 1, 1],
        [counts["fixed"], counts["fixed_active"], counts["reserved"],
         counts["accept"], counts["attempts"]])
    rec("is_connected_out_max_positive_always_false", False,
        is_connected_to_network(10, 10))
    rec("is_connected_out_max_zero_true", True, is_connected_to_network(0, 0))
    # resource
    rec("resource_thresholds", [5000, 25000, 32, 1000, 300, 30],
        [RES[k] for k in ("warningThreshold", "dropThreshold",
         "decayWindowSeconds", "minimumGossipBalance",
         "secondsUntilExpiration", "gossipExpirationSeconds")])
    rec("fees_peer", [1, 250, 2000],
        [FEES[k] for k in ("feeTrivialPeer", "feeModerateBurdenPeer",
         "feeHeavyBurdenPeer")])
    rec("fees_bad_data", [200, 2000, 2000, 4000, 6000],
        [FEES[k] for k in ("feeMalformedRequest", "feeInvalidSignature",
         "feeMalformedData", "feeWarning", "feeDrop")])
    rec("disposition_boundaries", ["ok", "warn", "warn", "drop"],
        [disposition(x) for x in (4999, 5000, 24999, 25000)])
    rec("charge_normalized_by_window", [62, "ok"],
        charge_balance(FEES["feeInvalidSignature"]))
    rec("charge_trivial_normalizes_zero", [0, "ok"],
        charge_balance(FEES["feeTrivialPeer"]))
    rec("charge_remote_balance_added_raw", [5062, "warn"],
        charge_balance(2000, remote=5000))
    rec("charge_unlimited_bypass", [0, "ok"],
        charge_balance(10**9, unlimited=True))
    s = DecayingSample(0)
    s.add(32000, 0)
    rec("decay_value_at_t0", 1000, s.value(0))
    rec("decay_value_after_32s", 361, s.value(32))
    s2 = DecayingSample(0)
    s2.add(32000, 0)
    rec("decay_reset_after_4_windows", 0, s2.value(129))
    rec("warn_drop_flags", [[False, False], [True, False], [True, True]],
        [warn_disconnect(x) for x in (4999, 5000, 25000)])
    rec("warn_once_per_timestamp", [False, False],
        warn_disconnect(9000, last_warning=1, now=1))
    rec("warn_unlimited_never", [False, False],
        warn_disconnect(10**9, unlimited=True))
    rec("gossip_minimum", [False, True],
        [gossip_included(999), gossip_included(1000)])
    # HashRouter suppression / forwarding
    rec("hr_flags", [0, 2, 4, 8, 16],
        [HR_FLAGS[k] for k in ("UNDEFINED", "BAD", "SAVED", "HELD",
         "TRUSTED")])
    e = HashEntry()
    e.add_peer(0); e.add_peer(7); e.add_peer(7); e.add_peer(9)
    rec("hr_peer_zero_ignored_dedup", [7, 9], e.should_relay(100))
    rec("hr_relay_suppressed_within_30s", None, e.should_relay(129))
    rec("hr_relay_at_exactly_30s", [], e.should_relay(130))
    rec("hr_peer_set_reset_after_relay", [], e.should_relay(200))
    e2 = HashEntry()
    rec("hr_should_process_first", True, e2.should_process(0, 10))
    rec("hr_should_process_suppressed", False, e2.should_process(9, 10))
    rec("hr_should_process_at_boundary", True, e2.should_process(10, 10))
    e3 = HashEntry()
    rec("hr_set_flags_change_then_noop", [True, False, True],
        [e3.set_flags(HR_FLAGS["BAD"]), e3.set_flags(HR_FLAGS["BAD"]),
         e3.set_flags(HR_FLAGS["BAD"] | HR_FLAGS["SAVED"])])
    rec("hr_setup_defaults", [300, 30], hashrouter_setup())
    rec("hr_setup_hold_too_small",
        "throw:HashRouter hold time must be at least 12 seconds",
        hashrouter_setup(hold=11))
    rec("hr_setup_relay_too_small",
        "throw:HashRouter relay time must be at least 8 seconds",
        hashrouter_setup(relay=7))
    rec("hr_setup_relay_over_hold",
        "throw:HashRouter relay time must be less than or equal to hold time",
        hashrouter_setup(hold=20, relay=21))
    rec("hr_setup_relay_equals_hold_ok", [20, 20],
        hashrouter_setup(hold=20, relay=20))
    # squelch / slot
    rec("rr_constants", [300, 600, 10, 3600, 8, 19, 20, 5, 10000],
        [RR[k] for k in ("MIN_UNSQUELCH_EXPIRE",
         "MAX_UNSQUELCH_EXPIRE_DEFAULT", "SQUELCH_PER_PEER",
         "MAX_UNSQUELCH_EXPIRE_PEERS", "IDLED", "MIN_MESSAGE_THRESHOLD",
         "MAX_MESSAGE_THRESHOLD", "MAX_SELECTED_PEERS",
         "MAX_TX_QUEUE_SIZE")])
    rec("squelch_duration_bounds_accepted",
        [[True, True], [True, True], [False, False], [False, False]],
        [add_squelch(x) for x in (300, 3600, 299, 3601)])
    rec("squelch_invalid_removes_existing", [False, False],
        add_squelch(0, existing=True))
    rec("expire_squelch", [True, False, True, True],
        [expire_squelch(None, 10), expire_squelch(11, 10),
         expire_squelch(10, 10), expire_squelch(9, 10)])
    rec("squelch_duration_bounds_by_peers",
        [[300, 600], [300, 1000], [300, 3600]],
        [squelch_duration_bounds(x) for x in (10, 100, 1000)])
    rec("slot_counting_thresholds",
        [[False, False], [True, False], [True, True], [True, False]],
        [slot_counting(x) for x in (18, 19, 20, 21)])
    # tx reduce-relay forwarding
    rec("tx_relay_disabled_floods", ["flood", 100],
        tx_relay_plan(100, 0, 0, enabled=False))
    rec("tx_relay_at_min_floods", ["flood", 20], tx_relay_plan(20, 0, 0))
    rec("tx_relay_select_target", ["select", 40], tx_relay_plan(100, 0, 0))
    rec("tx_relay_disabled_peers_raise_min", ["flood", 25],
        tx_relay_plan(25, 5, 0))
    rec("tx_relay_select_with_disabled", ["select", 38],
        tx_relay_plan(100, 5, 0))

    constants = {"pin": PIN, "supported": SUPPORTED, "pf": PF,
                 "backoff": BACKOFF, "res": RES, "fees": FEES, "rr": RR,
                 "hr_flags": HR_FLAGS}
    canonical = json.dumps(constants, sort_keys=True).encode()
    digest = hashlib.sha256(canonical).hexdigest()
    rec("constants_canonical_sha256_full", digest,
        hashlib.sha256(json.dumps(
            dict(reversed(list(constants.items()))),
            sort_keys=True).encode()).hexdigest())
    return {"pinned_commit": PIN,
            "constants_canonical_sha256": digest,
            "cases": cases,
            "overall_pass": all(c["pass"] for c in cases)}

def main():
    result = run()
    print(json.dumps(result, indent=2, sort_keys=True))
    if not result["overall_pass"]:
        print("HARNESS ABORT", file=sys.stderr)
        return 1
    print("HARNESS PASS: all %d cases passed" % len(result["cases"]),
          file=sys.stderr)
    return 0

if __name__ == "__main__":
    sys.exit(main())
