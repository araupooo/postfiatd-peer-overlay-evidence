#!/usr/bin/env bash
# Fetch postfiatd at the pinned commit and verify HEAD + cited lines.
set -euo pipefail
PIN=0085a1ff885d6a446369cf73a4430f75af22be55
WORK="$(mktemp -d)"
echo "+ git init $WORK && cd $WORK"
git init -q "$WORK" && cd "$WORK"
echo "+ git remote add origin https://github.com/postfiatorg/postfiatd.git"
git remote add origin https://github.com/postfiatorg/postfiatd.git
echo "+ git fetch --depth 1 origin $PIN"
git fetch -q --depth 1 origin "$PIN"
echo "+ git checkout FETCH_HEAD"
git checkout -q FETCH_HEAD
echo "+ git rev-parse HEAD"
HEAD_SHA="$(git rev-parse HEAD)"
echo "$HEAD_SHA"
test "$HEAD_SHA" = "$PIN"
echo "PIN VERIFIED: HEAD == $PIN"
echo "+ grep -n supportedProtocolList src/xrpld/overlay/detail/ProtocolVersion.cpp"
grep -n "supportedProtocolList" src/xrpld/overlay/detail/ProtocolVersion.cpp
echo "+ grep -n verifyHandshake src/xrpld/overlay/detail/Handshake.cpp"
grep -n "verifyHandshake" src/xrpld/overlay/detail/Handshake.cpp
echo "+ grep -n makeSharedValue src/xrpld/overlay/detail/Handshake.cpp"
grep -n "makeSharedValue" src/xrpld/overlay/detail/Handshake.cpp
echo "+ grep -n can_activate src/xrpld/peerfinder/detail/Counts.h"
grep -n "can_activate" src/xrpld/peerfinder/detail/Counts.h
echo "+ grep -n calcOutPeers src/xrpld/peerfinder/detail/PeerfinderConfig.cpp"
grep -n "calcOutPeers" src/xrpld/peerfinder/detail/PeerfinderConfig.cpp
echo "+ grep -n feeInvalidSignature src/libxrpl/resource/Fees.cpp"
grep -n "feeInvalidSignature" src/libxrpl/resource/Fees.cpp
echo "+ grep -n dropThreshold include/xrpl/resource/detail/Tuning.h"
grep -n "dropThreshold" include/xrpl/resource/detail/Tuning.h
echo "+ grep -n shouldRelay src/xrpld/app/misc/HashRouter.cpp"
grep -n "shouldRelay" src/xrpld/app/misc/HashRouter.cpp
echo "+ grep -n MIN_UNSQUELCH_EXPIRE src/xrpld/overlay/ReduceRelayCommon.h"
grep -n "MIN_UNSQUELCH_EXPIRE" src/xrpld/overlay/ReduceRelayCommon.h
echo "+ grep -n addSquelch src/xrpld/overlay/Squelch.h"
grep -n "addSquelch" src/xrpld/overlay/Squelch.h
echo "UPSTREAM PIN CHECK PASS"
