#!/bin/bash
pkill -f nfqws2-strategy 2>/dev/null
sleep 2
export N2S_DATA=/mnt/data/n2s-lab/src/test-data
export N2S_LISTEN=:18093
export N2S_VERSION=test
export N2S_REPO=Omn1z/nfqws2-keenetic-strategy-selector
/mnt/data/n2s-lab/src/target/release/nfqws2-strategy serve -l :18093 > /tmp/panel.log 2>&1 &
sleep 3
curl -s localhost:18093/api/changelog | python3 -c "import sys,json; d=json.load(sys.stdin); print(\source:\, d.get(\source\)); print(\entries:\, len(d.get(\entries\,[]))); print(\version:\, d.get(\version\))"
