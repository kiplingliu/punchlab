#!/bin/sh
# Template adapter: how PunchLab drives an app under test.
#
#   punchlab run -c examples/punchlab.toml --app ./adapters/template.sh
#
# PunchLab runs this once per side, inside that side's network namespace,
# with PUNCHLAB_* variables set (see README). An adapter typically:
#   1. starts the app/daemon, pointing it at $PUNCHLAB_STUN / $PUNCHLAB_SIGNAL
#      (or at a control server you run on the WAN),
#   2. waits up to $PUNCHLAB_TIMEOUT_MS for a connection to the other side,
#   3. prints one JSON line: {"connected":bool,"direct":bool,"time_ms":N}.
# Background processes are killed automatically when the trial ends.
#
# This template just delegates to the built-in reference peer.
set -eu
echo "adapter: role=$PUNCHLAB_ROLE nat=$PUNCHLAB_NAT local=$PUNCHLAB_LOCAL_IP" >&2
PUNCHLAB_STRATEGY=${PUNCHLAB_STRATEGY:-predict} exec punchlab peer
