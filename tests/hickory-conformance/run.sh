#!/usr/bin/env bash
# Run Hickory DNS's conformance tests against tdns-imr. See README.md.
#
#   HICKORY=/path/to/hickory-dns ./run.sh [test filters...] [-- libtest args...]
#
# With no filters it runs every resolver and forwarder test. A filter is a
# substring of a test's path, e.g. resolver::dnssec::rfc4035. Everything
# after "--" goes to the test binary (--test-threads 2, --nocapture, ...).
#
# TDNS_REPO is the tdns repository dns-test builds tdns-imr from (default:
# this one). dns-test clones it, so only COMMITTED changes are tested.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
: "${HICKORY:?set HICKORY to a hickory-dns checkout}"
tdns_repo=${TDNS_REPO:-$(cd "$here/../.." && pwd)}

command -v docker >/dev/null || { echo "docker is not installed"; exit 1; }
docker info >/dev/null 2>&1 || { echo "docker is not running"; exit 1; }

pin=$(tr -d '[:space:]' < "$here/HICKORY_COMMIT")
have=$(git -C "$HICKORY" rev-parse HEAD)
[ "$have" = "$pin" ] ||
	{ echo "hickory-dns is at ${have:0:12}, want ${pin:0:12}: git -C $HICKORY checkout $pin"; exit 1; }

# Apply the tdns-imr support to dns-test once.
if git -C "$HICKORY" apply --reverse --check "$here/dns-test-tdns-imr.patch" 2>/dev/null; then
	:
elif git -C "$HICKORY" apply --check "$here/dns-test-tdns-imr.patch"; then
	git -C "$HICKORY" apply "$here/dns-test-tdns-imr.patch"
	echo "applied dns-test-tdns-imr.patch to $HICKORY"
else
	echo "dns-test-tdns-imr.patch neither applies nor is applied in $HICKORY"; exit 1
fi

if ! git -C "$tdns_repo" diff --quiet HEAD -- 2>/dev/null; then
	echo "note: $tdns_repo has uncommitted changes; dns-test builds the last commit"
fi
echo "tdns-imr from $tdns_repo at $(git -C "$tdns_repo" rev-parse --short HEAD)"

filters=() rest=()
while [ $# -gt 0 ]; do
	case "$1" in
	--) shift; rest=("$@"); break ;;
	*) filters+=("$1"); shift ;;
	esac
done
[ ${#filters[@]} -gt 0 ] || filters=(resolver:: forwarder::)

# The name servers are NSD (DNS_TEST_PEER=unbound), as in Hickory's own runs.
# --include-ignored: #[ignore] marks what Hickory itself fails; Unbound and
# BIND run those too.
cd "$HICKORY/conformance"
DNS_TEST_SUBJECT="tdns $tdns_repo" DNS_TEST_PEER=unbound \
	cargo test -p conformance-tests --lib -- --include-ignored "${filters[@]}" ${rest[@]+"${rest[@]}"}
