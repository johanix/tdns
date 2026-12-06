#!/bin/sh
# ncli.sh [legacy] CONFIG ARGS...: run tdns-cli (or, with "legacy" first,
# tdns-cli-legacy) from the build under test with the rig's CLI config
# $RIG/ncli/CONFIG.yaml (or $RIG/CONFIG.yaml when CONFIG has a slash, as in
# home/x: the ordinary user's own files), then print "RC=<exit status>".
#
# Arguments are plain words: the suites call this through su and ssh, and
# nothing here needs quoting.
RIG=/var/tmp/cli-access
tool=tdns-cli
[ "$1" = legacy ] && { tool=tdns-cli-legacy; shift; }
case $1 in */*) cfg=$RIG/$1.yaml ;; *) cfg=$RIG/ncli/$1.yaml ;; esac
shift
cd "$RIG" || exit 1
"$RIG/bin/$tool" --config "$cfg" "$@" 2>&1 < /dev/null
echo "RC=$?"
