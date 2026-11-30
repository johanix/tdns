#!/bin/sh
# simple-cli.sh: the simple suite's part on the CLI host, run there as root
# by suites/simple.sh through CLI_SSH. Plain words only.
#
#   seed      write the suite's CLI configs here, from the shipped pins and
#             the daemon address, and this host's tdns-auth config
#   start     start this host's own tdns-auth, under the daemon host's
#             config path (simple/auth/tdns-auth.yaml): loopback only, its
#             own certificate, no access file. B19: an entry that names the
#             daemon host's address must never reach this daemon's socket,
#             which has the same path as the daemon host's.
#   stop      stop it
#   lines     its log's line count, a mark for "since"
#   since N   its log lines after mark N
#   clean     stop it and remove simple/ and the suite's CLI configs
RIG=/var/tmp/cli-access
SRC=$RIG/src
SD=$RIG/simple
SA=$SD/auth/tdns-auth.yaml
LOG=$RIG/log
RIGUSER="${RIGUSER:-cliacc}"

pinof() { awk -v n="$1" '$1==n{print $2}' "$RIG/certs/pins.txt"; }
pids() { pgrep -f "[t]dns-auth --config $SA" 2>/dev/null; }

# client CERT: a CLI config's client: block, one of the rig's certificates,
# and the apiservers: line.
client() {
	printf 'client:\n   cert:          %s/certs/%s.crt\n   key:           %s/certs/%s.key\napiservers:\n' \
		"$RIG" "$1" "$RIG" "$1"
}
# entry NAME BASEURL PIN [ROLE [CONFIG-FILE]]
entry() {
	printf '   - name:        %s\n     baseurl:     %s\n     pins:        [ "%s" ]\n' "$1" "$2" "$3"
	[ -z "$4" ] || printf '     role:        %s\n' "$4"
	[ -z "$5" ] || printf '     config-file: %s\n' "$5"
}

seed() {
	addr=$(cat "$RIG/daemon-addr")
	case $addr in *:*) hp="[$addr]" ;; *) hp=$addr ;; esac
	pd=$(pinof daemon) po=$(pinof other)
	u="https://$hp:8991/api/v1"
	[ -n "$pd" ] && [ -n "$po" ] || { echo "no pins in $RIG/certs/pins.txt: run.sh ship"; exit 1; }
	mkdir -p "$RIG/ncli"
	# The remote operator (the ordinary user), one certificate each.
	for c in ro rw off unknown; do
		{ client $c; entry auth "$u" "$pd"; } > "$RIG/ncli/s-$c.yaml"
	done
	{ client rw; entry auth "$u" "$po"; } > "$RIG/ncli/s-badpin.yaml"
	for c in ro rw off unknown badpin; do chown "$RIGUSER" "$RIG/ncli/s-$c.yaml"; done
	# root, for B19. auth: the daemon host's address, this host's config
	# path. stale: an address on this host its config does not list. gone:
	# another port on the daemon host, where nothing listens.
	{
		client rw
		entry auth "$u" "$pd" "" "$SA"
		entry stale "https://127.0.0.1:8999/api/v1" "$pd" auth "$SA"
		entry gone "https://$hp:8997/api/v1" "$pd" auth "$SA"
	} > "$RIG/ncli/s-root.yaml"
	chmod 0600 "$RIG"/ncli/s-*.yaml
	# This host's tdns-auth: no daemon-host address, no certificate of the
	# rig's (it writes its own), the rest as the daemon host's.
	stop > /dev/null
	rm -rf "$SD"
	mkdir -p "$SD/auth" "$LOG"
	sed -e 's|, "@DAEMON@:8991"||' -e '/^   certfile:/d' -e '/^   keyfile:/d' "$SRC/simple-auth.yaml" > "$SA"
	cp "$SRC/cli-access.test.zone" "$SD/auth/"
	chmod 0644 "$SA"
	echo "seeded on $(hostname)"
}

start() {
	[ -z "$(pids)" ] || { echo "already running: pid $(pids)"; return 0; }
	[ -x "$RIG/bin/tdns-auth" ] || { echo "no $RIG/bin/tdns-auth: run.sh ship"; return 1; }
	: > "$LOG/tdns-auth.log"
	echo "=== $(date -u +%FT%TZ) start $SA" >> "$LOG/tdns-auth.stdout"
	(cd "$SD/auth" && nohup "$RIG/bin/tdns-auth" --config "$SA" \
		< /dev/null >> "$LOG/tdns-auth.stdout" 2>&1 &)
	i=0
	while [ $i -lt 20 ]; do
		sleep 1; i=$((i + 1))
		[ -n "$(pids)" ] || { echo "tdns-auth exited:"; tail -5 "$LOG/tdns-auth.stdout"; return 1; }
		if "$RIG/bin/dog" @127.0.0.1:5391 cli-access.test. SOA 2>/dev/null | grep -q SOA; then
			sleep 1
			echo "started on $(hostname): pid $(pids)"
			return 0
		fi
	done
	echo "tdns-auth runs but does not answer DNS"
	return 1
}

stop() {
	p=$(pids)
	[ -n "$p" ] || return 0
	kill $p 2>/dev/null
	i=0
	while [ -n "$(pids)" ] && [ $i -lt 10 ]; do sleep 1; i=$((i + 1)); done
	[ -z "$(pids)" ] || kill -9 $(pids) 2>/dev/null
	echo "stopped"
}

case "$1" in
	seed)  seed ;;
	start) start ;;
	stop)  stop ;;
	lines) wc -l < "$LOG/tdns-auth.log" 2>/dev/null | tr -d ' ' ;;
	since) tail -n +"$(( ${2:-0} + 1 ))" "$LOG/tdns-auth.log" 2>/dev/null ;;
	clean) stop; rm -rf "$SD" "$RIG"/ncli/s-*.yaml ;;
	*) echo "usage: $0 seed|start|stop|lines|since N|clean" >&2; exit 2 ;;
esac
