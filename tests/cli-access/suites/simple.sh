# suites/simple.sh: #1210, the simple setup. Sourced by run.sh.
#
# The access file is always on (a missing one is no TLS clients), there are
# no API keys, the TCP API is TLS 1.3 with pins, and an entry is named by its
# command word. The other suites are built around the API key; this one runs
# on its own daemon configs (simple-auth.yaml, simple-imr.yaml) under
# $RIG/simple, with the default socket and the default access file.
#
# Case names: the cases kept from the other suites keep their names (S2, S3,
# S5, S8-S13, R1, R3-R5, R7, R8, P1a-c), adapted to certificates; A1-A3 and
# A5 are the access-file and TLS items of the Mac checklist, B18-B21 its rig
# items (tdns-project analysis 2026-11-27-simple-setup-test-gaps.md); C and I
# are config add, as root, for tdns-auth and tdns-imr; N is config add with
# no --name (#1358, askname builds).
#
# Every config add here gives --name, which every #1210 build takes: auth and
# imr for the first entry of each, auth2 for a second tdns-auth. From #1358 a
# config add without --name and without a terminal is refused (N1, N2a).

SD=$RIG/simple
SA=$SD/auth/tdns-auth.yaml
SI=$SD/imr/tdns-imr.yaml
SACC=$SD/auth/tdns-auth-access.yaml
SIACC=$SD/imr/tdns-imr-access.yaml
SASOCK=$(default_sock "$SA")
SISOCK=$(default_sock "$SI")
SGOOD=$SD/access.good    # the access file with root and the rig's clients

# sroot ARGS: tdns-cli as root with root's CLI config for this suite, which
# config add fills in.
sroot() { ncli_root s-root "$@"; }
# On the CLI host: this suite's helper, and tdns-cli as root there.
cli_helper() { on_cli "sh $SRC/simple-cli.sh $*"; }
ncli_cliroot() { on_cli "sh $SRC/ncli.sh $*"; }

# tcp_ping CERT OUT: one ping over loopback TCP with the rig's client
# certificate CERT (raw.sh, as the ordinary user); prints the HTTP status.
tcp_ping() { raw_local -c "$1" -b empty 127.0.0.1:$AUTH_API /api/v1/ping > "$2" 2>&1; status_of "$2"; }

# svariant NAME SED-EXPR: a copy of the suite's tdns-auth config with one
# change. Each variant takes the suite's access file (not its own default),
# so the rig's read-write client keeps working on TCP.
svariant() {
	sed -e "s|^#  access-file: .*|   access-file: $SACC|" -e "$2" "$SA" > "$SD/auth/v-$1.yaml"
	cmp -s "$SA" "$SD/auth/v-$1.yaml" && die "variant $1 changed nothing"
	chmod 0644 "$SD/auth/v-$1.yaml"
}
ssockline() { echo "s|^#  socket: .*|   socket:     $1|"; }

# sockcfg FILE NAME SOCKET: a CLI config with one socket entry.
sockcfg() {
	printf 'apiservers:\n   - name:        %s\n     baseurl:     unix://%s\n' "$2" "$3" > "$RIG/ncli/$1.yaml"
	chmod 0600 "$RIG/ncli/$1.yaml"
}

# The ordinary user's CLI config on this host with the rig's read-write
# certificate: a TCP entry by hand, no config-file:.
rwlocal_cfg() {
	f=$RIG/home/s-rwlocal.yaml
	printf 'client:\n   cert:          %s/rw.crt\n   key:           %s/rw.key\napiservers:\n   - name:        auth\n     baseurl:     https://127.0.0.1:%s/api/v1\n     pins:        [ "%s" ]\n' \
		"$CERTS" "$CERTS" "$AUTH_API" "$(pinof daemon)" > "$f"
	chown "$RIGUSER" "$f"; chmod 0600 "$f"
}

# A server error about the socket, as config status -v shows it over TCP
# (the ordinary user, read-write certificate): the socket is what is broken.
s_socket_error_shown() {
	ncli_user home/s-rwlocal auth config status -v > "$1" 2>&1
	grep -qi 'ApiSocket\|admin socket.*not served' "$1"
}
# The daemon kept running and kept serving: process, DNS, TCP API.
s_still_serving() {
	[ -n "$(pids_of auth)" ] || { echo "tdns-auth is not running" > "$1"; return 1; }
	dns_answers auth || { echo "tdns-auth does not answer DNS" > "$1"; return 1; }
	ncli_user home/s-rwlocal auth ping > "$1" 2>&1
	[ "$(rc_of "$1")" = 0 ] && grep -q 'pongs:' "$1"
}

# A broken access file the daemon must refuse: a network client asking for
# admin.
access_admin() {
	printf 'clients:\n   - name: wants-admin\n     pin: "%s"\n     role: admin\n' "$(pinof ro)" > "$SACC"
	chmod 0644 "$SACC"
}
restore_good() { cp -p "$SGOOD" "$SACC"; }

# pong_host OUT HOST: the ping in OUT was answered by tdns-auth on HOST.
pong_host() { grep -q "from tdns-auth @ $2" "$1"; }

simple_seed() {
	daemon_stop auth; daemon_stop imr
	rm -rf "$SD" "$VDIR"
	rm -f "$SASOCK" "$SISOCK"
	mkdir -p "$SD/auth" "$SD/imr"
	chmod 0755 "$SD" "$SD/auth" "$SD/imr"
	case $DAEMON_ADDR in *:*) _hp="[$DAEMON_ADDR]" ;; *) _hp=$DAEMON_ADDR ;; esac
	sed "s|@DAEMON@|$_hp|g" "$SRC/simple-auth.yaml" > "$SA"
	sed "s|@DAEMON@|$_hp|g" "$SRC/simple-imr.yaml" > "$SI"
	cp "$SRC/cli-access.test.zone" "$SD/auth/"
	chmod 0644 "$SA" "$SI"
	# root's CLI config: only the client: block, so config add makes root's
	# pair here and never under /etc/tdns.
	client_block "$RIG/ncli/s-root.yaml" "$SD/root-client.crt" "$SD/root-client.key"
	rwlocal_cfg
	rm -f "$RIG/home/s-op.yaml" "$RIG/home/s-usersock.yaml"
	# The ordinary user's default client pair (B18): made by the suite.
	_home=$(awk -F: -v u="$RIGUSER" '$1==u{print $6}' /etc/passwd)
	[ -n "$_home" ] && [ "$_home" != / ] && rm -rf "$_home/.config/tdns"
	USERHOME=$_home
}

suite_simple() {
	simple_seed
	daemon_start auth "$SA" || { fail S0 "tdns-auth starts with the simple config" "$LOG/tdns-auth.stdout"; return; }
	daemon_start imr "$SI" || { fail S0 "tdns-imr starts with the simple config" "$LOG/tdns-imr.stdout"; return; }
	pass S0 "tdns-auth and tdns-imr start: no apikey, no socket line, no access file"
	PRI_HOST=$(hostname)

	# ---- no access file: a normal state ------------------------------------------
	o=$(out A0-log); grep -i 'access file\|ERROR' "$LOG/tdns-auth.log" > "$o" 2>&1
	grep -q 'no access file, so no TLS clients' "$o" && ! grep -q '\[ERROR' "$o"
	judge A0a "no access file at start: an INFO line, no ERROR in the log" $? "$o"
	o=$(out A0-tcp); st=$(tcp_ping rw "$o")
	[ "$st" = 403 ] && grep -q "touch $SACC" "$o"
	judge A0b "...TCP with a client certificate: 403 with the touch line" $? "$o"

	# ---- config add, as root -------------------------------------------------------
	if askname; then
		# #1358: no --name and no terminal: refused before anything else,
		# with the command to run, which names the role's name (still free).
		cp "$RIG/ncli/s-root.yaml" "$RUNDIR/s-root.before"
		o=$(out N1-noname); sroot config add "$SA" > "$o"
		cat "$RIG/ncli/s-root.yaml" >> "$o"
		[ "$(rc_of "$o")" != 0 ] && grep -q 'only at a terminal' "$o" && flatcmd "$o" | grep -q "config add --name auth $SA" \
			&& cmp -s "$RIG/ncli/s-root.yaml" "$RUNDIR/s-root.before" && [ ! -e "$SACC" ]
		judge N1 "config add with no --name and no terminal (#1358): refused, the command with --name auth printed; nothing written, no file made" $? "$o"
	fi
	o=$(out C1a-nofile); sroot config add --name auth "$SA" > "$o"
	cat "$RIG/ncli/s-root.yaml" >> "$o"
	[ "$(rc_of "$o")" != 0 ] && flatcmd "$o" | grep -q "touch $SACC" && flatcmd "$o" | grep -q "config add --name auth $SA" \
		&& ! grep -q 'apiservers' "$RIG/ncli/s-root.yaml" && [ ! -e "$SACC" ]
	judge C1a "config add, no access file: refused with touch and the command to run again; nothing written, no file made" $? "$o"
	touch "$SACC"
	o=$(out C1b-add); sroot config add --name auth "$SA" > "$o"
	{ echo "--- s-root.yaml"; cat "$RIG/ncli/s-root.yaml"; echo "--- access file"; ls -l "$SACC"; cat "$SACC"; } >> "$o" 2>&1
	rpin=$(pin_of_cert "$SD/root-client.crt")
	f=$RIG/ncli/s-root.yaml
	# #1358: every entry also says the program daemon start runs (command:).
	[ "$(rc_of "$o")" = 0 ] && grep -q 'name: *auth$' "$f" && grep -q "baseurl: *https://127.0.0.1:$AUTH_API/api/v1" "$f" \
		&& grep -q "$(pinof daemon)" "$f" && grep -q "config-file: *$SA" "$f" && [ -n "$rpin" ] \
		&& grep -A2 "pin: *\"*$rpin" "$SACC" | grep -q 'role: *read-write' \
		&& { ! askname || grep -q '^ *command: ' "$f"; }
	judge C1b "after touch: config add writes entry \"auth\" (https, the daemon's pin, config-file:; #1358: command:), root's pin enrolled read-write" $? "$o"
	o=$(out C1c-sock); sroot auth ping > "$o"
	[ "$(rc_of "$o")" = 0 ] && grep -q "pong ($SASOCK) from tdns-auth" "$o"
	judge C1c "root: auth ping goes over the default socket ($SASOCK)" $? "$o"
	o=$(out C1d-tcp); sroot --tcp auth ping > "$o"
	[ "$(rc_of "$o")" = 0 ] && grep -q 'pong (TLS, read-write, certificate ' "$o"
	judge C1d "root: --tcp auth ping, TLS with root's certificate (read-write)" $? "$o"
	o=$(out S1c-tsig); sroot auth config reload-tsig > "$o"
	[ "$(rc_of "$o")" = 0 ] && ! grep -qi 'needs admin\|403' "$o"
	judge S1c "root: an admin command (config reload-tsig) over the socket" $? "$o"

	touch "$SIACC"
	o=$(out I1a-add); sroot config add --name imr $(addcmd imr) "$SI" > "$o"; cat "$RIG/ncli/s-root.yaml" >> "$o"
	[ "$(rc_of "$o")" = 0 ] && grep -q 'name: *imr$' "$RIG/ncli/s-root.yaml" \
		&& grep -q "baseurl: *https://127.0.0.1:$IMR_API/api/v1" "$RIG/ncli/s-root.yaml"
	judge I1a "config add tdns-imr: entry \"imr\" with an https address (TLS now, its own certificate)" $? "$o"
	o=$(out I1b-sock); sroot imr ping > "$o"
	o2=$(out I1b-tcp); sroot --tcp imr ping > "$o2"
	[ "$(rc_of "$o")" = 0 ] && grep -q "pong ($SISOCK) from" "$o" \
		&& [ "$(rc_of "$o2")" = 0 ] && grep -q 'pong (TLS, read-write, certificate ' "$o2"
	judge I1b "root: imr ping over the socket, and --tcp over TLS 1.3" $? "$o" "$o2"

	if askname; then
		# #1358: a second tdns-auth (its own TCP port, never started), added
		# to a copy of root's CLI config, where "auth" is taken. No --name:
		# refused, and the command printed says --name <name>. --name auth2:
		# the complete entry, its pin read from the certfile its config names.
		fn=$RIG/ncli/s-name.yaml; cp "$RIG/ncli/s-root.yaml" "$fn"; cp "$fn" "$RUNDIR/s-name.before"
		svariant second 's|:8991|:8993|g'
		o=$(out N2a-taken); ncli_root s-name config add "$SD/auth/v-second.yaml" > "$o"; cat "$fn" >> "$o"
		[ "$(rc_of "$o")" != 0 ] && flatcmd "$o" | grep -q "config add --name <name> $SD/auth/v-second.yaml" \
			&& cmp -s "$fn" "$RUNDIR/s-name.before"
		judge N2a "config add with no --name, the role's name taken (#1358): refused, the command with --name <name> printed; nothing written" $? "$o"
		o=$(out N2b-instance); ncli_root s-name config add --name auth2 "$SD/auth/v-second.yaml" > "$o"; cat "$fn" >> "$o"
		sed -n '/name: *auth2$/,/^ *$/p' "$fn" > "$RUNDIR/s-name.auth2"
		[ "$(rc_of "$o")" = 0 ] && grep -q "baseurl: *https://127.0.0.1:8993/api/v1" "$RUNDIR/s-name.auth2" \
			&& grep -q "$(pinof daemon)" "$RUNDIR/s-name.auth2" && grep -q "config-file: *$SD/auth/v-second.yaml" "$RUNDIR/s-name.auth2" \
			&& grep -q 'role: *auth$' "$RUNDIR/s-name.auth2" && grep -q '^ *command: ' "$RUNDIR/s-name.auth2" \
			&& grep -q 'name: *auth$' "$fn" && flatcmd "$o" | grep -q 'config update auth2 --cert'
		judge N2b "...with --name auth2: a complete entry for the stopped daemon (role:, its address, the pin of its certfile, config-file:, command:), config update --cert named" $? "$o"
		rm -f "$fn" "$SD/auth/v-second.yaml"
	fi

	# ---- the rig's clients ------------------------------------------------------------
	o=$(out C2-clients)
	{
		sroot auth client add ro-client --pin "$(pinof ro)" --role read-only
		sroot auth client add rw-client --pin "$(pinof rw)" --role read-write
		sroot auth client add off-client --pin "$(pinof off)" --role read-write
		sroot auth client disable off-client
		sroot auth client list
	} > "$o"
	[ "$(grep -c '^RC=0$' "$o")" = 5 ] && grep -q "$(pinof ro)" "$SACC" && grep -q "$(pinof rw)" "$SACC" \
		&& grep -A4 'name: *off-client' "$SACC" | grep -q 'disabled: *true'
	judge C2 "client add (ro, rw, off) and disable, as root over the socket: in the file" $? "$o"
	cp -p "$SACC" "$SGOOD"

	# ---- the socket --------------------------------------------------------------------
	o=$(out S2-perms)
	{ ls -ld /var/run/tdns; ls -l "$SASOCK" "$SISOCK"; } > "$o" 2>&1
	d=$(ls -ld /var/run/tdns | awk '{print $1, $3}')
	a=$(ls -l "$SASOCK" | awk '{print substr($1,1,10), $3}')
	i=$(ls -l "$SISOCK" | awk '{print substr($1,1,10), $3}')
	[ "$d" = "drwx------ root" ] && [ "$a" = "srw------- root" ] && [ "$i" = "srw------- root" ]
	judge S2 "the default sockets are 0600 root's, in a 0700 directory of root's" $? "$o"

	f=$RIG/home/s-usersock.yaml
	printf 'apiservers:\n   - name:        auth\n     baseurl:     unix://%s\n' "$SASOCK" > "$f"
	chown "$RIGUSER" "$f"; chmod 0600 "$f"
	o=$(out S3-user); m=$(log_mark auth)
	ncli_user home/s-usersock auth ping > "$o"
	[ "$(rc_of "$o")" != 0 ] && grep -qi "admin socket\|$SASOCK" "$o" && grep -qi 'permission denied\|not yours' "$o" \
		&& ! grep -q 'pongs:' "$o" && ! grep -qi 'https://' "$o"
	judge S3a "a non-root user cannot open the socket: an error naming it, no fall-back to TCP" $? "$o"
	o2=$(out S3-log); log_since auth "$m" > "$o2"
	! grep -q 'api request\|/api/v1/ping' "$o2"
	judge S3b "...and the daemon saw no request from that attempt" $? "$o2"

	# ---- TLS 1.3 only ---------------------------------------------------------------------
	o=$(out A5-tls12)
	{ openssl s_client -connect 127.0.0.1:$AUTH_API -tls1_2 -cert "$CERTS/rw.crt" -key "$CERTS/rw.key" < /dev/null; echo "RC=$?"; } > "$o" 2>&1
	[ "$(rc_of "$o")" != 0 ] && ! grep -q 'New, TLSv1.2' "$o"
	judge A5a "TLS 1.2 to the TCP API (loopback): the handshake fails" $? "$o"
	o=$(out A5-tls13)
	{ openssl s_client -connect 127.0.0.1:$AUTH_API -tls1_3 -cert "$CERTS/rw.crt" -key "$CERTS/rw.key" < /dev/null; echo "RC=$?"; } > "$o" 2>&1
	grep -q 'TLSv1.3' "$o" && ! grep -q 'Cipher is (NONE)' "$o"
	judge A5b "control: TLS 1.3 completes the handshake" $? "$o"
	if remote_or_skip A5c "TLS 1.2 from the CLI host: the handshake fails"; then
		o=$(out A5-tls12-remote)
		on_cli "openssl s_client -connect $DAEMON_ADDR:$AUTH_API -tls1_2 < /dev/null; echo RC=\$?" > "$o" 2>&1
		[ "$(rc_of "$o")" != 0 ] && ! grep -q 'New, TLSv1.2' "$o"
		judge A5c "TLS 1.2 from the CLI host: the handshake fails" $? "$o"
	fi

	# ---- nothing sent over TCP passes as the socket (B21) ------------------------------------
	# A read-write certificate asking for an admin command, dressed up as a
	# socket request: each must be 403, "needs admin".
	for h in Host=localhost Host=unix X-Forwarded-For=127.0.0.1 X-Real-Ip=127.0.0.1 \
	         Forwarded=for=unix X-Local-Socket=true X-Api-Socket=1 X-Api-Key=; do
		o=$(out "S5-local-$(echo "$h" | tr '=/' '__')")
		raw_local -c rw -H "$h" -b cmd:reload-tsig 127.0.0.1:$AUTH_API /api/v1/config > "$o" 2>&1
		{ [ "$(status_of "$o")" = 403 ] && grep -q 'needs admin' "$o"; } \
			|| fail S5a "loopback TCP, read-write certificate, header $h: not refused as needing admin" "$o"
	done
	[ "$(grep -c '^FAIL S5a' "$RES")" = 0 ] && pass S5a "loopback TCP, read-write certificate, 8 spoofing headers, reload-tsig: every one 403 (needs admin)"
	o=$(out S5-abs); raw_local -c rw -b cmd:reload-tsig 127.0.0.1:$AUTH_API http://localhost/api/v1/config > "$o" 2>&1
	[ "$(status_of "$o")" = 403 ] || [ "$(status_of "$o")" = 400 ]
	judge S5b "loopback TCP, absolute-form URL to localhost: refused" $? "$o"
	if remote_or_skip S5c "spoofed requests from the CLI host: all 403"; then
		bad=0
		for h in Host=localhost Host=unix X-Forwarded-For=127.0.0.1 X-Local-Socket=true; do
			o=$(out "S5-remote-$(echo "$h" | tr '=/' '__')")
			raw_remote -c rw -H "$h" -b cmd:reload-tsig "$DAEMON_ADDR:$AUTH_API" /api/v1/config > "$o" 2>&1
			{ [ "$(status_of "$o")" = 403 ] && grep -q 'needs admin' "$o"; } \
				|| { fail S5c "TCP from the CLI host with header $h passes" "$o"; bad=1; }
		done
		[ $bad = 0 ] && pass S5c "spoofed requests from the CLI host, read-write certificate: all 403 (needs admin)"
	fi

	# ---- the remote operator (B20) -------------------------------------------------------------
	if remote_or_skip B20 "the remote operator over TCP"; then
		o=$(out B20-seed); cli_helper seed > "$o" 2>&1
		grep -q '^seeded on' "$o" || fail B20 "simple-cli.sh seed on the CLI host" "$o"
		SEC_HOST=$(on_cli hostname)

		o=$(out R1-list); raw_remote -c ro -b cmd:list-zones "$DAEMON_ADDR:$AUTH_API" /api/v1/zone > "$o"
		o2=$(out R1-status); raw_remote -c ro -b cmd:status "$DAEMON_ADDR:$AUTH_API" /api/v1/config > "$o2"
		[ "$(status_of "$o")" = 200 ] && [ "$(status_of "$o2")" = 200 ]
		judge R1a "read-only certificate from the CLI host: zone list-zones and config status 200" $? "$o" "$o2"
		o=$(out R1-bump); raw_remote -c ro -b cmd:bump:$ZONE "$DAEMON_ADDR:$AUTH_API" /api/v1/zone > "$o"
		[ "$(status_of "$o")" = 403 ] && grep -q 'needs read-write' "$o"
		judge R1b "read-only certificate: zone bump 403 (\"needs read-write\")" $? "$o"
		o=$(out R1-stop); raw_remote -c ro -b cmd:stop:. "$DAEMON_ADDR:$AUTH_API" /api/v1/command > "$o"
		[ "$(status_of "$o")" = 403 ] && [ -n "$(pids_of auth)" ]
		judge R1c "read-only certificate: stop 403, daemon still running" $? "$o"

		o=$(out B20-ro-ping); ncli_remote s-ro auth ping > "$o" 2>&1
		[ "$(rc_of "$o")" = 0 ] && grep -q 'pong (TLS, read-only, certificate ro-client) from tdns-auth' "$o"
		judge B20a "tdns-cli from the CLI host, read-only certificate: ping (TLS, read-only, certificate ro-client)" $? "$o"
		o=$(out B20-ro-bump); ncli_remote s-ro auth zone bump -z $ZONE > "$o" 2>&1
		o2=$(out B20-ro-reload); ncli_remote s-ro auth config reload > "$o2" 2>&1
		[ "$(rc_of "$o")" != 0 ] && grep -q 'needs read-write' "$o" && [ "$(rc_of "$o2")" != 0 ] && grep -q 'needs read-write' "$o2"
		judge B20b "...zone bump and config reload refused (needs read-write)" $? "$o" "$o2"
		o=$(out B20-rw); { ncli_remote s-rw auth ping; ncli_remote s-rw auth zone bump -z $ZONE; } > "$o" 2>&1
		o2=$(out B20-rw-tsig); ncli_remote s-rw auth config reload-tsig > "$o2" 2>&1
		grep -q 'pong (TLS, read-write, certificate rw-client) from' "$o" && [ "$(grep -c '^RC=0$' "$o")" = 2 ] \
			&& [ "$(rc_of "$o2")" != 0 ] && grep -q 'needs admin' "$o2"
		judge B20c "read-write certificate: ping and zone bump work, config reload-tsig refused (needs admin)" $? "$o" "$o2"
		# P7, from the pins suite: tdns-oldcli reads tdns-cli's CLI
		# config, the same file and entry as B20c.
		o=$(out P7-old); ncli_remote old s-rw auth ping > "$o" 2>&1
		[ "$(rc_of "$o")" = 0 ] && grep -q 'pong (TLS, read-write, certificate rw-client) from' "$o"
		judge P7 "tdns-oldcli with tdns-cli's CLI config: ping (TLS, read-write, certificate rw-client), as B20c" $? "$o"
		cp -p "$SACC" "$RUNDIR/access-before-remote.yaml"
		o=$(out B20-remote-edit)
		{
			ncli_remote s-rw auth client add intruder --pin "$(pinof unknown)" --role read-write
			ncli_remote s-rw auth client set-role ro-client read-write
			ncli_remote s-rw auth client enable off-client
			ncli_remote s-rw auth client list
			ncli_remote s-rw config update auth --cert
		} > "$o" 2>&1
		[ "$(grep -c '^RC=0$' "$o")" = 0 ] && cmp -s "$SACC" "$RUNDIR/access-before-remote.yaml"
		judge B20d "from the CLI host: client add, set-role, enable, list and config update --cert all refused; the access file unchanged" $? "$o"
		# The same at the daemon: its /access route, sent straight over TCP
		# with the read-write certificate.
		o=$(out B20e-access-add); raw_remote -c rw -b cmd:add "$DAEMON_ADDR:$AUTH_API" /api/v1/access > "$o"
		o2=$(out B20e-access-list); raw_remote -c rw -b cmd:list "$DAEMON_ADDR:$AUTH_API" /api/v1/access > "$o2"
		[ "$(status_of "$o")" = 403 ] && grep -q 'needs admin' "$o" && [ "$(status_of "$o2")" = 403 ] \
			&& cmp -s "$SACC" "$RUNDIR/access-before-remote.yaml"
		judge B20e "the daemon's /access route over TCP from the CLI host (read-write certificate): add and list 403 (admin); file unchanged" $? "$o" "$o2"

		# ---- a certificate is the identity ----
		o=$(out R4-unknown); raw_remote -c unknown -b empty "$DAEMON_ADDR:$AUTH_API" /api/v1/ping > "$o"
		o2=$(out R4-off); raw_remote -c off -b empty "$DAEMON_ADDR:$AUTH_API" /api/v1/ping > "$o2"
		o3=$(out R4-none); raw_remote -b empty "$DAEMON_ADDR:$AUTH_API" /api/v1/ping > "$o3"
		[ "$(status_of "$o")" = 403 ] && [ "$(status_of "$o2")" = 403 ] && [ "$(status_of "$o3")" = 403 ] \
			&& grep -q 'no client certificate' "$o3"
		judge R4a "an unknown certificate, a disabled one and none at all: 403" $? "$o" "$o2" "$o3"
		o=$(out R4-ncli); { ncli_remote s-unknown auth ping; ncli_remote s-off auth ping; } > "$o" 2>&1
		[ "$(grep -c '^RC=0$' "$o")" = 0 ] && [ "$(flat "$o" | grep -o 'not an enabled client' | wc -l)" -ge 2 ] && ! grep -q 'pongs:' "$o"
		judge R4b "tdns-cli with an unknown or a disabled certificate: refused, naming the pin" $? "$o"

		# ---- the CLI verifies the daemon ----
		o=$(out P1-badpin); m=$(log_mark auth); ncli_remote s-badpin auth ping > "$o" 2>&1
		[ "$(rc_of "$o")" != 0 ] && ! grep -q 'pongs:' "$o" && grep -qi 'pin' "$o"
		judge P1b "a wrong pin for the daemon: refused, saying so" $? "$o"
		o2=$(out P1-badpin-log); log_since auth "$m" > "$o2"
		! grep -q 'api request' "$o2"
		judge P1c "...and no request reached the daemon (the CLI stopped at the handshake)" $? "$o2"
		grep -q '^PASS B20a' "$RES"
		judge P1a "the daemon's right pin: accepted (B20a)" $?
	fi

	# ---- admin is the socket's alone ---------------------------------------------------------------
	o=$(out R3-stop); raw_local -c rw -b cmd:stop:. 127.0.0.1:$AUTH_API /api/v1/command > "$o" 2>&1
	o2=$(out R3-tsig); raw_local -c rw -b cmd:reload-tsig 127.0.0.1:$AUTH_API /api/v1/config > "$o2" 2>&1
	sleep 2
	[ "$(status_of "$o")" = 403 ] && grep -q 'needs admin' "$o" && [ "$(status_of "$o2")" = 403 ] && [ -n "$(pids_of auth)" ]
	judge R3c "read-write certificate over loopback TCP: stop and reload-tsig 403 (admin), daemon running" $? "$o" "$o2"
	[ -n "$(pids_of auth)" ] || daemon_start auth "$SA"

	o=$(out R5-big); raw_local -c rw -B 67108865 127.0.0.1:$AUTH_API /api/v1/zone > "$o" 2>&1
	o2=$(out R5-small); raw_local -c rw -B 1024 127.0.0.1:$AUTH_API /api/v1/zone > "$o2" 2>&1
	[ "$(status_of "$o")" = 413 ] && [ "$(status_of "$o2")" != 413 ] && [ "$(status_of "$o2")" != none ]
	judge R5 "read-write certificate: a body of 64 MiB + 1 gets 413; 1 KiB does not" $? "$o" "$o2"

	# ---- a non-root operator on the daemon host (B18) ------------------------------------------------
	# client init names the pair: since #1362 the default name is operator
	# for every operator, and root's config add (C1b) has enrolled
	# operator already, so the printed client add would be refused as a
	# taken name. A second operator on one daemon names itself.
	o=$(out B18-init); ncli_user home/s-op client init --name op-user > "$o" 2>&1
	upin=$(sed -n 's/^Pin: *//p' "$o" | head -1)
	uname=$(sed -n 's/.*client add \([^ ]*\) --pin .*/\1/p' "$o" | head -1)
	ls -l "$USERHOME/.config/tdns/certs/" >> "$o" 2>&1
	[ "$(rc_of "$o")" = 0 ] && [ -n "$upin" ] && [ -n "$uname" ] && grep -q "$USERHOME/.config/tdns/certs/" "$o" \
		&& [ "$(ls -l "$USERHOME"/.config/tdns/certs/*.key 2>/dev/null | cut -c1-10)" = "-rw-------" ]
	judge B18a "client init as the ordinary user: a pair in ~/.config/tdns/certs (key 0600), its pin and the client add line" $? "$o"
	o=$(out B18-add); sroot auth client add "$uname" --pin "$upin" --role read-only > "$o"
	[ "$(rc_of "$o")" = 0 ] && grep -A2 "name: *$uname" "$SACC" | grep -q 'role: *read-only'
	judge B18b "root runs the printed client add (auth, --role read-only): enrolled read-only" $? "$o"
	# config add sets certificates up through the daemon's socket, so it is
	# root's on the daemon's host (as on main since #1198/#1200), even for a
	# user whose pin root has enrolled.
	o=$(out B18-cfgadd); ncli_user home/s-op config add --name auth "$SA" > "$o" 2>&1
	cat "$RIG/home/s-op.yaml" >> "$o" 2>/dev/null
	[ "$(rc_of "$o")" != 0 ] && grep -q 'run it as root' "$o" && grep -qi 'admin socket' "$o" \
		&& ! grep -q 'apiservers' "$RIG/home/s-op.yaml" 2>/dev/null
	judge B18c "config add as the ordinary user: refused (needs the socket: run it as root), nothing written" $? "$o"
	# The user's entry by hand, as config add writes it for root: config-file:
	# included, so B18d shows that it still never reaches the socket.
	printf 'apiservers:\n   - name:        auth\n     baseurl:     https://127.0.0.1:%s/api/v1\n     pins:        [ "%s" ]\n     config-file: %s\n' \
		"$AUTH_API" "$(pinof daemon)" "$SA" > "$RIG/home/s-op.yaml"
	chown "$RIGUSER" "$RIG/home/s-op.yaml"; chmod 0600 "$RIG/home/s-op.yaml"
	o=$(out B18-ping); ncli_user home/s-op auth ping > "$o" 2>&1
	[ "$(rc_of "$o")" = 0 ] && grep -q "pong (TLS, read-only, certificate $uname) from" "$o"
	judge B18d "the ordinary user's entry, by hand (config-file: too): ping over TLS, read-only, never the socket" $? "$o"
	o=$(out B18-write); ncli_user home/s-op auth zone bump -z $ZONE > "$o" 2>&1
	[ "$(rc_of "$o")" != 0 ] && grep -q 'needs read-write' "$o"
	judge B18e "...a write (zone bump) refused (needs read-write)" $? "$o"

	# ---- an entry naming another host's address (B19) ------------------------------------------------
	if remote_or_skip B19 "another host's address never uses this host's socket"; then
		o=$(out B19-start); cli_helper start > "$o" 2>&1
		on_cli "ls -l $SASOCK" >> "$o" 2>&1
		if grep -q '^started on' "$o" && grep -q "^s.* $SASOCK" "$o"; then
			m=$(cli_helper lines)
			o=$(out B19a-ping); ncli_cliroot s-root auth ping > "$o" 2>&1
			[ "$(rc_of "$o")" = 0 ] && grep -q 'pong (TLS, read-write, certificate rw-client) from' "$o" \
				&& pong_host "$o" "$PRI_HOST" && ! grep -q "$SASOCK" "$o"
			judge B19a "CLI host, root, its own tdns-auth on the same config path: an entry with the daemon host's address pings it over TLS" $? "$o"
			o=$(out B19b-tsig); ncli_cliroot s-root auth config reload-tsig > "$o" 2>&1
			o2=$(out B19b-log); cli_helper since "$m" > "$o2" 2>&1
			[ "$(rc_of "$o")" != 0 ] && grep -q 'needs admin' "$o" && ! grep -q 'api request\|/api/v1/' "$o2"
			judge B19b "...an admin command goes to the daemon host too (403, needs admin); this host's daemon saw no request" $? "$o" "$o2"
			m=$(cli_helper lines)
			o=$(out B19c-stale); ncli_cliroot s-root stale ping > "$o" 2>&1
			# An admin command over the same route: the daemon logs it (an
			# accepted ping is not logged), which shows that B19b's look at
			# this daemon's log would have seen a request.
			o3=$(out B19c-tsig); ncli_cliroot s-root stale config reload-tsig > "$o3" 2>&1
			o2=$(out B19c-log); cli_helper since "$m" > "$o2" 2>&1
			[ "$(rc_of "$o")" = 0 ] && grep -q "pong ($SASOCK) from" "$o" && pong_host "$o" "$SEC_HOST" \
				&& flatcmd "$o" | grep -q 'config update stale --repin' \
				&& [ "$(rc_of "$o3")" = 0 ] && grep -q 'api request.*via=local socket.*reload-tsig' "$o2"
			judge B19c "an entry with a stale address on this host (127.0.0.1:8999): this host's socket (admin; its log has the request), with a warning giving --repin" $? "$o" "$o3" "$o2"
			o=$(out B19d-gone); ncli_cliroot s-root gone ping > "$o" 2>&1
			[ "$(rc_of "$o")" != 0 ] && ! grep -q 'pongs:' "$o" && grep -qi 'connection refused\|nothing answers' "$o"
			judge B19d "an entry with the daemon host's address where nothing listens: a TCP error, not this host's socket" $? "$o"
		else
			fail B19 "this suite's tdns-auth on the CLI host did not start with its socket" "$o"
		fi
		cli_helper stop > /dev/null 2>&1
	fi

	# ---- the socket, when it cannot be served ------------------------------------------------------------
	daemon_stop auth KILL
	o=$(out S8-stale)
	{ echo "after kill -9:"; ls -l "$SASOCK"; } > "$o" 2>&1
	if [ -S "$SASOCK" ]; then
		daemon_start auth "$SA" >> "$o" 2>&1
		sroot auth ping >> "$o"
		grep -q "pong ($SASOCK)" "$o" && grep -q 'serving the management API on the local admin socket' "$LOG/tdns-auth.log"
		judge S8 "a stale socket left by a crash is replaced at start" $? "$o" "$LOG/tdns-auth.stdout"
	else
		fail S8 "no socket file left after kill -9, so the stale case was not exercised" "$o"
		daemon_start auth "$SA"
	fi

	daemon_stop auth
	mkdir -p "$VDIR/ok"; chmod 0700 "$VDIR" "$VDIR/ok"
	echo "not a socket" > "$VDIR/ok/tdns-auth.sock"
	svariant file "$(ssockline "$VDIR/ok/tdns-auth.sock")"
	o=$(out S9-file)
	daemon_start auth "$SD/auth/v-file.yaml"
	s_still_serving "$o"; r1=$?
	[ "$(cat "$VDIR/ok/tdns-auth.sock" 2>/dev/null)" = "not a socket" ]; r2=$?
	o2=$(out S9-file-status); s_socket_error_shown "$o2"; r3=$?
	[ $r1 = 0 ] && [ $r2 = 0 ] && [ $r3 = 0 ]
	judge S9a "a regular file at the socket path: not removed, daemon keeps serving, server error shown" $? "$o" "$o2"

	daemon_stop auth
	mkdir -p "$VDIR/open"; chmod 0755 "$VDIR/open"
	svariant open "$(ssockline "$VDIR/open/tdns-auth.sock")"
	o=$(out S9-open)
	daemon_start auth "$SD/auth/v-open.yaml"
	s_still_serving "$o"; r1=$?
	[ ! -e "$VDIR/open/tdns-auth.sock" ]; r2=$?
	o2=$(out S9-open-status); s_socket_error_shown "$o2"; r3=$?
	[ $r1 = 0 ] && [ $r2 = 0 ] && [ $r3 = 0 ]
	judge S9b "a socket directory open to others: refused, daemon keeps serving, server error shown" $? "$o" "$o2"

	daemon_stop auth
	svariant rel "$(ssockline run/tdns-auth.sock)"
	o=$(out S10-rel)
	daemon_start auth "$SD/auth/v-rel.yaml"
	s_still_serving "$o"; r1=$?
	[ ! -e "$RIG/auth/run/tdns-auth.sock" ]; r2=$?
	o2=$(out S10-rel-status); s_socket_error_shown "$o2"; r3=$?
	grep -q 'not an absolute path' "$o2" "$LOG/tdns-auth.log"; r4=$?
	[ $r1 = 0 ] && [ $r2 = 0 ] && [ $r3 = 0 ] && [ $r4 = 0 ]
	judge S10a "a relative socket path: refused (\"not an absolute path\"), daemon keeps serving" $? "$o" "$o2"
	client_block "$RIG/ncli/s-addrel.yaml" "$SD/root-client.crt" "$SD/root-client.key"
	o=$(out S10-rel-add); ncli_root s-addrel config add --name auth "$SD/auth/v-rel.yaml" > "$o"; cat "$RIG/ncli/s-addrel.yaml" >> "$o"
	[ "$(rc_of "$o")" != 0 ] && grep -q 'serves no local admin socket' "$o" && ! grep -q 'apiservers' "$RIG/ncli/s-addrel.yaml"
	judge S10b "config add as root on that config: refused (no local admin socket), nothing written" $? "$o"

	daemon_stop auth
	long="$VDIR/ok/$(printf '%0100d' 0).sock"
	svariant long "$(ssockline "$long")"
	o=$(out S10-long)
	daemon_start auth "$SD/auth/v-long.yaml"
	s_still_serving "$o"; r1=$?
	[ ! -e "$long" ]; r2=$?
	o2=$(out S10-long-status); s_socket_error_shown "$o2"; r3=$?
	[ $r1 = 0 ] && [ $r2 = 0 ] && [ $r3 = 0 ]
	judge S10c "a socket path over 100 bytes: refused, daemon keeps serving, server error shown" $? "$o" "$o2"

	daemon_stop auth
	svariant noaddr '/^   addresses: .*8991/d'
	sockcfg s-sock auth "$(default_sock "$SD/auth/v-noaddr.yaml")"
	o=$(out S11-noaddr)
	if daemon_start auth "$SD/auth/v-noaddr.yaml"; then
		ncli_root s-sock auth ping > "$o"
	else
		sed -n '/=== .* start .*v-noaddr/,$p' "$LOG/tdns-auth.stdout" > "$o"
	fi
	[ "$(rc_of "$o")" = 0 ] && grep -q 'pongs:' "$o"
	judge S11a "no apiserver.addresses (tdns-auth): root still reaches the daemon on the socket" $? "$o"
	o=$(out S11-notcp); raw_local -c rw -b empty 127.0.0.1:$AUTH_API /api/v1/ping > "$o" 2>&1
	[ "$(status_of "$o")" = none ]
	judge S11b "...and nothing listens on TCP" $? "$o"
	rm -f "$RIG/home/s-add2.yaml"
	o=$(out S11-add-user); ncli_user home/s-add2 config add --name auth "$SD/auth/v-noaddr.yaml" > "$o" 2>&1
	[ "$(rc_of "$o")" != 0 ] && grep -qi 'run it as root' "$o" && [ ! -s "$RIG/home/s-add2.yaml" ]
	judge S11c "...config add as non-root: refused (run it as root), nothing written" $? "$o"
	daemon_stop imr
	sed '/^   addresses: .*8992/d' "$SI" > "$SD/imr/v-noaddr.yaml"; chmod 0644 "$SD/imr/v-noaddr.yaml"
	sockcfg s-sockimr imr "$(default_sock "$SD/imr/v-noaddr.yaml")"
	o=$(out S11-imr-noaddr)
	if daemon_start imr "$SD/imr/v-noaddr.yaml"; then
		ncli_root s-sockimr imr ping > "$o"
	else
		sed -n '/=== .* start .*imr\/v-noaddr/,$p' "$LOG/tdns-imr.stdout" > "$o"
	fi
	[ "$(rc_of "$o")" = 0 ] && grep -q 'pongs:' "$o"
	judge S11d "no apiserver.addresses (tdns-imr): root still reaches the daemon on the socket" $? "$o"
	daemon_stop imr

	# ---- config add for a stopped daemon --------------------------------------------------------
	# tdns-imr is stopped. Its config names no certfile, and at its first start
	# (S0) it wrote its default pair, $SICRT. A copy of its config has never
	# started, so it has no pair. Before #1358 both get an entry with
	# config-file: only; from #1358 the first gets the complete entry, its pin
	# that pair's, and the second is refused.
	SICRT=$SD/imr/certs/tdns-imr-api.crt
	f=$RIG/ncli/s-stopped.yaml; client_block "$f" "$SD/root-client.crt" "$SD/root-client.key"
	o=$(out C3a-stopped); ncli_root s-stopped config add --name imr $(addcmd imr) "$SI" > "$o"
	{ cat "$f"; ls -l "$SICRT"; } >> "$o" 2>&1
	if askname; then
		ipin=$(pin_of_cert "$SICRT")
		[ "$(rc_of "$o")" = 0 ] && grep -q 'name: *imr$' "$f" && grep -q "baseurl: *https://127.0.0.1:$IMR_API/api/v1" "$f" \
			&& [ -n "$ipin" ] && grep -q "$ipin" "$f" && grep -q "config-file: *$SI" "$f" && grep -q 'role: *imr$' "$f" \
			&& grep -q '^ *command: ' "$f" && flatcmd "$o" | grep -q 'config update imr --cert'
		judge C3a "config add, tdns-imr stopped after its first start (#1358): the complete entry (role:, its address, the pin of its default pair, config-file:, command:), config update --cert named" $? "$o"
	else
		[ "$(rc_of "$o")" = 0 ] && grep -q 'name: *imr$' "$f" && grep -q "config-file: *$SI" "$f" && ! grep -q 'baseurl' "$f" \
			&& flatcmd "$o" | grep -q 'config update imr --cert'
		judge C3a "config add, tdns-imr stopped: the entry with config-file: only (no address), config update --cert named" $? "$o"
	fi
	cp "$SI" "$SD/imr/v-fresh.yaml"; chmod 0644 "$SD/imr/v-fresh.yaml"
	f=$RIG/ncli/s-fresh.yaml; client_block "$f" "$SD/root-client.crt" "$SD/root-client.key"
	o=$(out C3b-fresh); ncli_root s-fresh config add --name imr $(addcmd imr) "$SD/imr/v-fresh.yaml" > "$o"
	{ cat "$f"; ls -l "$SD/imr/certs"; } >> "$o" 2>&1
	if askname; then
		[ "$(rc_of "$o")" != 0 ] && grep -q 'has no API certificate yet' "$o" && ! grep -q 'apiservers' "$f" \
			&& [ ! -e "$SD/imr/certs/v-fresh-api.crt" ]
		judge C3b "config add, a daemon config that has never started and names no certfile (#1358): refused (no API certificate yet), nothing written, no pair made" $? "$o"
	else
		[ "$(rc_of "$o")" = 0 ] && grep -q "config-file: *$SD/imr/v-fresh.yaml" "$f" && ! grep -q 'baseurl' "$f" \
			&& [ ! -e "$SD/imr/certs/v-fresh-api.crt" ]
		judge C3b "config add, a daemon config that has never started: the entry with config-file: only, no pair made" $? "$o"
	fi
	rm -f "$RIG/ncli/s-stopped.yaml" "$f" "$SD/imr/v-fresh.yaml"
	# From #1363 config add takes the entry's command: from the daemon
	# config's service.binary, or from --command when it has none. The
	# tdns-imr config has no service.binary: without --command it is
	# refused, nothing written, and both fixes are named.
	if needbin; then
		f=$RIG/ncli/s-nobin.yaml; client_block "$f" "$SD/root-client.crt" "$SD/root-client.key"
		o=$(out C3c-nobin); ncli_root s-nobin config add --name imr "$SI" > "$o"
		cat "$f" >> "$o" 2>/dev/null
		[ "$(rc_of "$o")" != 0 ] && flatcmd "$o" | grep -q 'has no service.binary' \
			&& flatcmd "$o" | grep -q 'nothing was written' && grep -q -- '--command' "$o" \
			&& grep -q 'binary:' "$o" && ! grep -q 'apiservers' "$f"
		judge C3c "config add, a daemon config with no service.binary and no --command (#1363): refused, nothing written, both fixes named" $? "$o"
		rm -f "$f"
	fi

	daemon_stop auth
	daemon_start auth "$SA"
	o=$(out S12-stop); sroot auth daemon stop > "$o"
	sleep 3
	[ "$(rc_of "$o")" = 0 ] && grep -q 'acknowledged stop command' "$o" && [ -z "$(pids_of auth)" ]
	judge S12 "root: daemon stop over the socket stops the daemon (\"acknowledged\")" $? "$o"
	o2=$(out S12b-gone); ls -l /var/run/tdns/ > "$o2" 2>&1
	[ ! -e "$SASOCK" ]
	judge S12b "...and the socket file is gone after it" $? "$o2"
	daemon_start auth "$SA"; daemon_stop auth
	o2=$(out S12c-gone-term); ls -l /var/run/tdns/ > "$o2" 2>&1
	[ ! -e "$SASOCK" ]
	judge S12c "after SIGTERM the socket file is gone too" $? "$o2"

	svariant nocert-noaddr '/^   addresses: .*8991/d; /^   certfile: /d; /^   keyfile: /d'
	svariant nocert-empty 's|^   addresses: .*8991.*|   addresses:  []|; /^   certfile: /d; /^   keyfile: /d'
	for v in noaddr:S13a empty:S13b; do
		c=$SD/auth/v-nocert-${v%%:*}.yaml
		sockcfg s-sock auth "$(default_sock "$c")"
		o=$(out "${v#*:}-nocert-${v%%:*}")
		if daemon_start auth "$c"; then
			{ grep -n 'addresses\|certfile\|keyfile' "$c"; ncli_root s-sock auth ping; } > "$o" 2>&1
		else
			sed -n "\\|=== .* start $c|,\$p" "$LOG/tdns-auth.stdout" > "$o"
		fi
		[ "$(rc_of "$o")" = 0 ] && grep -q 'pongs:' "$o"
		judge "${v#*:}" "socket-only ($([ "${v%%:*}" = empty ] && echo 'addresses: []' || echo 'no addresses line')), no certfile/keyfile: tdns-auth starts and serves the socket" $? "$o"
		daemon_stop auth
	done
	svariant nocert '/^   certfile: /d; /^   keyfile: /d'
	o=$(out S13c-nocert)
	dc=$SD/auth/certs/v-nocert-api; rm -f "$dc.crt" "$dc.key"
	if daemon_start auth "$SD/auth/v-nocert.yaml"; then
		ls -l "$SD/auth/certs/" > "$o" 2>&1; [ -s "$dc.crt" ] && [ -s "$dc.key" ]; r=$?; daemon_stop auth
	else
		sed -n "\\|=== .* start $SD/auth/v-nocert.yaml|,\$p" "$LOG/tdns-auth.stdout" > "$o"; r=1
	fi
	judge S13c "addresses but no certfile/keyfile: tdns-auth starts and writes its default pair" $r "$o"

	# ---- a broken access file at start: DNS and the socket run, TCP answers 503 -------------------------
	daemon_stop auth
	access_admin
	o=$(out R8-start)
	daemon_start auth "$SA" > "$o" 2>&1
	[ -n "$(pids_of auth)" ] && dns_answers auth
	judge R8a "a broken access file at start (role admin): the daemon runs and answers DNS" $? "$o" "$LOG/tdns-auth.stdout"
	o=$(out R8-sock); sroot auth ping > "$o"
	o2=$(out R8-status); sroot auth config status -v > "$o2"
	grep -q 'pongs:' "$o" && grep -q 'CANNOT BE USED' "$o2"
	judge R8b "...the socket works, and config status says the access file cannot be used" $? "$o" "$o2"
	o=$(out R8-local); st=$(tcp_ping rw "$o")
	[ "$st" = 503 ]
	judge R8c "...TCP with a client certificate: 503 (loopback)" $? "$o"
	if remote_or_skip R8d "TCP from the CLI host: 503"; then
		o=$(out R8-remote); raw_remote -c rw -b empty "$DAEMON_ADDR:$AUTH_API" /api/v1/ping > "$o"
		[ "$(status_of "$o")" = 503 ]
		judge R8d "...TCP from the CLI host: 503" $? "$o"
	fi
	restore_good
	o=$(out R8-fix); st=$(tcp_ping rw "$o")
	[ "$st" = 200 ]
	judge R8e "...the file fixed: the next TCP request is answered, with no reload" $? "$o"

	# ---- A1: a file group or others may write -------------------------------------------------------------
	m=$(log_mark auth)
	chmod g+w "$SACC"
	o=$(out A1a-ping); st=$(tcp_ping rw "$o")
	o2=$(out A1a-log); log_since auth "$m" > "$o2"
	o3=$(out A1a-status); sroot auth config status -v > "$o3"
	[ "$st" = 200 ] && grep -q 'NOT loaded; the running policy is unchanged' "$o2" \
		&& grep -q 'writable by group or others' "$o2" && grep -q "chmod go-w $SACC" "$o3"
	judge A1a "policy in force, file made group-writable (no reload): the policy stays (200); log and config status give chmod go-w" $? "$o" "$o2" "$o3"
	m=$(log_mark auth)
	chmod g-w "$SACC"
	o=$(out A1b-ping); st=$(tcp_ping rw "$o")
	o2=$(out A1b-log); log_since auth "$m" > "$o2"
	o3=$(out A1b-status); sroot auth config status -v > "$o3"
	[ "$st" = 200 ] && grep -q 'access file loaded' "$o2" && ! grep -q 'chmod go-w' "$o3"
	judge A1b "...chmod go-w: loaded again at the next request, the error gone" $? "$o" "$o2" "$o3"
	daemon_stop auth
	chmod g+w "$SACC"
	daemon_start auth "$SA"
	o=$(out A1c-ping); st=$(tcp_ping rw "$o")
	o2=$(out A1c-status); sroot auth config status -v > "$o2"
	[ "$st" = 503 ] && grep -q 'CANNOT BE USED' "$o2" && grep -q "chmod go-w $SACC" "$o2"
	judge A1c "group-writable at start: TCP 503; config status: cannot be used, chmod go-w" $? "$o" "$o2"
	chmod g-w "$SACC"
	o=$(out A1d-ping); st=$(tcp_ping rw "$o")
	[ "$st" = 200 ]
	judge A1d "...chmod go-w: the next TCP request is answered, with no reload" $? "$o"

	# ---- A3 and R7: a broken file while a policy is in force ------------------------------------------------
	m=$(log_mark auth)
	echo 'clients: [' >> "$SACC"
	o=$(out A3a-ping); st=$(tcp_ping rw "$o")
	o2=$(out A3a-log); log_since auth "$m" > "$o2"
	[ "$st" = 200 ] && grep -q 'NOT loaded; the running policy is unchanged' "$o2"
	judge A3a "a broken file, no reload: the next request keeps the policy in force (200), the log says NOT loaded" $? "$o" "$o2"
	o=$(out R7-reload); sroot auth config reload > "$o"
	grep -q 'Access file NOT reloaded' "$o"
	judge R7a "...config reload: \"Access file NOT reloaded\", with the reason" $? "$o"
	if remote_or_skip R7b "the running policy is unchanged after the refused reload"; then
		o=$(out R7-ro); raw_remote -c ro -b cmd:list-zones "$DAEMON_ADDR:$AUTH_API" /api/v1/zone > "$o"
		[ "$(status_of "$o")" = 200 ]
		judge R7b "...the policy in force is unchanged (read-only certificate still reads)" $? "$o"
	fi
	m=$(log_mark auth)
	restore_good
	o=$(out A3c-ping); st=$(tcp_ping rw "$o")
	o2=$(out A3c-log); log_since auth "$m" > "$o2"
	[ "$st" = 200 ] && grep -q 'access file loaded' "$o2"
	judge A3c "...repaired: loaded at the next request" $? "$o" "$o2"

	# ---- A2: the file removed, then touched ------------------------------------------------------------------
	rm -f "$SACC"
	o=$(out A2a-ping); st=$(tcp_ping rw "$o")
	[ "$st" = 403 ] && grep -q "touch $SACC" "$o"
	judge A2a "the access file removed (no reload): the next request 403 with the touch line" $? "$o"
	echo 'clients: [' > "$SACC"
	o=$(out A3d-ping); st=$(tcp_ping rw "$o")
	[ "$st" = 503 ]
	judge A3d "no policy in force, then a broken file: 503" $? "$o"
	: > "$SACC"; chmod 0644 "$SACC"
	o=$(out A2b-ping); st=$(tcp_ping rw "$o")
	[ "$st" = 403 ] && flat "$o" | grep -q 'not an enabled client'
	judge A2b "an empty file: 403 for a pin it does not have" $? "$o"
	o=$(out A2c-update); sroot config update auth --cert > "$o"
	o2=$(out A2c-tcp); sroot --tcp auth ping > "$o2"
	[ "$(rc_of "$o")" = 0 ] && grep -q "$rpin" "$SACC" && [ "$(rc_of "$o2")" = 0 ] && grep -q 'pong (TLS, read-write, certificate ' "$o2"
	judge A2c "config update auth --cert enrols root again; --tcp ping works" $? "$o" "$o2"

	daemon_stop auth; daemon_stop imr
	[ "$CLIOK" = 1 ] && cli_helper clean > /dev/null 2>&1
	rm -rf "$VDIR"
}
