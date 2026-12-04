# Running a tdns daemon under systemd

A tdns daemon runs fine as root. Under systemd it is better run as a user
of its own, in a unit that lets it write only its own directories. This page shows such a unit for tdns-auth
(the other daemons are the same with their names) and where each file the
daemon writes has to go.

## A unit

```ini
# /etc/systemd/system/tdns-auth.service
[Unit]
Description=tdns-auth authoritative nameserver
After=network-online.target
Wants=network-online.target

[Service]
User=tdns
Group=tdns
ExecStart=/usr/local/sbin/tdns-auth --config /etc/tdns/tdns-auth.yaml
Restart=on-failure
RestartSec=5s
# The daemon's own directories, owned by tdns: the only ones it may write.
StateDirectory=tdns              # /var/lib/tdns
StateDirectoryMode=0750
LogsDirectory=tdns               # /var/log/tdns
RuntimeDirectory=tdns            # /run/tdns: the local admin socket
RuntimeDirectoryMode=0700        # the daemon refuses a socket directory others can enter
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict             # everything else, /etc included, read-only
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
UMask=0027

[Install]
WantedBy=multi-user.target
```

`/etc/tdns` stays root's (`root:root 0755`, the config `root:tdns 0640`).
The daemon reads its config there and can change none of it.

## What the daemon writes, and where

Everything the daemon writes goes in its state directory, named in the
config:

```yaml
db:
   file:  /var/lib/tdns/tdns-auth.db
dynamiczones:
   configfile:     /var/lib/tdns/dynamic-zones.yaml
   zonedirectory:  /var/lib/tdns/zones
apiserver:
   access-file:  /var/lib/tdns/tdns-auth-access.yaml
log:
   file:  /var/log/tdns/tdns-auth.log
```

The same goes for any zone file of a zone the daemon changes (UPDATE, the
management API) and writes back.

**The access file.** By default it is next to the config, in
`/etc/tdns/tdns-auth-access.yaml`, which this daemon cannot write. It
replaces the file by writing a new one beside it and renaming it, so it has
to be able to write the **directory**. Owning the file is not enough. Put
the file in the state directory with `apiserver.access-file:`, as above,
and create it there for the daemon (as root):

```
touch /var/lib/tdns/tdns-auth-access.yaml
chown tdns:tdns /var/lib/tdns/tdns-auth-access.yaml
```

The chown is needed because a write keeps the file's owner and group, and
only root may give a file away. If you would rather find the file in
`/etc/tdns`, make `/etc/tdns/tdns-auth-access.yaml` a symlink to the file in
the state directory: the daemon writes the new file and its `.prev` next to
the file the link names.

A daemon that cannot write its access file still loads it. It says so in
its log at start, and `tdns-ncli` refuses `config add` and the `client`
commands with the fix before it changes anything.

**The API certificate.** With no `apiserver.certfile` and `keyfile`, the
daemon writes a self-signed pair to `certs/` next to its config at its first
start. This daemon cannot write there. It then serves no TCP API and says
why. Make the pair beforehand and name it in `certfile` and `keyfile`, with
the key readable by the daemon's group (`root:tdns 0640`). Clients check the
certificate pin, so a self-signed certificate is fine.

## Why not `ReadWritePaths=/etc/tdns`

It would fix the access file, but anyone who may write a directory may
replace every file in it, whoever owns the file. A daemon that can rewrite
`/etc/tdns` can replace its own config, including the socket, the listeners,
the access-file path and the certificates, and the next reload or restart
would load what it wrote. The access file is a smaller grant: a client in it
is at most read-write, never admin, and the daemon can already change
everything in its state directory, keys and zones included.

A drop-in for a directory of its own under `/etc` works too, if the access
file must live there:

```ini
# /etc/systemd/system/tdns-auth.service.d/access.conf
[Service]
ReadWritePaths=/etc/tdns/access
```

Create the directory first (`install -d -o tdns -g tdns -m 0700
/etc/tdns/access`): a path in `ReadWritePaths=` that does not exist stops
the unit from starting. Mounts are set up when the unit starts, so this
takes a restart, not a reload.
