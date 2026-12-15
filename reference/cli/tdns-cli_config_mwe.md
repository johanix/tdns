## tdns-cli config mwe

Generate a minimal working example of a daemon, and add its entry

### Synopsis

Generate a Minimal Working Example of one daemon, and add its entry to
the CLI config. Roles with an MWE: auth, agent and imr.

The daemon config goes to <dir>/tdns-<role>-<name>.yaml with --name,
else to <dir>/tdns-<role>.yaml. Its certificate and key
(<dir>/certs/<stem>.crt and .key), its zones (<dir>/zones/<stem>/), its
database and its log are named after the file's stem (tdns-auth-test),
so two MWEs in one directory share no file.

Nothing is written unless all of these hold: the role has a generator;
the entry's name (--name, else the role) is valid and free, and does not
end in -access or cli (its file would read as an access file or a CLI
config); the daemon config does not exist yet, and neither it nor its
access file is the CLI config; an access file of its stem that is there
loads as one; <dir>, the directories of the daemon's certificate and
zones, and that of your client certificate can be made; no certificate
or key, the daemon's or yours, and no zone file is a symbolic link to
nothing; the CLI config's directory exists, the CLI config is not a
symbolic link to nothing, and the entry can be added to the file that
holds its apiservers: list (not one written inline, in flow style); and
no daemon config of the CLI config, or in <dir>, uses the ports. A CLI
config you may not read is replaced, for the ports, by the daemon
configs in its directory and in /etc/tdns. A refusal prints the command
that works: a free name, and free ports.

The daemon's access file is written with your client entry commented
out, named operator and with the pin of your client certificate, which
is made if you have none: network access is arranged, but off until you
enrol. An access file that is there already is kept, and the output
says what clients it lets in.

The entry is added as "config add --name" adds it, to the CLI config,
or to the include: file or cli.localconfig that holds its list. When
the CLI config cannot be written (as a user other than root, say, or
while another edit holds its lock), the files stay and the config add
command that completes the setup is printed.

Default ports (--api-port and --dns-port choose others):
   role       API    DNS
   auth      8989   5354
   agent     8987   5356
   imr       8080   5353

```
tdns-cli config mwe --role <role> [--name <name>] [flags]
```

### Options

```
      --api-port int   the daemon's API port (default: the role's)
      --dir string     directory of the files (default: /etc/tdns)
      --dns-port int   the daemon's DNS port (default: the role's)
  -h, --help           help for mwe
      --name string    the entry's name (default: the role)
      --role string    the daemon's role: auth, agent or imr
```

### Options inherited from parent commands

```
      --config string   config file (default is /etc/tdns/tdns-cli.yaml)
  -d, --debug           debug output
  -H, --headers         show headers
  -Z, --pzone string    parent zone name
      --tcp             reach daemons over TCP even where their local admin socket can be used
  -v, --verbose         verbose output
      --version         print version and supported algorithms, then exit
  -z, --zone string     zone name
```

### SEE ALSO

* [tdns-cli config](tdns-cli_config.md)	 - Maintain the CLI's own list of daemons and instances

