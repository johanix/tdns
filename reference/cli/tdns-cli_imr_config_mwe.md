## tdns-cli imr config mwe

Generate a minimal working example config (+ cert) for tdns-imr

### Synopsis

Generate a Minimal Working Example configuration for tdns-imr.

Writes a single self-contained YAML to <dir>/tdns-imr.yaml, or, for an extra
instance, to the config-file: of its apiservers entry. If that file already
exists the MWE goes to <file>.mwe instead. A self-signed
cert/key pair, named after the config file (<dir>/certs/tdns-imr.crt and
.key), is generated unless one is already there. The
resolver listens on IPv4 and IPv6 localhost; DNSSEC validation is disabled so it
resolves out of the box (the config shows, commented, how to turn it into a
validating resolver). The generated tree passes `tdns-cli imr config check`.

An extra instance (tdns-cli imr2 config mwe) needs a config-file: on its entry,
or --dir: without either the only name there is to write is the canonical
resolver's tdns-imr.yaml.

"tdns-cli config mwe --role imr" does this too, for the canonical
resolver, and adds the entry.

```
tdns-cli imr config mwe [flags]
```

### Options

```
      --dir string   base directory for the generated config and cert (for an extra instance the default is the directory of its config-file:) (default "/etc/tdns")
  -h, --help         help for mwe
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

* [tdns-cli imr config](tdns-cli_imr_config.md)	 - Validate or generate a tdns-imr configuration

