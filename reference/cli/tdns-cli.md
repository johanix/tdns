## tdns-cli

tdns-cli is a tool used to interact with the TDNS applications via a mgmt API

```
tdns-cli [flags]
```

### Options

```
      --config string   config file (default is /etc/tdns/tdns-cli.yaml)
  -d, --debug           debug output
  -H, --headers         show headers
  -h, --help            help for tdns-cli
  -Z, --pzone string    parent zone name
  -v, --verbose         verbose output
      --version         print version and supported algorithms, then exit
  -z, --zone string     zone name
```

### SEE ALSO

* [tdns-cli agent](tdns-cli_agent.md)	 - TDNS Agent commands
* [tdns-cli auth](tdns-cli_auth.md)	 - Interact with tdns-auth (authoritative) via API
* [tdns-cli cert](tdns-cli_cert.md)	 - Minimal internal PKI for XoT/TLS provisioning (private trust domains only)
* [tdns-cli completion](tdns-cli_completion.md)	 - Generate the autocompletion script for the specified shell
* [tdns-cli config](tdns-cli_config.md)	 - Maintain the CLI's own list of daemons and instances
* [tdns-cli imr](tdns-cli_imr.md)	 - Interact with tdns-imr via API
* [tdns-cli scanner](tdns-cli_scanner.md)	 - Interact with tdns-scanner via API
* [tdns-cli show-cmds](tdns-cli_show-cmds.md)	 - List the whole command tree below this command, one line per command
* [tdns-cli util](tdns-cli_util.md)	 - Daemon-agnostic utility commands (base32, jwt, generate, keys)
* [tdns-cli version](tdns-cli_version.md)	 - Print the version of the app, more or less verbosely

