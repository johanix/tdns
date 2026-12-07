# tdns-cli

The management CLI for the TDNS daemons: tdns-auth (and tdns-signer),
tdns-agent, tdns-imr and tdns-scanner (whose daemon is built from
tdns-apps), including several instances of one daemon, each reached by a
command word of its own. It reads `/etc/tdns/tdns-cli.yaml`,
which `tdns-cli config add` builds from the daemons' own config files;
`tdns-cli.sample.yaml` is a sample.

```sh
make            # build tdns-cli
make install    # install it in /usr/local/bin
make pkg        # the NetBSD package: tdns-cli, dog and tdns-cli-legacy
make docs       # regenerate reference/cli from the command tree
```

This directory holds the binary's root, its wiring and its tests. The
commands themselves are in the shared package `v2/cli`. The previous
tdns-cli, which knows one instance of each daemon, is built in
`../cli-legacy` as `tdns-cli-legacy`.

Documentation: [tdns-cli](../../guide/app-tdns-cli.md) and
[Driving several instances of one daemon](../../guide/multi-instance-cli.md).
