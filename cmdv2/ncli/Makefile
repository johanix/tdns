PROG:=tdns-ncli

# CGO for the same reason tdns-cli needs it: sqlite, for the --offline
# keystore commands.
GO:=CGO_ENABLED=1 go
include ../../utils/Makefile.common

# Shared ALGREPO cache + per-app libs fragment (empty for metadata-only cli).
-include ../algs-env.mk
-include algs-libs.mk

.PHONY: clean install

# /usr/local/bin, alongside tdns-cli rather than replacing it: for the whole
# parallel-running period both binaries are installed and either may be used.
# See docs/2026-09-07-cli-multi-instance-design.md.
install:
	install -s -b -c ${PROG} /usr/local/bin/

# No "pkg" target here on purpose: tdns-ncli ships inside the tdns-cli package,
# whose recipe (in ../../utils/Makefile.common) builds and installs this
# directory before packing. A "pkg" alias here would build that same package
# from a directory that cannot say whether tdns-cli itself is current.

clean:
	rm -f $(PROG)
	find . -type f -name '*~' -delete
