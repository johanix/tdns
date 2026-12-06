PROG:=tdns-cli-legacy

# CGO for the same reason tdns-cli needs it: sqlite, for the --offline
# keystore commands.
GO:=CGO_ENABLED=1 go
include ../../utils/Makefile.common

# Shared ALGREPO cache + per-app libs fragment (empty for metadata-only cli).
-include ../algs-env.mk
-include algs-libs.mk

.PHONY: clean install

# /usr/local/bin, alongside tdns-cli: the old tdns-cli under a new name, kept
# while hosts move to the new one, which reads the same CLI config.
install:
	install -s -b -c ${PROG} /usr/local/bin/

# No "pkg" target here on purpose: tdns-cli-legacy ships inside the tdns-cli
# package, whose recipe (in ../../utils/Makefile.common) builds and installs
# this directory before packing.

clean:
	rm -f $(PROG)
	find . -type f -name '*~' -delete
