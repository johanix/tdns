PROG:=tdns-cli

# We need CGO because we now need sqlite also in tdns-cli
# GO:=GOOS=$(GOOS) CGO_ENABLED=1 go
GO:=CGO_ENABLED=1 go
include ../../utils/Makefile.common

# Shared ALGREPO cache + per-app libs fragment (empty for metadata-only cli).
#   tdns-genalgs --algrepo=<dnssec-algorithms root> --list=algs.list --out=.
-include ../algs-env.mk
-include algs-libs.mk

.PHONY: clean install docs pkg

install:
	install -s -b -c ${PROG} /usr/local/bin/

# NetBSD binary package; rule and rationale in ../../utils/Makefile.common.
# This one also ships dog and tdns-cli-legacy, and builds and installs ../dog
# and ../cli-legacy to get them.
pkg:	pkg_tdns_cli

# Regenerate the generated CLI reference (reference/cli/*.md) from the live
# cobra command tree. Output is stable (no auto-gen date footer), so re-running
# is a no-op diff unless the command tree actually changed -- which makes it
# usable as a CI drift check: `make docs && git diff --exit-code reference/cli`.
#
# --config names a file that does not exist: tdns-cli reads its CLI config
# before cobra runs, to add a command tree per extra instance, and the
# reference must not document the instances of the host it is made on.
docs: $(PROG)
	./$(PROG) --config /nonexistent/tdns-cli.yaml gen-docs --dir ../../reference/cli

clean:
	rm -f $(PROG)
	find . -type f -name '*~' -delete

