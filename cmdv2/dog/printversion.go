/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/johanix/tdns/v2/algorithms"
)

// printVersion prints dog's version and the DNSSEC algorithms it knows, as
// the other tdns programs do (tdns.PrintVersionAndExit).
func printVersion(w io.Writer) {
	fmt.Fprintf(w, "%s version %s (built %s)\n", appName, appVersion, appDate)

	algs := algorithms.All()
	fmt.Fprintf(w, "\nSupported DNSSEC signature algorithms (%d):\n\n", len(algs))

	yn := func(b bool) string {
		if b {
			return "yes"
		}
		return "-"
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "  CODE\tNAME\tSIG(0)\tDNSSEC\tKSK\tZSK")
	for _, a := range algs {
		fmt.Fprintf(tw, "  %d\t%s\t%s\t%s\t%s\t%s\n",
			a.Number, a.Name, yn(a.ForSIG0), yn(a.ForDNSSEC), yn(a.ForKSK), yn(a.ForZSK))
	}
	tw.Flush()
}
