/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package discovery

import (
	"fmt"
	"io"
	"math/big"
	"strings"
)

// Summary is what the first line of the report says came of discovery.
func (r *Result) Summary() string {
	if r.Outcome != "" {
		return r.Outcome
	}
	total := fmt.Sprintf("%d endpoints", len(r.Endpoints))
	if len(r.Endpoints) == 1 {
		total = "1 endpoint"
	}
	// A list says what it listed, a signal for udp alone too.
	if r.cfg.List {
		if r.Type == Resolver {
			return "listed: " + total + ", not judged"
		}
		return "listed: " + total
	}
	if r.UDPOnly {
		return "signal: udp only"
	}
	n := 0
	for _, e := range r.Endpoints {
		if e.Verdict == Unverified {
			n++
		}
	}
	switch {
	case n == 0:
		return "ok: " + total
	case r.cfg.Strict:
		flag := r.cfg.StrictFlag
		if flag == "" {
			flag = "strict"
		}
		return fmt.Sprintf("%d of %s refused (%s)", n, total, flag)
	}
	return fmt.Sprintf("warning: %d of %s unverified", n, total)
}

// Warning is the line that says the target stays with udp, and why; "" when
// it does not.
func (r *Result) Warning() string {
	if r.Outcome == "" {
		return ""
	}
	who := r.Target
	if r.Type != "" {
		who = string(r.Type) + " " + who
	}
	sep := ", "
	if strings.Contains(r.Outcome, ";") {
		sep = "; "
	}
	return who + ": " + r.Outcome + sep + "staying with udp"
}

// Percent is each endpoint's share of the target's queries, in percent and
// rounded, in the order of Endpoints. It counts in big integers: Share is a
// plain field, and summing or scaling large shares would overflow an int.
func (r *Result) Percent() []int {
	total := new(big.Int)
	for _, e := range r.Endpoints {
		total.Add(total, big.NewInt(int64(e.Share)))
	}
	out := make([]int, len(r.Endpoints))
	if total.Sign() <= 0 {
		return out
	}
	half := new(big.Int).Rsh(total, 1)
	hundred := big.NewInt(100)
	for i, e := range r.Endpoints {
		v := big.NewInt(int64(e.Share))
		v.Mul(v, hundred).Add(v, half).Quo(v, total)
		out[i] = int(v.Int64())
	}
	return out
}

// fit writes line, within 72 columns where it can: a line that is wider is
// broken after the last of seps that fits, and the rest goes on a line of its
// own, indented by indent.
func fit(w io.Writer, line, indent string, seps ...string) {
	if len(line) > 72 {
		cut := -1
		for _, sep := range seps {
			cut = max(cut, strings.LastIndex(line[:72], sep))
		}
		if cut > 0 {
			fmt.Fprintln(w, line[:cut+1])
			fmt.Fprintln(w, indent+line[cut+2:])
			return
		}
	}
	fmt.Fprintln(w, line)
}

// fitPair writes first and rest on one line when that fits in 72 columns,
// else rest on a line of its own, indented by indent.
func fitPair(w io.Writer, first, rest, indent string) {
	if len(first)+1+len(rest) <= 72 {
		fmt.Fprintln(w, first+" "+rest)
		return
	}
	fmt.Fprintln(w, first)
	fmt.Fprintln(w, indent+rest)
}

// Print writes what was found: the type and the summary first, then a line
// per question asked, in List mode the answer records, a line per endpoint with its share of the target's
// queries (and for doh its path and HTTP versions), what was left out, and
// the warning if the target stays with udp.
// All within 72 columns: a line that is wider still, which takes a long
// name, is broken (wrap72).
func (r *Result) Print(w io.Writer) {
	var b strings.Builder
	r.print(&b)
	wrap72(w, b.String())
}

// wrap72 writes text, breaking each line wider than 72 columns at the last
// space that fits, else after the last dot, so that a long name is broken
// between its labels, else at column 72. The rest goes on, indented two
// more than the line, until it fits.
func wrap72(w io.Writer, text string) {
	if text == "" {
		return
	}
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		indent := line[:len(line)-len(strings.TrimLeft(line, " "))] + "  "
		for len(line) > 72 {
			var rest string
			if cut := strings.LastIndex(line[:72], " "); cut > len(indent) {
				line, rest = line[:cut], line[cut+1:]
			} else if cut := strings.LastIndex(line[:72], "."); cut > len(indent) {
				line, rest = line[:cut+1], line[cut+1:]
			} else {
				line, rest = line[:72], line[72:]
			}
			fmt.Fprintln(w, line)
			line = indent + rest
		}
		fmt.Fprintln(w, line)
	}
}

func (r *Result) print(w io.Writer) {
	head := "discover " + r.Target + ": "
	if r.Type != "" {
		head += string(r.Type) + " (" + r.Why + "): "
	}
	fitPair(w, strings.TrimSuffix(head, " "), r.Summary(), "  ")
	for _, a := range r.Asked {
		// The question holds no ": ", the outcome may.
		q, outcome, _ := strings.Cut(a, ": ")
		fitPair(w, "  "+q+":", outcome, "      ")
	}
	if r.cfg.List && len(r.Records) > 0 {
		fmt.Fprintln(w, "  records:")
		for _, rec := range r.Records {
			fmt.Fprintln(w, "    "+oneSpace(rec))
		}
	}
	pct := r.Percent()
	for i, e := range r.Endpoints {
		line := fmt.Sprintf("  %s %s %d%%", e.Transport, e.Addr(), pct[i])
		if e.Weight >= 0 {
			line += fmt.Sprintf(" weight %d", e.Weight)
		}
		if e.Verdict != "" {
			line += " " + string(e.Verdict)
		}
		var more []string
		if e.Transport != KindUDP && e.Transport != KindTCP {
			more = append(more, e.SNI, e.DoHPath, strings.Join(e.HTTP, ","))
		}
		for _, m := range more {
			if m == "" {
				continue
			}
			if len(line)+1+len(m) > 72 {
				fmt.Fprintln(w, line)
				line = "     "
			}
			line += " " + m
		}
		fmt.Fprintln(w, line)
		if e.Note != "" {
			note := e.Note
			if len(note) > 66 {
				note = note[:63] + "..."
			}
			fmt.Fprintf(w, "      %s\n", note)
		}
	}
	if len(r.Ignored) > 0 {
		line := "  ignored:"
		for i, x := range r.Ignored {
			if i > 0 {
				line += ","
			}
			if len(line)+1+len(x) > 72 {
				fmt.Fprintln(w, line)
				line = "   "
			}
			line += " " + x
		}
		fmt.Fprintln(w, line)
	}
	if wl := r.Warning(); wl != "" {
		fit(w, wl, "  ", "; ", ", ")
	}
}

// oneSpace is rec, a record as text, with each run of blanks between its
// fields made one space. Blanks inside a quoted value are its data and are
// kept, as is an escaped character (\" or \ ) anywhere.
func oneSpace(rec string) string {
	var b strings.Builder
	quoted, blank := false, false
	for i := 0; i < len(rec); i++ {
		c := rec[i]
		if !quoted && (c == ' ' || c == '\t') {
			blank = true
			continue
		}
		if blank && b.Len() > 0 {
			b.WriteByte(' ')
		}
		blank = false
		switch {
		case c == '\\' && i+1 < len(rec):
			b.WriteByte(c)
			i++
			c = rec[i]
		case c == '"':
			quoted = !quoted
		}
		b.WriteByte(c)
	}
	return b.String()
}
