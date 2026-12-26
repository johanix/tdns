/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"os"
	"strings"
	"testing"

	"github.com/johanix/tdns/v2/dog"
)

// spellings are the options of dog.Options as a user types them, and as the
// documentation has them: with the "=" of the ones that must have a value.
//
// ProcessOptions refuses what is not in dog.Options, so an option cannot be
// added without being documented. `+time=`, `+tries=`, `+retry=` and `+adflag`
// were, once, and the guide documented `+OTS`, which dog rejects.
func spellings() []string {
	var all []string
	for _, o := range dog.Options {
		for _, name := range append([]string{o.Name}, o.Aliases...) {
			if o.Value != "" && o.Value[0] != '[' {
				name += "="
			}
			all = append(all, name)
		}
	}
	return all
}

// Every option in the table is one ProcessOptions actually accepts.
func TestDocumentedOptionsAreAccepted(t *testing.T) {
	for _, arg := range spellings() {
		if strings.HasSuffix(arg, "=") {
			arg += map[string]string{"+opcode=": "QUERY", "+er=": "agent.example.com"}[arg]
			if strings.HasSuffix(arg, "=") {
				arg += "600"
			}
		}
		if _, err := dog.ProcessOptions(map[string]string{}, strings.ToUpper(arg), arg); err != nil {
			t.Errorf("ProcessOptions(%q) rejected a documented option: %v", arg, err)
		}
	}
}

// And every option dog accepts appears in `dog -h` and in the guide, which is
// where the long form lives.
func TestAcceptedOptionsAreDocumented(t *testing.T) {
	texts := map[string]string{"dog -h": rootCmd.Long}
	if guide, err := readGuideAppDog(); err == nil {
		texts["guide/app-dog.md"] = guide
	} else {
		t.Logf("guide/app-dog.md not readable from here: %v", err)
	}
	for where, text := range texts {
		text = strings.ToLower(text)
		for _, arg := range spellings() {
			if !strings.Contains(text, arg) {
				t.Errorf("%q is accepted but does not appear in %s", arg, where)
			}
		}
	}
}

// readGuideAppDog finds guide/app-dog.md relative to this package. dog is its
// own Go module inside the tdns tree, so the guide is four levels up.
func readGuideAppDog() (string, error) {
	b, err := os.ReadFile("../../guide/app-dog.md")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// documentedValues are the arguments the help text and the guide spell out for
// the options that take an enumerated value. Each must be accepted.
//
// A separate list because the name-level checks cannot see them: `dog -h` said
// "+oots=opt_in|opt_out" for as long as +oots has existed, and the parser
// rejects opt_out as "presence-only (-03)". Documenting a value that does not
// work is the same defect as documenting an option that does not exist.
func TestDocumentedValuesAreAccepted(t *testing.T) {
	for _, arg := range []string{
		"+oots", "+oots=opt_in", "+oots=1",
		"+pr", "+pr=strict", "+pr=opportunistic", "+pr=none",
		"+privacy", "+privacy=strict", "+privacy=opportunistic", "+privacy=none",
		"+opcode=QUERY", "+opcode=NOTIFY", "+opcode=UPDATE",
		"+opcode=0", "+opcode=4", "+opcode=5",
		"+time=1", "+time=65535", "+tries=1", "+retry=0",
		"+bufsize=512", "+bufsize=4096", "+bufsiz=1232",
		"+discover=udp", "+discover=dot", "+discover=doq", "+discover=doh",
		"+discover=h3", "+discover=list",
	} {
		t.Run(arg, func(t *testing.T) {
			if _, err := dog.ProcessOptions(map[string]string{}, strings.ToUpper(arg), arg); err != nil {
				t.Errorf("ProcessOptions(%q) rejected a documented value: %v", arg, err)
			}
		})
	}
}

// The value the docs used to advertise and the parser never took.
func TestOotsOptOutIsRejected(t *testing.T) {
	if _, err := dog.ProcessOptions(map[string]string{}, "+OOTS=OPT_OUT", "+oots=opt_out"); err == nil {
		t.Error("+oots=opt_out was accepted; if OOTS gained an opt-out value, document it")
	}
	for _, f := range append([]string{"../../guide/app-dog.md"}, "dog.go") {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if strings.Contains(strings.ToLower(string(b)), "opt_in|opt_out") {
			t.Errorf("%s still advertises +oots=opt_in|opt_out", f)
		}
	}
}
