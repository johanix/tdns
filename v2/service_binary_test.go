/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */

package tdns

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A daemon's start-up check of service.binary (Johan, 2026-12-17): a WARN
// when it is not an absolute path, or names another program than the one
// running (symlinks resolved), or cannot be checked; an INFO when it is not
// set; nothing when it is the program running, through a symlink too.
func TestCheckServiceBinary(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "libexec", "tdns-auth")
	other := filepath.Join(dir, "libexec", "tdns-agent")
	for _, p := range []string{exe, other} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(dir, "bin", "tdns-auth")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, binary, exe string
		level             slog.Level
		msg               string // "" for nothing to say
		attrs             string
	}{
		{"the program running", exe, exe, slog.LevelInfo, "", ""},
		{"through a symlink", link, exe, slog.LevelInfo, "", ""},
		{"running through a symlink", exe, link, slog.LevelInfo, "", ""},
		{"another program", other, exe, slog.LevelWarn, "service.binary is not the program running this config",
			fmt.Sprint([]any{"service.binary", other, "running", exe})},
		{"not there", filepath.Join(dir, "nosuch", "tdns-auth"), exe, slog.LevelWarn, "service.binary is not the program running this config",
			fmt.Sprint([]any{"service.binary", filepath.Join(dir, "nosuch", "tdns-auth"), "running", exe})},
		{"relative", "libexec/tdns-auth", exe, slog.LevelWarn, "service.binary is not an absolute path",
			fmt.Sprint([]any{"service.binary", "libexec/tdns-auth"})},
		{"running program not known", exe, "", slog.LevelWarn, "service.binary cannot be checked: the path of the program running is not known",
			fmt.Sprint([]any{"service.binary", exe})},
		{"not set", "", exe, slog.LevelInfo, "service.binary is not set, so tdns-cli config add needs --command for this daemon",
			fmt.Sprint([]any{"running", exe})},
	} {
		level, msg, args := checkServiceBinary(tc.binary, tc.exe)
		if level != tc.level || msg != tc.msg || (tc.msg != "" && fmt.Sprint(args) != tc.attrs) {
			t.Errorf("%s: %v %q %v, want %v %q %s", tc.name, level, msg, args, tc.level, tc.msg, tc.attrs)
		}
	}
}

// An imr config whose service: block holds only binary: is valid: the
// service section, and its required name, is not validated for tdns-imr.
// For the other daemons a missing service.name is still refused.
func TestImrConfigWithOnlyServiceBinaryIsValid(t *testing.T) {
	saved := Globals.App.Type
	t.Cleanup(func() { Globals.App.Type = saved })
	dir := t.TempDir()
	cfg := filepath.Join(dir, "tdns-imr.yaml")
	body := "service:\n   binary: /usr/local/bin/tdns-imr\n" +
		"listeners:\n   addresses: [ 127.0.0.1:5353 ]\n   transports: [ do53 ]\n" +
		"imrengine:\n   active: true\n" +
		"log:\n   file: " + filepath.Join(dir, "tdns-imr.log") + "\n"
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	Globals.App.Type = AppTypeImr
	if err := ValidateConfig(nil, cfg); err != nil {
		t.Errorf("imr config with service.binary only: %v", err)
	}
	var c Config
	if _, _, _, err := decodeConfigFile(cfg, &c); err != nil || c.Service.Binary != "/usr/local/bin/tdns-imr" {
		t.Errorf("decoded service.binary %q (%v), want /usr/local/bin/tdns-imr", c.Service.Binary, err)
	}
	// The service section as the other daemons' validation takes it: a
	// missing name is refused.
	if _, err := ValidateBySection(&c, map[string]interface{}{"service": c.Service}, cfg); err == nil || !strings.Contains(err.Error(), "Name") {
		t.Errorf("service section with no name: %v, want the refusal of a missing name", err)
	}
}
