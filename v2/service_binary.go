/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */

package tdns

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
)

// checkServiceBinary is what a daemon says at start about service.binary,
// binary, the program its config says runs it (Johan, 2026-12-17), given
// exe, the program that is running ("" when os.Executable could not say):
// its level, its message and the message's attributes. The daemon does not
// run binary, and never refuses to start over it: tdns-cli config add
// writes it as the entry's command:, the program daemon start and restart
// run, so a config whose binary is not the program running it gets that
// entry wrong.
//
//   - set, and not an absolute path: WARN; no path is taken relative to
//     wherever the daemon was started from;
//   - set, and another program than exe, both with their symlinks
//     resolved (filepath.EvalSymlinks; a path that does not resolve, as
//     one that is not there, is compared as written): WARN, naming both;
//   - set, and exe not known: WARN, as it cannot be checked;
//   - not set: INFO, as nothing is wrong with the daemon; only config add
//     needs --command for it;
//   - set, and exe: msg is "", nothing to say.
func checkServiceBinary(binary, exe string) (level slog.Level, msg string, args []any) {
	switch {
	case binary == "":
		args = []any{}
		if exe != "" {
			args = append(args, "running", exe)
		}
		return slog.LevelInfo, "service.binary is not set, so tdns-cli config add needs --command for this daemon", args
	case !filepath.IsAbs(binary):
		return slog.LevelWarn, "service.binary is not an absolute path", []any{"service.binary", binary}
	case exe == "":
		return slog.LevelWarn, "service.binary cannot be checked: the path of the program running is not known", []any{"service.binary", binary}
	case resolvedProgram(binary) != resolvedProgram(exe):
		return slog.LevelWarn, "service.binary is not the program running this config", []any{"service.binary", binary, "running", exe}
	}
	return slog.LevelInfo, "", nil
}

// resolvedProgram is path with its symlinks resolved, or cleaned when they
// do not resolve (path is not there): for checkServiceBinary's comparison.
func resolvedProgram(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real
	}
	return filepath.Clean(path)
}

// logServiceBinary logs checkServiceBinary's verdict on binary, the
// service.binary of the config cfgfile, against the program running.
func logServiceBinary(binary, cfgfile string) {
	exe, err := os.Executable()
	if err != nil {
		exe = ""
	}
	level, msg, args := checkServiceBinary(binary, exe)
	if msg == "" {
		return
	}
	lgConfig.Log(context.Background(), level, msg, append(args, "config", cfgfile)...)
}
