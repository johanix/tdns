/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */

package tdns

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"gopkg.in/natefinch/lumberjack.v2"
	"gopkg.in/yaml.v3"
)

var (
	defaultLevel    = new(slog.LevelVar) // default: Info
	subsystemLevels = map[string]*slog.LevelVar{}
	subsystemMu     sync.RWMutex
	logWriter       io.Writer // the underlying lumberjack (or stdout) writer
)

// parseLogConfFromFile reads the supplied config file and extracts ONLY the
// top-level log: section. It does not resolve !include directives or any
// other config structure — the log: block must live at the top level of
// the main config file. Returns an explicit error if the log: section is
// missing or log.file is empty, so misconfiguration cannot silently fall
// back to default behaviour.
//
// See tdns/docs/2026-05-27-early-logging-setup.md for design rationale.
func parseLogConfFromFile(cfgfile string) (LogConf, error) {
	data, err := os.ReadFile(cfgfile)
	if err != nil {
		return LogConf{}, fmt.Errorf("read config %q: %w", cfgfile, err)
	}
	// Pointer field: distinguishes "no log: section at all" from
	// "log: section present but zero-valued".
	var raw struct {
		Log *LogConf `yaml:"log"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return LogConf{}, fmt.Errorf("parse log section of %q: %w", cfgfile, err)
	}
	if raw.Log == nil {
		return LogConf{}, fmt.Errorf(
			"no log: section found at the top level of %q\n\n"+
				"  The log: block is REQUIRED and MUST live at the top level\n"+
				"  of the main config file. It cannot be hidden inside an\n"+
				"  included file — SetupLogging runs before include\n"+
				"  resolution, so an included log: block would be invisible\n"+
				"  and logging would silently fall back to defaults.\n\n"+
				"  Move the log: block into %q and retry.",
			cfgfile, cfgfile)
	}
	if raw.Log.File == "" {
		return LogConf{}, fmt.Errorf(
			"log.file is empty in %q (log: section found but log.file is required)",
			cfgfile)
	}
	if err := raw.Log.Validate(); err != nil {
		return LogConf{}, fmt.Errorf("%s: %w", cfgfile, err)
	}
	return *raw.Log, nil
}

// Log rotation when the log: section does not set it (#974).
const (
	defaultLogMaxSize    = 20 // MB
	defaultLogMaxBackups = 3
	defaultLogMaxAge     = 14 // days
)

// Validate refuses a rotation key that is set to zero or less. Lumberjack
// reads 0 as "no limit" (100 MB for max-size), which is not what a 0
// written in the config says.
func (lc LogConf) Validate() error {
	for _, k := range []struct {
		name string
		v    *int
	}{{"max-size", lc.MaxSize}, {"max-backups", lc.MaxBackups}, {"max-age", lc.MaxAge}} {
		if k.v != nil && *k.v <= 0 {
			return fmt.Errorf("log.%s is %d; it must be a positive number (leave it out for the default)", k.name, *k.v)
		}
	}
	return nil
}

// rotatingWriter returns a writer to file that rotates as lc says, with the
// default for a key lc does not set.
func (lc LogConf) rotatingWriter(file string) *lumberjack.Logger {
	orDefault := func(v *int, def int) int {
		if v == nil {
			return def
		}
		return *v
	}
	return &lumberjack.Logger{
		Filename:   file,
		MaxSize:    orDefault(lc.MaxSize, defaultLogMaxSize),
		MaxBackups: orDefault(lc.MaxBackups, defaultLogMaxBackups),
		MaxAge:     orDefault(lc.MaxAge, defaultLogMaxAge),
	}
}

// CheckLogConf is SetupLogging's check of the log: block of cfgfile, the
// main config file, without setting up logging: a daemon refuses to start
// on a file it refuses. For the CLI, which asks it before it starts or
// restarts a daemon on cfgfile.
func CheckLogConf(cfgfile string) (LogConf, error) {
	logConf, err := parseLogConfFromFile(cfgfile)
	if err != nil {
		return LogConf{}, err
	}

	// H27: Validate log file path
	logfile := filepath.Clean(logConf.File)
	if strings.Contains(logfile, "..") {
		return LogConf{}, fmt.Errorf("log file path must not contain directory traversal: %s", logfile)
	}
	return logConf, nil
}

// SetupLogging configures the slog-based logging system with lumberjack rotation.
// It also bridges the old log package so that existing log.Printf calls flow
// through slog to the same output.
//
// Reads the log: section directly from the supplied config file so it can be
// called BEFORE ParseConfig — that way ParseConfig and its hooks have a live
// logger to write to. Returns the parsed LogConf so callers can stash it if
// desired (the full ParseConfig will re-populate Conf.Log from the same input,
// so a caller that drops the return value is fine).
func SetupLogging(cfgfile string) (LogConf, error) {
	logConf, err := CheckLogConf(cfgfile)
	if err != nil {
		return LogConf{}, err
	}

	logWriter = logConf.rotatingWriter(filepath.Clean(logConf.File))

	// Parse default level from config (default: info)
	defaultLevel.Set(ParseLogLevel(logConf.Level))
	// Propagate the configured default level to subsystem loggers
	// created before SetupLogging ran. getOrCreateLevel snapshots
	// the default level at creation, so without this they would keep
	// the previous Info default even when log.level says otherwise.
	// Subsystems listed in log.subsystems keep their configured level:
	// they are applied below, after the conn-retry default.
	subsystemMu.RLock()
	for name, lv := range subsystemLevels {
		if _, listed := logConf.Subsystems[name]; !listed {
			lv.Set(defaultLevel.Level())
		}
	}
	subsystemMu.RUnlock()

	// Create the plain-format handler with source info
	handler := newPlainHandler(logWriter, defaultLevel, true)

	// Set as the default slog logger
	slog.SetDefault(slog.New(handler))

	// Bridge old log package through slog so existing log.Printf calls
	// go to the same lumberjack file with the same format.
	// Note: bridged messages appear at INFO level with no subsystem.
	bridgeLogger := slog.NewLogLogger(handler, slog.LevelInfo)
	log.SetOutput(bridgeLogger.Writer())
	log.SetFlags(0) // slog handles formatting; avoid double timestamps

	// Suppress noisy connection-retry logging by default (set to Error).
	// Can be overridden in config via subsystems: { "conn-retry": "debug" }
	SetSubsystemLevel("conn-retry", slog.LevelError)

	// Apply per-subsystem levels from config (may override defaults above)
	for name, levelStr := range logConf.Subsystems {
		SetSubsystemLevel(name, ParseLogLevel(levelStr))
	}

	return logConf, nil
}

// SetupCliLogging sets up logging for CLI commands.
// Default: no source info, no timestamps. Verbose/Debug: adds source info.
func SetupCliLogging() {
	logWriter = os.Stderr

	if Globals.Verbose {
		defaultLevel.Set(slog.LevelDebug)
	}
	if Globals.Debug {
		defaultLevel.Set(slog.LevelDebug)
	}

	addSource := Globals.Verbose || Globals.Debug
	handler := newPlainHandler(logWriter, defaultLevel, addSource)
	slog.SetDefault(slog.New(handler))

	// Bridge old log package
	bridgeLogger := slog.NewLogLogger(handler, slog.LevelInfo)
	log.SetOutput(bridgeLogger.Writer())
	log.SetFlags(0)
}

// Logger returns a *slog.Logger for the given subsystem. The subsystem gets
// its own level (defaulting to the global level). Call it freely — if the
// subsystem doesn't exist yet, it's created on first use.
func Logger(subsystem string) *slog.Logger {
	lv := getOrCreateLevel(subsystem)
	h := &subsystemHandler{
		subsystem: subsystem,
		level:     lv,
	}
	return slog.New(h).With("subsystem", subsystem)
}

// SetSubsystemLevel sets or updates the log level for a subsystem.
// Goroutine-safe (uses atomic LevelVar).
func SetSubsystemLevel(name string, level slog.Level) {
	lv := getOrCreateLevel(name)
	lv.Set(level)
}

// ParseLogLevel converts a string like "debug", "info", "warn", "error"
// to an slog.Level. Defaults to Info for unrecognized strings.
func ParseLogLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "info", "":
		return slog.LevelInfo
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// Fatal logs at Error level and exits. slog has no built-in Fatal.
func Fatal(msg string, args ...any) {
	slog.Error(msg, args...)
	os.Exit(1)
}

// getOrCreateLevel returns the LevelVar for a subsystem, creating it if needed.
func getOrCreateLevel(name string) *slog.LevelVar {
	subsystemMu.RLock()
	lv, ok := subsystemLevels[name]
	subsystemMu.RUnlock()
	if ok {
		return lv
	}

	subsystemMu.Lock()
	defer subsystemMu.Unlock()
	// Double-check after acquiring write lock
	if lv, ok = subsystemLevels[name]; ok {
		return lv
	}
	lv = new(slog.LevelVar)
	lv.Set(defaultLevel.Level()) // inherit current default
	subsystemLevels[name] = lv
	return lv
}

// --- subsystemHandler: filters by per-subsystem level ---

type subsystemHandler struct {
	subsystem string
	level     *slog.LevelVar
	preAttrs  []slog.Attr
}

func (h *subsystemHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level.Level()
}

func (h *subsystemHandler) Handle(ctx context.Context, r slog.Record) error {
	handler := slog.Default().Handler()
	r2 := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r2.AddAttrs(h.preAttrs...)
	r.Attrs(func(a slog.Attr) bool {
		r2.AddAttrs(a)
		return true
	})
	return handler.Handle(ctx, r2)
}

func (h *subsystemHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	combined := make([]slog.Attr, len(h.preAttrs)+len(attrs))
	copy(combined, h.preAttrs)
	copy(combined[len(h.preAttrs):], attrs)
	return &subsystemHandler{
		subsystem: h.subsystem,
		level:     h.level,
		preAttrs:  combined,
	}
}

func (h *subsystemHandler) WithGroup(name string) slog.Handler {
	// Groups are not used in our logging; return self unchanged.
	return h
}

// --- plainHandler: custom output format ---
// Produces: 12:34:56 file.go:42 [INFO/subsystem] message key=value

type plainHandler struct {
	writer    io.Writer
	level     *slog.LevelVar
	addSource bool
	mu        sync.Mutex
}

func newPlainHandler(w io.Writer, level *slog.LevelVar, addSource bool) *plainHandler {
	return &plainHandler{
		writer:    w,
		level:     level,
		addSource: addSource,
	}
}

func (h *plainHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level.Level()
}

func (h *plainHandler) Handle(_ context.Context, r slog.Record) error {
	var buf strings.Builder

	// Time
	if !r.Time.IsZero() {
		buf.WriteString(r.Time.Format("15:04:05"))
		buf.WriteByte(' ')
	}

	// Source file:line
	if h.addSource && r.PC != 0 {
		// Use runtime.CallersFrames to get the source
		frames := runtimeFrames(r.PC)
		if frames.File != "" {
			buf.WriteString(filepath.Base(frames.File))
			buf.WriteByte(':')
			fmt.Fprintf(&buf, "%d", frames.Line)
			buf.WriteByte(' ')
		}
	}

	// [LEVEL] or [LEVEL/subsystem]
	buf.WriteByte('[')
	buf.WriteString(r.Level.String())

	// Look for "subsystem" in attributes
	subsystem := ""
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "subsystem" {
			subsystem = a.Value.String()
			return false // stop iteration
		}
		return true
	})
	if subsystem != "" {
		buf.WriteByte('/')
		buf.WriteString(subsystem)
	}
	buf.WriteString("] ")

	// Message
	buf.WriteString(r.Message)

	// Remaining attributes (skip "subsystem" — already shown in bracket)
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "subsystem" {
			return true // skip
		}
		buf.WriteByte(' ')
		buf.WriteString(a.Key)
		buf.WriteByte('=')
		buf.WriteString(a.Value.String())
		return true
	})

	buf.WriteByte('\n')

	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.writer, buf.String())
	return err
}

func (h *plainHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &plainHandlerWithAttrs{
		parent: h,
		attrs:  attrs,
	}
}

func (h *plainHandler) WithGroup(name string) slog.Handler {
	// Groups are not used in our logging; pass through
	return h
}

// plainHandlerWithAttrs wraps plainHandler with pre-set attributes.
// This is needed because slog.Logger.With() calls handler.WithAttrs().
type plainHandlerWithAttrs struct {
	parent *plainHandler
	attrs  []slog.Attr
}

func (h *plainHandlerWithAttrs) Enabled(ctx context.Context, level slog.Level) bool {
	return h.parent.Enabled(ctx, level)
}

func (h *plainHandlerWithAttrs) Handle(ctx context.Context, r slog.Record) error {
	// Prepend our pre-set attrs to the record
	r2 := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r2.AddAttrs(h.attrs...)
	r.Attrs(func(a slog.Attr) bool {
		r2.AddAttrs(a)
		return true
	})
	return h.parent.Handle(ctx, r2)
}

func (h *plainHandlerWithAttrs) WithAttrs(attrs []slog.Attr) slog.Handler {
	combined := make([]slog.Attr, len(h.attrs)+len(attrs))
	copy(combined, h.attrs)
	copy(combined[len(h.attrs):], attrs)
	return &plainHandlerWithAttrs{
		parent: h.parent,
		attrs:  combined,
	}
}

func (h *plainHandlerWithAttrs) WithGroup(name string) slog.Handler {
	return h
}

// runtimeFrames extracts source file and line from a program counter.
type sourceInfo struct {
	File string
	Line int
}

func runtimeFrames(pc uintptr) sourceInfo {
	fs := runtime.CallersFrames([]uintptr{pc})
	f, _ := fs.Next()
	return sourceInfo{File: f.File, Line: f.Line}
}
