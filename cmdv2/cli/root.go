/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	tdns "github.com/johanix/tdns/v2"
	cli "github.com/johanix/tdns/v2/cli"
	_ "github.com/johanix/tdns/v2/core" // Import for RR type registration (CHUNK, etc.)
)

var cfgFile, cfgFileUsed string
var LocalConfig string
var showVersion bool // --version : print version + supported algorithms, then exit

// rootCmd is named after the binary as it was run, as the advice is
// (cli.ToolName, $0): a tdns-cli renamed foobar says foobar in its usage
// lines too. The base name, as a shell completes it.
var rootCmd = &cobra.Command{
	Use:   filepath.Base(cli.ToolName),
	Short: cli.ToolName + " manages the TDNS daemons, several instances of one included",
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		// --version is answered before any config/API setup: it reports what
		// this binary knows, in-process, and exits.
		if showVersion {
			tdns.PrintVersionAndExit()
		}
		tdns.SetupCliLogging()
		// keys generate (root-level), gen-docs (offline doc generator),
		// show-cmds (pure introspection of the in-memory command tree) and
		// the cert PKI subtree (offline provisioning; cert init reads the
		// server config via its own --serverconfig flag) do not need
		// config or API. Neither does "config add|update|list": they read and
		// edit the CLI config themselves, and "config add" is how it gets
		// created.
		if isRootKeysCommand(cmd) || cmd.Name() == "gen-docs" ||
			cmd.Name() == cli.ShowCmdsName || isCertCommand(cmd) ||
			cli.IsCliConfigCmd(cmd) {
			return
		}
		// --daemon-config names the daemon (the client commands, config
		// reload): on a host where root has no CLI config yet, they run
		// without one.
		if cli.NoCliConfigNeeded(cmd, cliConfigPath()) {
			return
		}
		initConfig(cmd)
		initApi()
	},
	// tdns-cli has no default action; with no subcommand it prints help.
	// (--version is handled in PersistentPreRun above, which Cobra runs
	// before this Run even for the bare root command, so there is no need
	// to re-check showVersion here.)
	Run: func(cmd *cobra.Command, args []string) {
		_ = cmd.Help()
	},
}

// wireInstances adds one command tree per extra daemon instance named in the
// CLI config, and reports any entry it declined to wire.
//
// This runs from Execute rather than from an init() because it needs the
// config, and it runs BEFORE rootCmd.Execute because an instance name is a
// command WORD: cobra resolves the command path in Find(), which happens
// before PersistentPreRun, where the config is normally loaded. A tree that
// does not exist by then cannot be routed to.
//
// The read is deliberately best-effort (see cli.EarlyApiServers): commands
// that need no config at all -- util keys generate, gen-docs, the cert subtree
// -- must keep working with no config file present, and at this point we do
// not yet know which command was typed. The authoritative config load, with
// real error reporting, still happens in PersistentPreRun. args are the
// command-line arguments, without the program name.
func wireInstances(args []string) {
	// cobra adds "help" and "completion" lazily, during Execute -- i.e. after
	// this runs. Force them in first so the collision check below can see
	// them: an instance named "help" would otherwise be accepted here and
	// then fight cobra's own command. Both initialisers are idempotent, so
	// Execute re-running them is harmless.
	rootCmd.InitDefaultHelpCmd()
	rootCmd.InitDefaultCompletionCmd()

	cfgPath := cli.ConfigPathFromArgs(args)
	warnings := cli.WireInstanceTrees(rootCmd, cli.EarlyApiServers(cfgPath))
	// The CLI config commands (config add|update|list|check) report on the
	// entries themselves, each problem once: the wiring's warnings would say
	// it twice.
	if c, _, err := rootCmd.Find(args); err == nil && cli.IsCliConfigCmd(c) {
		return
	}
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "%s: %s\n", cli.ToolName, w)
	}
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	prepareTree(os.Args[1:])
	cobra.CheckErr(rootCmd.Execute())
}

// ExecuteContext adds all child commands to the root command and sets flags appropriately.
// This is called by main.main() with a context for signal handling.
func ExecuteContext(ctx context.Context) {
	prepareTree(os.Args[1:])
	cobra.CheckErr(rootCmd.ExecuteContext(ctx))
}

// prepareTree completes the command tree before it runs, for the
// command-line arguments args (without the program name). Execute and
// ExecuteContext call it, and so does the test of the binary's tree.
func prepareTree(args []string) {
	// Instance trees first, so show-cmds (attached below) sees them: it
	// introspects the in-memory command tree, and a tree wired afterwards
	// would be missing from its output.
	wireInstances(args)
	// Attached here rather than from an init(): the command tree is wired up
	// by init()s spread over several files in two packages, and show-cmds
	// must not be attached until all of them have run.
	cli.AttachShowCmds(rootCmd)
	// Last, on the whole tree: an unknown subcommand is an error (exit 1),
	// not the parent's help.
	cli.RejectUnknownSubcommands(rootCmd)
}

// isRootKeysCommand returns true if cmd is the no-config "keys" subtree
// (e.g. keys generate). Those commands do not require config or API.
// Two accepted ancestries:
//   - legacy: tdns-cli keys ...
//   - current: tdns-cli util keys ...   (moved under 'util' in the
//     CLI restructure; same no-config semantics).
//
// isCertCommand returns true inside the root-level "cert" subtree — the
// offline PKI provisioning commands, which must work with no daemon, no
// tdns-cli config, and no API.
//
// Both look for the root as the command with no parent, not by its name: a
// binary is renamed now and then, and a check that still named the old root
// would demand a CLI config of every cert command.
func isCertCommand(cmd *cobra.Command) bool {
	for c := cmd; c != nil; c = c.Parent() {
		if c.Name() == "cert" && c.HasParent() && !c.Parent().HasParent() {
			return true
		}
	}
	return false
}

func isRootKeysCommand(cmd *cobra.Command) bool {
	for c := cmd; c != nil; c = c.Parent() {
		if c.Name() != "keys" {
			continue
		}
		p := c.Parent()
		if p == nil {
			return false
		}
		if !p.HasParent() {
			return true
		}
		gp := p.Parent()
		return p.Name() == "util" && gp != nil && !gp.HasParent()
	}
	return false
}

func init() {
	// One "Error:" per error: cobra would print a command's error itself,
	// and cobra.CheckErr in Execute prints it again.
	rootCmd.SilenceErrors = true

	// Config/API init moved to rootCmd.PersistentPreRun (skipped for root-level "keys")

	// Catalog zone management lives under 'auth' — catalog zones are an
	// auth-daemon concern (RFC 9432 catalog zones served by tdns-auth).
	cli.AuthCmd.AddCommand(cli.CatalogCmd)

	// "config add|update|list|check|mwe": maintain the CLI config's
	// apiservers: list, and generate a Minimal Working Example of a daemon
	// of each role with a generator. Attached here, before wireInstances
	// runs, so an instance named "config" is refused as the collision it is.
	rootCmd.AddCommand(cli.NewCliConfigCmd(cli.AuthMweGenerator(), cli.AgentMweGenerator(), cli.ImrMweGenerator()))

	// "client init": the operator's own certificate. And each daemon's
	// "client ..." subtree, which has the daemon change its access file
	// (over its local socket). Added to
	// the canonical trees here, not in the shared cli package, so
	// tdns-oldcli and tdns-imr's own shell are unchanged; the instance
	// trees get theirs from their factories.
	rootCmd.AddCommand(cli.NewClientTopCmd())
	cli.AuthCmd.AddCommand(cli.NewClientCmd("auth"))
	cli.AgentCmd.AddCommand(cli.NewClientCmd("agent"))
	cli.ImrCmd.AddCommand(cli.NewClientCmd("imr"))

	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "",
		fmt.Sprintf("config file (default is %s)", cli.DefaultCliConfigFile))
	rootCmd.PersistentFlags().BoolVar(&showVersion, "version", false, "print version and supported algorithms, then exit")
	rootCmd.PersistentFlags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "zone name")
	rootCmd.PersistentFlags().StringVarP(&tdns.Globals.ParentZone, "pzone", "Z", "", "parent zone name")

	rootCmd.PersistentFlags().BoolVarP(&tdns.Globals.Debug, "debug", "d",
		false, "debug output")
	rootCmd.PersistentFlags().BoolVarP(&tdns.Globals.Verbose, "verbose", "v",
		false, "verbose output")
	rootCmd.PersistentFlags().BoolVarP(&tdns.Globals.ShowHeaders, "headers", "H",
		false, "show headers")
	rootCmd.PersistentFlags().BoolVar(&cli.ForceTCP, "tcp", false,
		"reach daemons over TCP even where their local admin socket can be used")
}

// cliConfigPath is the CLI config this run reads: --config, else the
// default.
func cliConfigPath() string {
	if cfgFile != "" {
		return cfgFile
	}
	return cli.DefaultCliConfigFile
}

// initConfig reads in config file and ENV variables if set.
func initConfig(cmd *cobra.Command) {
	// The file the pre-run check looked at, so the two cannot differ.
	viper.SetConfigFile(cliConfigPath())

	viper.AutomaticEnv() // read in environment variables that match

	// If a config file is found, read it in.
	if err := viper.ReadInConfig(); err == nil {
		if tdns.Globals.Verbose {
			fmt.Fprintln(os.Stderr, "Using config file:", viper.ConfigFileUsed())
		}
		cfgFileUsed = viper.ConfigFileUsed()
	} else {
		if os.IsNotExist(err) {
			// On a host where nobody has run config add yet the file does
			// not exist. Say how to make it, for the daemon the command is
			// for, and with --config if one was given: the advice has to
			// create the file that is missing. A refusal, not a log line.
			fmt.Fprintf(os.Stderr, "Error: %s\n", cli.MissingCliConfig(cmd, cliConfigPath()))
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "Error: cannot load the CLI config %s: %v\n", viper.ConfigFileUsed(), err)
		os.Exit(1)
	}

	// Expand any top-level "include:" directives. viper has no native
	// include support, so each listed file is merged in turn. This is a
	// single-level (non-recursive) shim: an included file's own
	// "include:" is not processed. Relative paths resolve against the
	// main config file's directory. Used e.g. to pull algorithm
	// enrichment data in from a shareable /etc/tdns/algorithms.yaml,
	// keeping it out of this host-local, secret-bearing config.
	//
	// Through the shared expander so this reader accepts exactly what the
	// daemon's loader accepts. The loop that used to live here read the list
	// with GetStringSlice, which sees only the bare-string form (#452).
	if err := tdns.MergeViperIncludes(viper.GetViper(), cfgFileUsed); err != nil {
		log.Fatalf("Error in config %s: %v", cfgFileUsed, err)
	}

	LocalConfig = viper.GetString("cli.localconfig")
	if LocalConfig != "" {
		_, err := os.Stat(LocalConfig)
		if err != nil {
			if !os.IsNotExist(err) {
				log.Fatalf("Error stat(%s): %v", LocalConfig, err)
			}
			// File doesn't exist - do not set config file or merge
		} else {
			// File exists - set config file and merge it
			viper.SetConfigFile(LocalConfig)
			if err := viper.MergeInConfig(); err != nil {
				log.Fatalf("Error merging in local config from '%s'", LocalConfig)
			} else {
				if tdns.Globals.Verbose {
					fmt.Printf("Merging in local config from '%s'\n", LocalConfig)
				}
			}
		}
	}

	cli.ValidateConfig(nil, cfgFileUsed) // will terminate on error
	if err := viper.Unmarshal(&cconf); err != nil {
		log.Fatalf("FATAL: viper.Unmarshal failed to parse config: %v", err)
	}
	cconf.File = cliConfigPath()
}

var cconf cli.CliConf

func initApi() {
	if err := cli.InitApiClients(&cconf); err != nil {
		log.Fatalf("FATAL: %v", err)
	}
}
