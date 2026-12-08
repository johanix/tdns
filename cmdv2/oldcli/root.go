/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	tdns "github.com/johanix/tdns/v2"
	cli "github.com/johanix/tdns/v2/cli"
	_ "github.com/johanix/tdns/v2/core" // Import for RR type registration (CHUNK, etc.)
)

var cfgFile, cfgFileUsed string
var LocalConfig string
var showVersion bool // --version : print version + supported algorithms, then exit

var rootCmd = &cobra.Command{
	Use:   "tdns-oldcli",
	Short: "tdns-oldcli is the previous tdns-cli: one instance per daemon",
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
		// config or API.
		if isRootKeysCommand(cmd) || cmd.Name() == "gen-docs" ||
			cmd.Name() == cli.ShowCmdsName || isCertCommand(cmd) {
			return
		}
		initConfig()
		initApi()
	},
	// No default action; with no subcommand it prints help.
	// (--version is handled in PersistentPreRun above, which Cobra runs
	// before this Run even for the bare root command, so there is no need
	// to re-check showVersion here.)
	Run: func(cmd *cobra.Command, args []string) {
		_ = cmd.Help()
	},
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	prepareTree()
	cobra.CheckErr(rootCmd.Execute())
}

// ExecuteContext adds all child commands to the root command and sets flags appropriately.
// This is called by main.main() with a context for signal handling.
func ExecuteContext(ctx context.Context) {
	prepareTree()
	cobra.CheckErr(rootCmd.ExecuteContext(ctx))
}

// prepareTree completes the command tree before it runs. Execute and
// ExecuteContext call it, and so does the test of the binary's tree.
func prepareTree() {
	// Attached here rather than from an init(): the command tree is wired up
	// by init()s spread over several files in two packages, and show-cmds
	// must not be attached until all of them have run.
	cli.AttachShowCmds(rootCmd)
	// cobra adds its completion command during Execute, after the walk
	// below: added here, it is in the tree the walk sees. Idempotent, so
	// Execute adding it again is harmless.
	rootCmd.InitDefaultCompletionCmd()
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

	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "",
		fmt.Sprintf("config file (default is %s)", tdns.DefaultCliCfgFile))
	rootCmd.PersistentFlags().BoolVar(&showVersion, "version", false, "print version and supported algorithms, then exit")
	rootCmd.PersistentFlags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "zone name")
	rootCmd.PersistentFlags().StringVarP(&tdns.Globals.ParentZone, "pzone", "Z", "", "parent zone name")

	rootCmd.PersistentFlags().BoolVarP(&tdns.Globals.Debug, "debug", "d",
		false, "debug output")
	rootCmd.PersistentFlags().BoolVarP(&tdns.Globals.Verbose, "verbose", "v",
		false, "verbose output")
	rootCmd.PersistentFlags().BoolVarP(&tdns.Globals.ShowHeaders, "headers", "H",
		false, "show headers")
}

// initConfig reads in config file and ENV variables if set.
func initConfig() {
	if cfgFile != "" {
		// Use config file from the flag.
		viper.SetConfigFile(cfgFile)
	} else {
		viper.SetConfigFile(tdns.DefaultCliCfgFile)
	}

	viper.AutomaticEnv() // read in environment variables that match

	// If a config file is found, read it in.
	if err := viper.ReadInConfig(); err == nil {
		if tdns.Globals.Verbose {
			fmt.Fprintln(os.Stderr, "Using config file:", viper.ConfigFileUsed())
		}
		cfgFileUsed = viper.ConfigFileUsed()
	} else {
		log.Fatalf("Could not load config %s: Error: %v", viper.ConfigFileUsed(), err)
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
	// The file read (before cli.localconfig was merged): the advice the
	// shared client prints names it, for tdns-cli --config (#1205).
	cconf.File = cfgFileUsed
}

var cconf cli.CliConf

func initApi() {
	if err := cli.InitApiClients(&cconf); err != nil {
		log.Fatalf("FATAL: %v", err)
	}
}
