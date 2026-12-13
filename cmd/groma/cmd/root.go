package cmd

import (
	"fmt"
	"runtime/debug"

	"github.com/spf13/cobra"
)

// version, commit and date are set at build time, e.g.
//
//	go build -ldflags "-X github.com/TyrusRC/groma/cmd/groma/cmd.version=1.2.3" ./cmd/groma
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"

	verbose bool
	output  string
)

var rootCmd = &cobra.Command{
	Use:   "groma",
	Short: "Network vulnerability scanner",
	Long: `groma discovers open ports and services on a host, fingerprints
service versions, and matches them against a declarative YAML check
library to find known vulnerabilities.

Port discovery uses groma's own zero-dependency TCP-connect scanner.
The default is every TCP port, 1-65535 — groma never silently narrows
to a top-N subset unless you ask it to with --fast.

Examples:
  # Scan a single host, every TCP port (the default)
  groma scan 10.0.0.5

  # Faster, narrower first pass (top-N ports)
  groma scan --fast 10.0.0.5

  # Load a check library and emit JSON
  groma scan --checks ./checks -o report.json --format json 10.0.0.5

  # CI gate: fail the build (exit code 2) on a high-or-above finding
  groma scan --checks ./checks --fail-on high 10.0.0.5

  # Compare against the previous scan of the same targets, then alert
  groma history diff --fail-on-new high
  groma scan --webhook https://hooks.example.com/x 10.0.0.5

  # Update checks and intel caches, and see if a newer groma is out
  groma update
  groma update --check          # dry run: report only
  groma update --rollback       # restore the previous check set`,
	Version: version,
	// main prints the returned error once; without these cobra also dumps the
	// usage text and repeats the error on every runtime failure or CI gate.
	SilenceUsage:  true,
	SilenceErrors: true,
}

// Execute adds all child commands to the root command and runs it.
func Execute() error {
	return rootCmd.Execute()
}

func init() {
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "enable verbose output")
	rootCmd.PersistentFlags().StringVarP(&output, "output", "o", "", "output file (default: stdout)")
	rootCmd.Version = currentVersion()
	rootCmd.SetVersionTemplate(versionLine())
	rootCmd.AddCommand(versionCmd)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the groma version",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		_, err := fmt.Fprint(cmd.OutOrStdout(), versionLine())
		return err
	},
}

func versionLine() string {
	return fmt.Sprintf("groma version %s (commit: %s, built: %s)\n", currentVersion(), commit, date)
}

// currentVersion is the -ldflags version, else the module version recorded
// by `go install module@version`, else "dev".
func currentVersion() string {
	if version != "" && version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			return v
		}
	}
	return "dev"
}
