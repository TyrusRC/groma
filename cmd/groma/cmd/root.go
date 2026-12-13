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
	Long: `groma discovers open ports and services on hosts, fingerprints
service versions, and matches them against a declarative YAML check
library, NVD and exploit intelligence to find known vulnerabilities.

Give it a target; it plans the rest from context: every TCP port by
default, SYN or connect scan, adaptive pacing, staging of large ranges,
automatic resume, output format from the -o extension.

Examples:
  groma scan 10.0.0.5                              # one host, every TCP port
  groma scan 10.0.0.0/24                           # a subnet
  groma scan --fail-on high,kev -o results.sarif 10.0.0.5
  groma scan --auth groma-auth.yaml 10.0.0.0/24    # credentialed audit
  groma scan --safe 10.0.0.0/24                    # production-friendly
  groma plan 10.0.0.0/24                           # dry run: what would scan do?

  groma history diff --fail-on-new high            # compare with the previous scan
  groma update                                     # checks, intel caches, release check`,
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
	rootCmd.PersistentFlags().StringVarP(&output, "output", "o", "", "write the report to `file` (format from the extension: .json .sarif .csv .html, else text; default stdout)")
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
