package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/reporting"
)

var (
	diffFormat    string
	diffFailOnNew string
)

var diffCmd = &cobra.Command{
	Use:   "diff <baseline.json> <current.json>",
	Short: "Compare two JSON scan reports: what is new, resolved, or changed",
	Args:  cobra.ExactArgs(2),
	RunE:  runDiff,
}

func init() {
	diffCmd.Flags().StringVar(&diffFormat, "format", "text", "output format: text or json")
	diffCmd.Flags().StringVar(&diffFailOnNew, "fail-on-new", "", "exit code 2 if a NEW finding — or one newly listed in CISA KEV — at or above this severity appeared (low|medium|high|critical)")
	rootCmd.AddCommand(diffCmd)
}

func loadReport(path string) (*reporting.Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	defer f.Close()
	rep, err := reporting.ReadJSON(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return rep, nil
}

func runDiff(cmd *cobra.Command, args []string) error {
	prev, err := loadReport(args[0])
	if err != nil {
		return err
	}
	next, err := loadReport(args[1])
	if err != nil {
		return err
	}
	d := reporting.Compare(prev, next)

	switch strings.ToLower(diffFormat) {
	case "text", "":
		err = d.WriteText(os.Stdout)
	case "json":
		err = d.WriteJSON(os.Stdout)
	default:
		return fmt.Errorf("unknown --format %q (want text or json)", diffFormat)
	}
	if err != nil {
		return err
	}

	// A finding newly listed in CISA KEV is as actionable as a new finding:
	// exploitation in the wild was confirmed since the baseline.
	fail, count, err := evaluateGate(d.GateCandidates(), diffFailOnNew, true)
	if err != nil {
		return err
	}
	if fail {
		threshold, _ := core.ParseSeverity(diffFailOnNew)
		return &gateError{Threshold: threshold, Count: count}
	}
	return nil
}
