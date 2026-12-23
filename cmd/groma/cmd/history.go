package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/history"
	"github.com/TyrusRC/groma/internal/notify"
	"github.com/TyrusRC/groma/internal/reporting"
)

// errNoScans is returned by commands that cannot proceed on an empty store;
// list and show treat the same condition as a friendly, successful no-op.
var errNoScans = errors.New("no scans recorded yet; run a scan first")

const noScansMessage = "no scans recorded yet"

const (
	envNoHistory     = "GROMA_NO_HISTORY"
	envWebhookURL    = "GROMA_WEBHOOK_URL"
	envWebhookSecret = "GROMA_WEBHOOK_SECRET"
)

var (
	// scan flags, registered in scan.go.
	scanNoHistory               bool
	scanHistoryKeep             int
	scanAllowIncompleteBaseline bool
	scanWebhooks                []string
	scanWebhookInsecure         bool
	scanWebhookFormat           string
	scanNotifyOn                string

	historyFormat          string
	historyFailOnNew       string
	historyAllowIncomplete bool
	historyTrendKey        string
	historyPruneKeep       int
)

var historyCmd = &cobra.Command{
	Use:   "history",
	Short: "Browse, diff and prune the local scan history",
	Long: `Every completed scan is saved under $XDG_DATA_HOME/groma/history
(default ~/.local/share/groma/history) unless --no-history or GROMA_NO_HISTORY=1
is set. The history commands compare and summarise those saved scans.`,
}

var historyListCmd = &cobra.Command{Use: "list", Short: "List saved scans", Args: cobra.NoArgs, RunE: runHistoryList}
var historyShowCmd = &cobra.Command{Use: "show <id>", Short: "Show one saved scan (an id prefix is enough)", Args: cobra.ExactArgs(1), RunE: runHistoryShow}
var historyDiffCmd = &cobra.Command{
	Use:   "diff [<idA> <idB>]",
	Short: "Diff two saved scans (default: the latest scan against the previous complete one of the same targets)",
	Args:  func(c *cobra.Command, args []string) error { return argCount(args, 0, 2) },
	RunE:  runHistoryDiff,
}
var historyTrendCmd = &cobra.Command{Use: "trend", Short: "Per-scan counts, new/resolved and KEV over time", Args: cobra.NoArgs, RunE: runHistoryTrend}
var historyPruneCmd = &cobra.Command{Use: "prune", Short: "Trim every target set to the newest --keep scans", Args: cobra.NoArgs, RunE: runHistoryPrune}

func argCount(args []string, allowed ...int) error {
	for _, n := range allowed {
		if len(args) == n {
			return nil
		}
	}
	return fmt.Errorf("accepts 0 or 2 arguments, received %d", len(args))
}

func init() {
	historyCmd.PersistentFlags().StringVar(&historyFormat, "format", "text", "output format: text or json")
	historyDiffCmd.Flags().StringVar(&historyFailOnNew, "fail-on-new", "", "exit code 2 if a NEW finding — or one newly listed in CISA KEV — at or above this severity appeared (low|medium|high|critical)")
	historyDiffCmd.Flags().BoolVar(&historyAllowIncomplete, "allow-incomplete-baseline", false, "allow an incomplete scan as the baseline (it would report unscanned findings as resolved)")
	historyTrendCmd.Flags().StringVar(&historyTrendKey, "key", "", "target-set key to trend (default: the most recent scan's target set; see `history list`)")
	historyPruneCmd.Flags().IntVar(&historyPruneKeep, "keep", history.DefaultKeep, "scans to keep per target set")
	historyCmd.AddCommand(historyListCmd, historyShowCmd, historyDiffCmd, historyTrendCmd, historyPruneCmd)
	rootCmd.AddCommand(historyCmd)
}

func historyEnabled() bool {
	return !scanNoHistory && os.Getenv(envNoHistory) != "1"
}

// inlineSafe strips control characters so stored target text cannot inject
// escape sequences into a terminal.
func inlineSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func validateFormat(f string) (string, error) {
	f = strings.ToLower(f)
	if f == "" {
		f = "text"
	}
	if f != "text" && f != "json" {
		return "", fmt.Errorf("unknown --format %q (want text or json)", f)
	}
	return f, nil
}

func writeJSONTo(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func entryFlags(e *history.Entry) string {
	var fl []string
	if e.Incomplete {
		fl = append(fl, "INCOMPLETE")
	}
	if e.Truncated {
		fl = append(fl, "truncated")
	}
	return strings.Join(fl, ",")
}

func shortTargets(e *history.Entry) string {
	t := inlineSafe(strings.Join(e.Targets, " "))
	if r := []rune(t); len(r) > 40 {
		t = string(r[:37]) + "..."
	}
	return t
}

func runHistoryList(cmd *cobra.Command, _ []string) error {
	format, err := validateFormat(historyFormat)
	if err != nil {
		return err
	}
	store, err := history.OpenDefault()
	if err != nil {
		return err
	}
	all, err := store.List()
	if err != nil {
		return err
	}
	w := cmd.OutOrStdout()
	if format == "json" {
		type row struct {
			ID         string         `json:"id"`
			Timestamp  string         `json:"timestamp"`
			TargetKey  string         `json:"target_key"`
			Targets    []string       `json:"targets"`
			Incomplete bool           `json:"incomplete,omitempty"`
			Counts     history.Counts `json:"counts"`
		}
		rows := make([]row, 0, len(all))
		for _, e := range all {
			rows = append(rows, row{e.ID, e.Timestamp.Format(timeLayout), e.TargetKey, e.Targets, e.Incomplete, e.Counts})
		}
		return writeJSONTo(w, rows)
	}
	if len(all) == 0 {
		fmt.Fprintln(w, noScansMessage)
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tWHEN (UTC)\tKEY\tTARGETS\tC/H/M/L/I\tKEV\tFLAGS")
	for _, e := range all {
		c := e.Counts
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d/%d/%d/%d/%d\t%d\t%s\n", e.ID, e.Timestamp.Format(timeLayout), e.TargetKey, shortTargets(e), c.Critical, c.High, c.Medium, c.Low, c.Info, c.KEV, entryFlags(e))
	}
	return tw.Flush()
}

const timeLayout = "2006-01-02 15:04:05"

func runHistoryShow(cmd *cobra.Command, args []string) error {
	format, err := validateFormat(historyFormat)
	if err != nil {
		return err
	}
	store, err := history.OpenDefault()
	if err != nil {
		return err
	}
	all, err := store.List()
	if err != nil {
		return err
	}
	if len(all) == 0 {
		if format == "json" {
			fmt.Fprintln(cmd.ErrOrStderr(), noScansMessage)
			return writeJSONTo(cmd.OutOrStdout(), nil)
		}
		fmt.Fprintln(cmd.OutOrStdout(), noScansMessage)
		return nil
	}
	e, err := store.Get(args[0])
	if err != nil {
		return err
	}
	w := cmd.OutOrStdout()
	if format == "json" {
		return writeJSONTo(w, e)
	}
	fmt.Fprintf(w, "scan %s  %s UTC  key %s\n", e.ID, e.Timestamp.Format(timeLayout), e.TargetKey)
	fmt.Fprintf(w, "targets: %s\n", inlineSafe(strings.Join(e.Targets, " ")))
	if fl := entryFlags(e); fl != "" {
		fmt.Fprintf(w, "flags: %s\n", fl)
	}
	fmt.Fprintln(w)
	return e.Report().WriteText(w)
}

func runHistoryDiff(cmd *cobra.Command, args []string) error {
	format, err := validateFormat(historyFormat)
	if err != nil {
		return err
	}
	// Validate the gate value before doing any work.
	if _, _, err := evaluateGate(nil, historyFailOnNew, true); err != nil {
		return err
	}
	store, err := history.OpenDefault()
	if err != nil {
		return err
	}
	var base, next *history.Entry
	if len(args) == 2 {
		if all, listErr := store.List(); listErr != nil {
			return listErr
		} else if len(all) == 0 {
			return errNoScans
		}
		if base, err = store.Get(args[0]); err != nil {
			return err
		}
		if next, err = store.Get(args[1]); err != nil {
			return err
		}
		if base.Incomplete && !historyAllowIncomplete {
			fmt.Fprintf(cmd.ErrOrStderr(), "groma: WARNING: baseline %s is an incomplete scan; unscanned findings will read as resolved\n", base.ID)
		}
		warnIncomparable(cmd.ErrOrStderr(), base, next)
	} else {
		if base, next, err = latestPair(store, historyAllowIncomplete); err != nil {
			return err
		}
	}
	if next.Incomplete {
		fmt.Fprintf(cmd.ErrOrStderr(), "groma: WARNING: scan %s is incomplete; findings on unscanned hosts will read as resolved\n", next.ID)
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "groma: comparing %s -> %s\n", base.ID, next.ID)
	d := reporting.Compare(base.Report(), next.Report())
	if format == "json" {
		err = d.WriteJSON(cmd.OutOrStdout())
	} else {
		err = d.WriteText(cmd.OutOrStdout())
	}
	if err != nil {
		return err
	}
	fail, count, err := evaluateGate(d.GateCandidates(), historyFailOnNew, true)
	if err != nil {
		return err
	}
	if fail {
		threshold, _ := core.ParseSeverity(historyFailOnNew)
		return &gateError{Threshold: threshold, Count: count}
	}
	return nil
}

// warnIncomparable flags two explicitly chosen scans that did not cover the
// same targets or ran with different options: their diff mixes real change
// with differences in what was scanned.
func warnIncomparable(w io.Writer, base, next *history.Entry) {
	if history.TargetKey(base.Targets) != history.TargetKey(next.Targets) {
		fmt.Fprintf(w, "groma: WARNING: %s and %s scanned different targets; findings outside the overlap will read as new or resolved\n", base.ID, next.ID)
	}
	if base.OptionsDigest != next.OptionsDigest {
		fmt.Fprintf(w, "groma: WARNING: %s and %s ran with different scan options; differences may reflect the options, not the targets\n", base.ID, next.ID)
	}
}

// latestPair returns the newest scan and its baseline within one target set.
func latestPair(store *history.Store, allowIncomplete bool) (base, next *history.Entry, err error) {
	all, err := store.List()
	if err != nil {
		return nil, nil, err
	}
	if len(all) == 0 {
		return nil, nil, errNoScans
	}
	next = all[len(all)-1]
	es, err := store.ForTargets(next.Targets)
	if err != nil {
		return nil, nil, err
	}
	base = history.Baseline(es, next, allowIncomplete)
	if base == nil {
		return nil, nil, fmt.Errorf("no earlier %sscan of the same targets to compare %s against", map[bool]string{true: "", false: "complete "}[allowIncomplete], next.ID)
	}
	return base, next, nil
}

func runHistoryTrend(cmd *cobra.Command, _ []string) error {
	format, err := validateFormat(historyFormat)
	if err != nil {
		return err
	}
	store, err := history.OpenDefault()
	if err != nil {
		return err
	}
	key := historyTrendKey
	var es []*history.Entry
	if key == "" {
		all, err := store.List()
		if err != nil {
			return err
		}
		if len(all) == 0 {
			return errNoScans
		}
		latest := all[len(all)-1]
		key = latest.TargetKey
		es, err = store.ForTargets(latest.Targets)
	} else {
		es, err = store.ForTarget(key)
	}
	if err != nil {
		return err
	}
	points := history.Trend(es)
	w := cmd.OutOrStdout()
	if format == "json" {
		return writeJSONTo(w, points)
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tWHEN (UTC)\tCRIT\tHIGH\tMED\tLOW\tINFO\tKEV\tNEW\tRESOLVED\tFLAGS")
	for _, p := range points {
		c := p.Counts
		fl := ""
		if p.Incomplete {
			fl = "INCOMPLETE"
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s\n", p.ID, p.Timestamp, c.Critical, c.High, c.Medium, c.Low, c.Info, c.KEV, p.New, p.Resolved, fl)
	}
	return tw.Flush()
}

func runHistoryPrune(cmd *cobra.Command, _ []string) error {
	if historyPruneKeep < 1 {
		return fmt.Errorf("--keep must be at least 1")
	}
	store, err := history.OpenDefault()
	if err != nil {
		return err
	}
	n, err := store.Prune(historyPruneKeep)
	if err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "pruned %d scan(s)\n", n)
	return nil
}

// validateNotifyFlags rejects bad --webhook/--notify-on values up front so a
// typo fails before a long scan, not after it.
func validateNotifyFlags() ([]notify.Options, error) {
	if _, err := notify.ShouldNotify(scanNotifyOn, notify.Summary{}); err != nil {
		return nil, err
	}
	urls := append([]string{}, scanWebhooks...)
	if env := strings.TrimSpace(os.Getenv(envWebhookURL)); env != "" {
		urls = append(urls, env)
	}
	secret := os.Getenv(envWebhookSecret)
	seen := map[string]bool{}
	var opts []notify.Options
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		o := notify.Options{URL: u, Format: scanWebhookFormat, AllowInsecureHTTP: scanWebhookInsecure, Secret: secret}
		if err := o.Validate(); err != nil {
			return nil, err
		}
		opts = append(opts, o)
	}
	return opts, nil
}

// historyOptions identifies the options a scan's results depend on: the
// checkpoint signature plus the exclusions, which a checkpoint already covers
// through its host list.
func historyOptions() string {
	sig := scanSignature()
	if ex := scanExclusion.Specs(); len(ex) > 0 {
		sig += "|exclude=" + strings.Join(ex, ",")
	}
	return sig
}

// recordAndNotify saves the finished scan to history and posts webhooks.
// Neither step can fail the scan: problems are warned about on stderr.
func recordAndNotify(ctx context.Context, rep *reporting.Report, incomplete bool, hooks []notify.Options) {
	warn := func(format string, a ...any) { fmt.Fprintf(os.Stderr, "groma: WARNING: "+format+"\n", a...) }

	var store *history.Store
	var baseline *history.Entry
	var entry *history.Entry
	if historyEnabled() {
		var err error
		if store, err = history.OpenDefault(); err != nil {
			warn("scan history unavailable: %v", err)
		}
	}
	if store != nil {
		entry = history.NewEntry(rep, hashBytes([]byte(historyOptions())), incomplete)
		var err error
		if baseline, err = store.LatestFor(entry.Targets, entry.OptionsDigest, scanAllowIncompleteBaseline); err != nil {
			warn("reading scan history: %v", err)
		}
		if err := store.Save(entry, scanHistoryKeep); err != nil {
			warn("saving scan history: %v", err)
		}
	}
	if len(hooks) == 0 {
		return
	}

	var d *reporting.Diff
	if baseline != nil {
		d = reporting.Compare(baseline.Report(), rep)
	}
	scanID := ""
	if entry != nil {
		scanID = entry.ID
	}
	summary := notify.BuildSummary(scanID, rep.Targets, incomplete, rep.Findings, d)
	should, err := notify.ShouldNotify(scanNotifyOn, summary)
	if err != nil {
		warn("%v", err)
		return
	}
	if !should {
		return
	}
	for _, o := range hooks {
		if err := notify.Send(ctx, o, summary); err != nil {
			warn("%v", err)
		}
	}
}
