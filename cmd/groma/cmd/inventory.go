package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/groma/internal/audit"
	"github.com/TyrusRC/groma/inventory"
)

var (
	inventoryHostsFile   string
	inventoryKeyFile     string
	inventoryKnownHosts  string
	inventoryUser        string
	inventoryPrintScript bool

	inventoryPort = 22 // changed only by tests

	// maxReportPackages bounds the packages held for one report, and so the
	// memory a run of many hosts can take. Changed only by tests.
	maxReportPackages = 1_000_000
)

var inventoryCmd = &cobra.Command{
	Use:   "inventory --hosts-file <file> --key-file <file> --known-hosts <file> --user <name> [-o <file>]",
	Short: "Log in to approved Linux hosts over SSH and write their package inventories as JSON",
	Long: `inventory logs in to every address in the hosts file with an SSH key, runs
one fixed read-only script and writes the installed packages, OS release and
running kernel as JSON. It scans no ports and matches no CVEs.

A host whose key is not in the known_hosts file, or differs from it, is
refused before authentication. Each host gets one login attempt, and the key
is not used again after 3 hosts in a row refuse it.

The script runs under the account's login shell: it must be a POSIX shell, or
the key must have the script as its forced command (see --print-script).

The JSON has a status per host; the exit code is 0 even if some hosts failed.`,
	Args: cobra.NoArgs,
	RunE: runInventory,
}

func init() {
	f := inventoryCmd.Flags()
	f.StringVar(&inventoryHostsFile, "hosts-file", "", "approved hosts: one exact IP address per line")
	f.StringVar(&inventoryKeyFile, "key-file", "", "SSH private key (mode 0600, no passphrase)")
	f.StringVar(&inventoryKnownHosts, "known-hosts", "", "known_hosts file that pins every host's key")
	f.StringVar(&inventoryUser, "user", "", "account to log in as")
	f.BoolVar(&inventoryPrintScript, "print-script", false, "print the script run on hosts, for use as an SSH forced command, and exit")
	rootCmd.AddCommand(inventoryCmd)
}

// inventoryReport is the JSON document; see docs/inventory-format.md.
type inventoryReport struct {
	Format     string                `json:"format"`
	Version    int                   `json:"version"`
	Generator  string                `json:"generator"`
	StartedAt  time.Time             `json:"started_at"`
	FinishedAt time.Time             `json:"finished_at"`
	Hosts      []audit.HostInventory `json:"hosts"`
}

func runInventory(cmd *cobra.Command, _ []string) error {
	if inventoryPrintScript {
		_, err := io.WriteString(cmd.OutOrStdout(), inventory.Script)
		return err
	}
	for _, f := range []struct{ name, value string }{
		{"hosts-file", inventoryHostsFile}, {"key-file", inventoryKeyFile},
		{"known-hosts", inventoryKnownHosts}, {"user", inventoryUser},
	} {
		if f.value == "" {
			return fmt.Errorf("--%s is required", f.name)
		}
	}
	if strings.ContainsFunc(inventoryUser, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return errors.New("--user must not contain spaces or control characters")
	}
	hosts, err := audit.LoadInventoryHosts(inventoryHostsFile)
	if err != nil {
		return err
	}
	known, err := audit.LoadKnownHosts(inventoryKnownHosts)
	if err != nil {
		return err
	}
	key, warning, err := audit.LoadInventoryKey(inventoryKeyFile)
	if err != nil {
		return err
	}
	stderr := cmd.ErrOrStderr()
	if warning != "" {
		fmt.Fprintln(stderr, "groma: warning:", warning)
	}
	if output != "" {
		// Before the first login: find out that the file cannot be written,
		// and make it private, new or not. replaceFile keeps the mode.
		if err := preparePrivate(output); err != nil {
			return fmt.Errorf("creating output file %s: %w", output, err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, stop) // a second signal kills the process

	report := inventoryReport{
		Format:    audit.InventoryFormat,
		Version:   audit.InventoryFormatVersion,
		Generator: "groma " + currentVersion(),
		StartedAt: time.Now().UTC().Truncate(time.Second),
	}
	ok, kept := 0, 0
	collector := audit.InventoryCollector{User: inventoryUser, Key: key, Known: known, Port: inventoryPort}
	collector.Collect(ctx, hosts, func(h audit.HostInventory) {
		retainPackages(&h, &kept)
		report.Hosts = append(report.Hosts, h)
		if h.Status == audit.HostOK {
			ok++
			if verbose {
				fmt.Fprintf(stderr, "groma: %s: ok, %d packages\n", h.Address, len(h.Inventory.Packages))
			}
			return
		}
		fmt.Fprintf(stderr, "groma: %s: %s: %s\n", h.Address, h.Status, h.Reason)
	})
	report.FinishedAt = time.Now().UTC().Truncate(time.Second)
	fmt.Fprintf(stderr, "groma: inventory complete for %d of %d hosts\n", ok, len(report.Hosts))

	write := func(w io.Writer) error { return writeJSONTo(w, report) }
	if output == "" {
		err = write(cmd.OutOrStdout())
	} else {
		err = replaceFile(output, write)
	}
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return errors.New("interrupted: the inventory covers only part of the hosts")
	}
	return nil
}

// preparePrivate creates path, or opens the existing file, and sets a regular
// file to mode 0600. A device or pipe keeps its mode.
func preparePrivate(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return err
	}
	return os.Chmod(path, 0o600)
}

// retainPackages adds h's packages to kept. A list that would pass
// maxReportPackages is dropped whole and its host marked incomplete.
func retainPackages(h *audit.HostInventory, kept *int) {
	if h.Inventory == nil {
		return
	}
	if n := len(h.Inventory.Packages); *kept+n <= maxReportPackages {
		*kept += n
		return
	}
	reason := fmt.Sprintf("packages dropped: the report is limited to %d in total; run fewer hosts at a time", maxReportPackages)
	h.Inventory.Packages = []audit.InventoryPackage{}
	h.Inventory.Complete = false
	h.Inventory.Problems = append([]string{reason}, h.Inventory.Problems...)
	h.Status, h.Reason = audit.HostIncomplete, reason
}
