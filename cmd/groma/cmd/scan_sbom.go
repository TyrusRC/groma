package cmd

import (
	"fmt"
	"io"
	"sort"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/reporting"
)

// noInventoryNote is printed when a CycloneDX SBOM was requested but no host
// was audited.
const noInventoryNote = "no package inventory: run with --auth so groma can audit packages"

// scanInventories is the package inventory every audited host of the running
// scan produced, set by scanTargets for the CycloneDX writer.
var scanInventories []reporting.HostInventory

// collectInventories turns each host's audit observations into a sorted
// inventory; hosts that were not audited are left out.
func collectInventories(hosts []string, discovered map[string]*hostDiscovery) []reporting.HostInventory {
	var out []reporting.HostInventory
	for _, host := range hosts {
		hd := discovered[host]
		if hd == nil || len(hd.inventory) == 0 {
			continue
		}
		out = append(out, inventoryFromObservations(host, hd.inventory))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// inventoryFromObservations converts audit observations: package
// observations carry their ecosystem and distro, while a Windows product
// observation has neither.
func inventoryFromObservations(host string, observations []checks.Observation) reporting.HostInventory {
	inv := reporting.HostInventory{Host: host}
	for _, obs := range observations {
		if inv.Ecosystem == "" {
			inv.Ecosystem = obs.Ecosystem
			inv.Distro = obs.Distro
		}
		inv.Packages = append(inv.Packages, reporting.InventoryPackage{Name: obs.Product, Version: obs.Version})
	}
	if inv.Ecosystem == "" {
		inv.Ecosystem = reporting.EcosystemWindows
	}
	return inv
}

// writeSBOM writes the CycloneDX SBOM and, when nothing was audited, tells
// the user why the document has no components.
func writeSBOM(w io.Writer, note io.Writer, report *reporting.Report) error {
	if len(scanInventories) == 0 {
		fmt.Fprintln(note, "groma: "+noInventoryNote)
	}
	return reporting.WriteCycloneDX(w, report, scanInventories)
}
