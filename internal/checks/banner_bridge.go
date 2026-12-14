package checks

import "github.com/TyrusRC/groma/internal/discovery"

// ObservationsFromBanners converts native TCP-connect scan results into
// Observations by fingerprinting banners against known service patterns
// (modeled after nmap service probes). This is the native-scanner
// counterpart to ObservationsFromProbes — it gives the YAML CVE engine
// something to match against from the scan's passive banner grab.
func ObservationsFromBanners(host string, results []discovery.PortResult) []Observation {
	out := make([]Observation, 0, len(results))
	for _, r := range results {
		if !r.Open {
			continue
		}
		si := r.Fingerprint()
		if si == nil {
			continue
		}
		if si.Product == "" && len(si.CPEs) == 0 {
			continue
		}
		out = append(out, Observation{
			Host:     host,
			Port:     r.Port,
			Protocol: "tcp",
			Product:  si.Product,
			Version:  si.Version,
			CPEs:     si.CPEs,
			Source:   SourceBanner,
			// Per port, from this service's own banner: one Ubuntu-tagged
			// banner says nothing about how another port's service was built.
			Distro: DistroFromBanner(r.Banner),
		}.withDistroPackage(r.Banner))
	}
	return out
}
