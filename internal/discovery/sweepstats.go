package discovery

// SweepSummary counts what the re-probes of one host's port sweep did, for
// the coverage report and the verbose log.
type SweepSummary struct {
	// Checked is how many ports got an answer or timed out.
	Checked int
	// TimedOut is how many ports timed out on their first probe.
	TimedOut int
	// Reprobed is how many of those were probed again.
	Reprobed int
	// Recovered is how many of those a re-probe found open.
	Recovered int
	// Undetermined is how many ports never answered any probe: filtered, or
	// open behind a path that dropped every probe. NotReprobed of them were
	// probed only once (re-probe cap or time budget).
	Undetermined int
	NotReprobed  int
	// UndeterminedPorts lists the undetermined ports in priority order,
	// up to maxListedPorts.
	UndeterminedPorts []int
	// RecoveredPorts lists the recovered ports, up to maxListedPorts.
	RecoveredPorts []int
}

// maxListedPorts bounds the port lists kept in a SweepSummary.
const maxListedPorts = 10

// dropDefaultMinPorts is the smallest sweep whose timeout share says
// anything about the host's firewall policy.
const dropDefaultMinPorts = 100

// SummarizeSweep reads a sweep's results (connect or SYN).
func SummarizeSweep(results []PortResult) SweepSummary {
	var s SweepSummary
	ports := make([]int, len(results))
	for i, r := range results {
		ports[i] = r.Port
	}
	for _, i := range priorityOrder(ports) {
		r := results[i]
		if r.Checked {
			s.Checked++
		}
		switch {
		case r.Recovered:
			s.TimedOut++
			s.Reprobed++
			s.Recovered++
			if len(s.RecoveredPorts) < maxListedPorts {
				s.RecoveredPorts = append(s.RecoveredPorts, r.Port)
			}
		case r.Filtered:
			s.TimedOut++
			s.Undetermined++
			if r.Attempts > 1 {
				s.Reprobed++
			} else {
				s.NotReprobed++
			}
			if len(s.UndeterminedPorts) < maxListedPorts {
				s.UndeterminedPorts = append(s.UndeterminedPorts, r.Port)
			}
		}
	}
	return s
}

// DropsByDefault reports a host whose usual answer to a closed port is
// silence: most of a sizeable sweep timed out. On such a host "filtered" is
// the host's policy, not a missing answer, so its silent ports are reported
// as filtered rather than as a coverage gap (as nmap does). On a host that
// otherwise refuses closed ports, a port that stays silent is an anomaly the
// scan cannot vouch for.
func (s SweepSummary) DropsByDefault() bool {
	return s.Checked >= dropDefaultMinPorts && 2*s.Undetermined > s.Checked
}
