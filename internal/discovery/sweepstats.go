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
	// Rejected is how many ports a firewall rejected with an ICMP
	// unreachable: filtered, and settled.
	Rejected int
	// Unchecked is how many ports have no result at all: never dialed, or
	// the dial failed for a reason that says nothing about the port.
	Unchecked int
	// LateAnswers is how many ports answered (open or refused) only after an
	// earlier probe timed out: proof that the path drops probes.
	LateAnswers int
	// Rechecked and Relapsed are how many ports known to answer did, and did
	// not, answer again when re-dialed (see PortResult).
	Rechecked int
	Relapsed  int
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
		} else {
			s.Unchecked++
		}
		if r.Checked && !r.Filtered && r.Attempts > 1 {
			s.LateAnswers++
		}
		if r.Rechecked {
			s.Rechecked++
		}
		if r.Relapsed {
			s.Relapsed++
		}
		switch {
		case r.Rejected:
			s.Rejected++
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
// silence: most of a sizeable sweep timed out, or was rejected by a firewall
// (which rate-limits its ICMP answers, so most of its rejects look silent). A throttled host looks the
// same, so this alone does not make its silent ports filtered (see
// SteadyFilter). On a host that otherwise refuses closed ports, a port that
// stays silent is an anomaly the scan cannot vouch for.
func (s SweepSummary) DropsByDefault() bool {
	return s.Checked >= dropDefaultMinPorts && 2*(s.Undetermined+s.Rejected) > s.Checked
}

// SteadyFilter reports a host that drops by default with evidence that this is
// its policy, not throttling of this scan: every port was probed, every silent
// one at least twice, none answered only on a later probe, and ports known to
// answer kept answering when re-dialed. Only then are its silent ports
// "filtered" (as nmap reports them) rather than undetermined. A full-range
// sweep whose budget ends before every silent port is re-probed does not
// qualify: a port probed once may be open behind one lost SYN.
func (s SweepSummary) SteadyFilter() bool {
	return s.DropsByDefault() && s.Unchecked == 0 && s.NotReprobed == 0 &&
		s.LateAnswers == 0 && s.Relapsed == 0 && s.Rechecked > 0
}
