package cmd

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/exposure"
)

// envDNSZones names zones (comma-separated) to request a transfer of, in
// addition to those derived from the target's names.
const envDNSZones = "GROMA_DNS_ZONES"

var exposureMeta = map[string]struct {
	Sev         core.Severity
	Title       string
	CWE         string
	Remediation string
}{
	"rpcbind-exposed":        {core.SeverityLow, "RPC portmapper lists its services to anyone", "CWE-200", "Block port 111 from untrusted networks, or disable rpcbind if no RPC service needs it."},
	"nfs-exports-listed":     {core.SeverityLow, "NFS export list readable", "CWE-200", "Restrict the mount daemon and NFS ports to the client networks."},
	"nfs-export-world":       {core.SeverityHigh, "NFS export open to any client", "CWE-732", "List the permitted clients for every export in /etc/exports, keep root_squash, and require Kerberos (sec=krb5p) for sensitive data."},
	"dns-zone-transfer":      {core.SeverityMedium, "DNS zone transfer allowed", "CWE-200", "Allow AXFR only to secondary servers (allow-transfer with TSIG keys)."},
	"dns-open-recursion":     {core.SeverityMedium, "DNS server resolves external names for the scanner", "CWE-406", "Limit recursion to the clients that need it (allow-recursion), so the server cannot be used for amplification or cache attacks."},
	"mqtt-anonymous":         {core.SeverityHigh, "MQTT broker accepts anonymous clients", "CWE-306", "Disable anonymous access (mosquitto: allow_anonymous false), require passwords or client certificates and set topic ACLs."},
	"ntp-mode6-enabled":      {core.SeverityLow, "NTP server answers control queries", "CWE-200", "Add 'noquery' to the restrict default lines in ntp.conf."},
	"rsync-modules-listed":   {core.SeverityLow, "rsync daemon lists its modules", "CWE-200", "Set 'list = no' on modules and restrict port 873 with 'hosts allow'."},
	"rsync-module-anonymous": {core.SeverityHigh, "rsync module accessible without authentication", "CWE-306", "Set 'auth users' and 'secrets file' for the module, restrict 'hosts allow', and keep 'read only = yes'."},
	"etcd-no-auth":           {core.SeverityCritical, "etcd answers reads without authentication", "CWE-306", "Enable etcd authentication, require client certificates (--client-cert-auth) and restrict port 2379 to its clients."},
}

func exposureFinding(id, host string, port int, proto, service, evidence string) *core.Finding {
	m := exposureMeta[id]
	f := core.NewFinding(id, m.Sev)
	f.Tool = "groma"
	f.Host, f.Port, f.Protocol, f.Service = host, port, proto, service
	f.Title = m.Title
	f.Evidence = evidence
	f.CWE = []string{m.CWE}
	f.Remediation = m.Remediation
	return f
}

// checkExposures asks the host's services what they give an anonymous client
// (see internal/exposure). Every question is a protocol request, so none of
// this runs under --safe. A question that could not be settled is a coverage
// gap on that port.
func checkExposures(ctx context.Context, host string, hd *hostDiscovery, checkList []*checks.Check) core.Findings {
	if scanSafe {
		return nil
	}
	var out core.Findings
	svc := reportedTCPServices(hd)
	ports := probeable(hd.portResults)
	udp := map[string]int{}
	for _, c := range hd.svcCandidates {
		if c.Protocol == "udp" {
			udp[c.Service] = c.Port
		}
	}

	dnsTCPPort := 0
	for _, r := range ports {
		// No early exit on an expired context: each question then fails to
		// dial and is recorded as a gap, never skipped as if clean.
		if !r.Open {
			continue
		}
		port, service := r.Port, svc[r.Port]
		switch {
		case port == 111 || service == "rpcbind":
			out = append(out, checkRPC(ctx, host, port)...)
		case port == 53 || service == "dns":
			dnsTCPPort = port
		case port == 1883 || port == 8883 || service == "mqtt":
			open, err := exposure.MQTTAnonymous(ctx, host, port, port == 8883 || hd.tlsPorts[port])
			recordFailure(ctx, host, port, "tcp", "mqtt", "mqtt-anonymous", err)
			if open {
				out = append(out, exposureFinding("mqtt-anonymous", host, port, "tcp", "mqtt", "CONNECT without credentials was accepted (CONNACK 0); nothing was subscribed or published"))
			}
		case port == 873 || service == "rsync":
			out = append(out, checkRsync(ctx, host, port)...)
		case port == 2379 || service == "etcd":
			open, keys, err := exposure.EtcdAnonymousRead(ctx, host, port)
			recordFailure(ctx, host, port, "tcp", "etcd", "etcd-auth", err)
			if open {
				out = append(out, exposureFinding("etcd-no-auth", host, port, "tcp", "etcd", fmt.Sprintf("a count-only range over the whole keyspace answered without credentials: %d key(s); no key or value was read", keys)))
			}
		}
	}

	out = append(out, checkDNS(ctx, host, hd, dnsTCPPort, udp["dns"])...)

	if port := udp["ntp"]; port != 0 {
		out = append(out, checkNTP(ctx, host, hd, port, checkList)...)
	}
	return out
}

func checkRPC(ctx context.Context, host string, port int) core.Findings {
	dump, err := exposure.PortmapDump(ctx, host, port)
	recordFailure(ctx, host, port, "tcp", "rpcbind", "rpcbind-dump", err)
	if len(dump) == 0 {
		return nil
	}
	programs := map[uint32]bool{}
	var names []string
	for _, m := range dump {
		if !programs[m.Program] && len(names) < 20 {
			programs[m.Program] = true
			names = append(names, fmt.Sprintf("%d v%d port %d", m.Program, m.Version, m.Port))
		}
	}
	out := core.Findings{exposureFinding("rpcbind-exposed", host, port, "tcp", "rpcbind",
		fmt.Sprintf("DUMP returned %d registration(s): %s", len(dump), strings.Join(names, ", ")))}

	mountPort, version, registered := exposure.MountPort(dump)
	if !registered {
		return out
	}
	// The port is whatever the portmapper says: never one that must not be
	// sent anything (a printer's).
	if mountPort == 0 || len(probeable(openPort(mountPort))) == 0 {
		recordFailure(ctx, host, port, "tcp", "nfs", "nfs-exports", fmt.Errorf("%w: the mount daemon registered no usable TCP port", exposure.ErrInconclusive))
		return out
	}
	exports, err := exposure.MountExports(ctx, host, mountPort, version)
	recordFailure(ctx, host, mountPort, "tcp", "nfs", "nfs-exports", err)
	var all, world []string
	for _, e := range exports {
		clients := strings.Join(e.Groups, " ")
		if clients == "" {
			clients = "everyone"
		}
		line := e.Dir + " (" + clients + ")"
		all = append(all, line)
		if e.WorldReadable() {
			world = append(world, line)
		}
	}
	if len(all) > 0 {
		out = append(out, exposureFinding("nfs-exports-listed", host, mountPort, "tcp", "nfs", "exports: "+joinCapped(all, 20)))
	}
	if len(world) > 0 {
		out = append(out, exposureFinding("nfs-export-world", host, mountPort, "tcp", "nfs", "exported to any client: "+joinCapped(world, 20)))
	}
	return out
}

func joinCapped(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, "; ")
	}
	return strings.Join(items[:max], "; ") + fmt.Sprintf("; and %d more", len(items)-max)
}

func checkRsync(ctx context.Context, host string, port int) core.Findings {
	modules, err := exposure.RsyncModules(ctx, host, port)
	recordFailure(ctx, host, port, "tcp", "rsync", "rsync-modules", err)
	if len(modules) == 0 {
		return nil
	}
	out := core.Findings{exposureFinding("rsync-modules-listed", host, port, "tcp", "rsync", "modules: "+joinCapped(modules, 20))}
	var open []string
	for i, m := range modules {
		if i == exposure.MaxRsyncChecked {
			recordFailure(ctx, host, port, "tcp", "rsync", "rsync-access", fmt.Errorf("%w: only the first %d of %d modules were checked", exposure.ErrInconclusive, i, len(modules)))
			break
		}
		access, err := exposure.RsyncModuleAccess(ctx, host, port, m)
		recordFailure(ctx, host, port, "tcp", "rsync", "rsync-access", err)
		if access == exposure.RsyncOpen {
			open = append(open, m)
		}
	}
	if len(open) > 0 {
		out = append(out, exposureFinding("rsync-module-anonymous", host, port, "tcp", "rsync", "no password asked for: "+joinCapped(open, 20)+"; no file was listed or transferred"))
	}
	return out
}

func checkDNS(ctx context.Context, host string, hd *hostDiscovery, tcpPort, udpPort int) core.Findings {
	var out core.Findings
	port, network := udpPort, "udp"
	if port == 0 {
		port, network = tcpPort, "tcp"
	}
	if port == 0 {
		return nil
	}
	open, err := exposure.Recursion(ctx, host, port, network)
	recordFailure(ctx, host, port, network, "dns", "dns-recursion", err)
	ip, ipErr := netip.ParseAddr(hd.address)
	if ipErr != nil {
		ip, ipErr = netip.ParseAddr(host)
	}
	if open {
		f := exposureFinding("dns-open-recursion", host, port, network, "dns", "answered "+exposure.RecursionProbeName+" with recursion available")
		// A resolver on a private address is normally meant for this network.
		if ipErr == nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			f.Severity = core.SeverityInfo
		}
		out = append(out, f)
	}
	if tcpPort == 0 {
		return out
	}
	var names []string
	if ipErr == nil {
		names = append(names, exposure.ReverseName(ctx, host, tcpPort, ip))
	}
	zones := exposure.ZoneCandidates(strings.Split(os.Getenv(envDNSZones), ","), append(names, host)...)
	if len(zones) == 0 && verbose {
		fmt.Fprintf(os.Stderr, "groma: %s: no zone name to request a transfer of; set %s\n", host, envDNSZones)
	}
	for _, zone := range zones {
		records, err := exposure.ZoneTransfer(ctx, host, tcpPort, zone)
		recordFailure(ctx, host, tcpPort, "tcp", "dns", "dns-zone-transfer", err)
		if records > 0 {
			out = append(out, exposureFinding("dns-zone-transfer", host, tcpPort, "tcp", "dns",
				fmt.Sprintf("AXFR of %s answered with the zone's SOA (%d record(s) in the first message)", zone, records)))
			break
		}
	}
	return out
}

func checkNTP(ctx context.Context, host string, hd *hostDiscovery, port int, checkList []*checks.Check) core.Findings {
	vars, err := exposure.NTPReadvar(ctx, host, port)
	recordFailure(ctx, host, port, "udp", "ntp", "ntp-readvar", err)
	if vars == nil {
		return nil
	}
	var parts []string
	if vars.Version != "" {
		parts = append(parts, "version="+vars.Version)
	}
	if vars.System != "" {
		parts = append(parts, "system="+vars.System)
	}
	out := core.Findings{exposureFinding("ntp-mode6-enabled", host, port, "udp", "ntp", strings.TrimSpace("readvar answered; "+strings.Join(parts, ", ")))}
	version := vars.NtpdVersion()
	if version == "" {
		return out
	}
	i := slices.IndexFunc(hd.findings, func(f *core.Finding) bool {
		return f.Type == "open_port" && f.Protocol == "udp" && f.Port == port
	})
	if i >= 0 {
		hd.findings[i].Product, hd.findings[i].Version = "ntpd", version
	}
	obs := []checks.Observation{{Host: host, Port: port, Protocol: "udp", Product: "ntpd", Version: version, CPEs: []string{"cpe:/a:ntp:ntp"}, Source: checks.SourceProbe}}
	hd.observations = append(hd.observations, obs...)
	return append(out, checks.Evaluate(checkList, obs)...)
}
