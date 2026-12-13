package cmd

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/core"
	"github.com/TyrusRC/groma/internal/creds"
)

type snmpQueryCall struct {
	port        int
	communities []string
}

func stubSNMPQuery(t *testing.T, answer func(port int, communities []string) (*creds.SNMPSystemInfo, error)) *[]snmpQueryCall {
	t.Helper()
	var calls []snmpQueryCall
	old := querySNMPSystem
	querySNMPSystem = func(_ context.Context, _ string, port int, communities []string) (*creds.SNMPSystemInfo, error) {
		calls = append(calls, snmpQueryCall{port, append([]string(nil), communities...)})
		return answer(port, communities)
	}
	t.Cleanup(func() { querySNMPSystem = old })
	return &calls
}

const iosXEDescr = "Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.3.4, RELEASE SOFTWARE (fc3)\r\nTechnical Support: http://www.cisco.com/techsupport"

func TestIdentifySNMPDevicesFromDefaultCommunity(t *testing.T) {
	calls := stubSNMPQuery(t, func(_ int, communities []string) (*creds.SNMPSystemInfo, error) {
		return &creds.SNMPSystemInfo{
			SysDescr:    iosXEDescr,
			SysObjectID: "1.3.6.1.4.1.9.1.2494",
			SysName:     "core-sw\x1b[2J",
			SysUpTime:   90 * time.Minute,
			Community:   communities[0],
		}, nil
	})
	findings, obs := identifySNMPDevices(context.Background(), "10.0.0.1", nil, map[int]string{161: "public"}, nil)

	if want := []snmpQueryCall{{161, []string{"public"}}}; !reflect.DeepEqual(*calls, want) {
		t.Fatalf("queries = %+v, want %+v", *calls, want)
	}
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Type != snmpDeviceFindingID || f.Severity != core.SeverityInfo || f.Port != 161 || f.Protocol != "udp" {
		t.Errorf("unexpected finding %+v", f)
	}
	if f.Product != "Cisco IOS XE" || f.Version != "17.3.4" {
		t.Errorf("product/version = %q %q", f.Product, f.Version)
	}
	if strings.Contains(f.Evidence, "public") || !strings.Contains(f.Evidence, "p*** (6 chars)") {
		t.Errorf("community not masked: %s", f.Evidence)
	}
	if strings.ContainsAny(f.Evidence, "\x1b\r\n") {
		t.Errorf("control characters in evidence: %q", f.Evidence)
	}
	want := checks.Observation{Host: "10.0.0.1", Port: 161, Protocol: "udp", Product: "Cisco IOS XE",
		Version: "17.3.4", CPEs: []string{"cpe:/o:cisco:ios_xe"}, Source: checks.SourceSNMP}
	if len(obs) != 1 || !reflect.DeepEqual(obs[0], want) {
		t.Errorf("observations = %+v", obs)
	}
}

func TestIdentifySNMPDevicesNeedsACommunity(t *testing.T) {
	calls := stubSNMPQuery(t, func(int, []string) (*creds.SNMPSystemInfo, error) {
		t.Fatal("queried without a community")
		return nil, nil
	})
	candidates := []svcCandidate{{Port: 161, Protocol: "udp", Service: "snmp"}}
	findings, obs := identifySNMPDevices(context.Background(), "h", candidates, nil, nil)
	if len(findings) != 0 || len(obs) != 0 || len(*calls) != 0 {
		t.Errorf("expected nothing, got %d findings %d obs", len(findings), len(obs))
	}
}

func TestIdentifySNMPDevicesEnvCommunities(t *testing.T) {
	calls := stubSNMPQuery(t, func(int, []string) (*creds.SNMPSystemInfo, error) { return nil, nil })
	candidates := []svcCandidate{
		{Port: 1161, Protocol: "udp", Service: "snmp"},
		{Port: 161, Protocol: "tcp", Service: "snmp"},
		{Port: 53, Protocol: "udp", Service: "dns"},
	}
	identifySNMPDevices(context.Background(), "h", candidates, map[int]string{161: "public"}, []string{"ops", "public"})
	want := []snmpQueryCall{
		{161, []string{"public", "ops"}},
		{1161, []string{"ops", "public"}},
	}
	if !reflect.DeepEqual(*calls, want) {
		t.Errorf("queries = %+v, want %+v", *calls, want)
	}
}

func TestIdentifySNMPDevicesErrorIsSkipped(t *testing.T) {
	stubSNMPQuery(t, func(int, []string) (*creds.SNMPSystemInfo, error) { return nil, errors.New("boom") })
	findings, obs := identifySNMPDevices(context.Background(), "h", nil, map[int]string{161: "public"}, nil)
	if len(findings) != 0 || len(obs) != 0 {
		t.Error("an errored query must yield nothing")
	}
}

// A device without a CPE-backed version (MikroTik reports no version) is
// reported but not fed to the check engine.
func TestSNMPDeviceResultWithoutVersionHasNoObservation(t *testing.T) {
	f, obs := snmpDeviceResult("h", 161, &creds.SNMPSystemInfo{SysDescr: "RouterOS RB951Ui-2HnD", SysObjectID: "1.3.6.1.4.1.14988.1", Community: "public"})
	if obs != nil {
		t.Errorf("unexpected observation %+v", obs)
	}
	if f.Product != "MikroTik RouterOS" || f.Version != "" {
		t.Errorf("finding %+v", f)
	}
}

func TestSNMPDeviceResultUnrecognised(t *testing.T) {
	f, obs := snmpDeviceResult("h", 161, &creds.SNMPSystemInfo{SysDescr: "mystery box", Community: "c"})
	if obs != nil || f.Product != "" || !strings.Contains(f.Description, "unrecognised") {
		t.Errorf("finding %+v obs %+v", f, obs)
	}
}

func TestSNMPDeviceResultTrainNotationNote(t *testing.T) {
	f, obs := snmpDeviceResult("h", 161, &creds.SNMPSystemInfo{
		SysDescr:  "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 12.2(55)SE5, RELEASE SOFTWARE (fc1)",
		Community: "c",
	})
	if obs == nil || obs.Version != "12.2(55)SE5" || obs.CPEs[0] != "cpe:/o:cisco:ios" {
		t.Fatalf("observation %+v", obs)
	}
	if !strings.Contains(f.Description, "NVD lookup is not supported") {
		t.Errorf("missing NVD note: %s", f.Description)
	}
}

// A parenthesised Cisco version must never reach NVD as a CPE name.
func TestLookupNVDSkipsTrainNotation(t *testing.T) {
	client := &fakeNVD{}
	obs := []checks.Observation{{Host: "h", Port: 161, Protocol: "udp", Product: "Cisco IOS", Version: "15.2(4)M",
		CPEs: []string{"cpe:/o:cisco:ios"}, Source: checks.SourceSNMP}}
	findings, incomplete := lookupNVDWith(context.Background(), client, obs)
	if len(client.asked) != 0 || len(findings) != 0 || incomplete {
		t.Errorf("asked %v, findings %d, incomplete %v", client.asked, len(findings), incomplete)
	}
}

func TestLookupNVDQueriesDeviceCPE(t *testing.T) {
	client := &fakeNVD{}
	obs := []checks.Observation{{Host: "h", Port: 161, Protocol: "udp", Product: "Cisco IOS XE", Version: "17.3.4",
		CPEs: []string{"cpe:/o:cisco:ios_xe"}, Source: checks.SourceSNMP}}
	lookupNVDWith(context.Background(), client, obs)
	if len(client.asked) != 1 || client.asked[0] != "cpe:2.3:o:cisco:ios_xe:17.3.4:*:*:*:*:*:*:*" {
		t.Errorf("asked %v", client.asked)
	}
}

func TestCheckDefaultCredsNoCandidatesNoCommunities(t *testing.T) {
	_, communities := checkDefaultCreds(context.Background(), "h", nil)
	if communities != nil {
		t.Errorf("no candidates must yield no communities, got %v", communities)
	}
}

func TestWeaknessMetaHasSNMPDevice(t *testing.T) {
	m, ok := weaknessMeta[snmpDeviceFindingID]
	if !ok || m.Sev != core.SeverityInfo || m.Title == "" {
		t.Errorf("weaknessMeta[%q] = %+v, %v", snmpDeviceFindingID, m, ok)
	}
}
