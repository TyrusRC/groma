package devices

import (
	"strings"
	"testing"
)

func TestBuiltinSignaturesLoad(t *testing.T) {
	if err := Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestIdentifyKnownFormats(t *testing.T) {
	cases := []struct {
		name, descr, oid                 string
		sig, product, version, cpe, vend string
	}{
		{
			name:  "classic IOS",
			descr: "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 12.2(55)SE5, RELEASE SOFTWARE (fc1)\r\nTechnical Support: http://www.cisco.com/techsupport",
			oid:   "1.3.6.1.4.1.9.1.1208",
			sig:   "cisco-ios", product: "Cisco IOS", version: "12.2(55)SE5", cpe: "cpe:/o:cisco:ios", vend: "Cisco",
		},
		{
			name:  "old IOS multi-line",
			descr: "Cisco Internetwork Operating System Software \r\nIOS (tm) C2600 Software (C2600-IK9O3S-M), Version 12.3(26), RELEASE SOFTWARE (fc2)",
			sig:   "cisco-ios", product: "Cisco IOS", version: "12.3(26)", cpe: "cpe:/o:cisco:ios", vend: "Cisco",
		},
		{
			name:  "IOS XE named",
			descr: "Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.3.4, RELEASE SOFTWARE (fc3)",
			sig:   "cisco-ios-xe", product: "Cisco IOS XE", version: "17.3.4", cpe: "cpe:/o:cisco:ios_xe", vend: "Cisco",
		},
		{
			name:  "IOS XE 3.x",
			descr: "Cisco IOS Software, IOS-XE Software, Catalyst 4500 L3 Switch Software (cat4500e-UNIVERSALK9-M), Version 03.06.06.E RELEASE SOFTWARE (fc1)",
			sig:   "cisco-ios-xe", product: "Cisco IOS XE", version: "03.06.06.E", cpe: "cpe:/o:cisco:ios_xe", vend: "Cisco",
		},
		{
			name:  "IOS XE dotted without the name",
			descr: "Cisco IOS Software [Fuji], ASR1000 Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 16.9.4, RELEASE SOFTWARE (fc2)",
			sig:   "cisco-ios-xe-dotted", product: "Cisco IOS XE", version: "16.9.4", cpe: "cpe:/o:cisco:ios_xe", vend: "Cisco",
		},
		{
			name:  "NX-OS",
			descr: "Cisco NX-OS(tm) n5000, Software (n5000-uk9), Version 7.3(8)N1(1), RELEASE SOFTWARE Copyright (c) 2002-2012 by Cisco Systems, Inc.",
			sig:   "cisco-nx-os", product: "Cisco NX-OS", version: "7.3(8)N1(1)", cpe: "cpe:/o:cisco:nx-os", vend: "Cisco",
		},
		{
			name:  "Junos",
			descr: "Juniper Networks, Inc. ex2200-24t-4g Ethernet Switch, kernel JUNOS 12.3R6.6, Build date: 2014-03-13 07:10:58 UTC Copyright (c) 1996-2014 Juniper Networks, Inc.",
			oid:   "1.3.6.1.4.1.2636.1.1.1.2.43",
			sig:   "juniper-junos", product: "Juniper Junos", version: "12.3R6.6", cpe: "cpe:/o:juniper:junos", vend: "Juniper",
		},
		{
			name:  "Junos X release",
			descr: "Juniper Networks, Inc. srx240h internet router, kernel JUNOS 12.1X44-D35.5 #0: 2014-05-19 21:36:43 UTC",
			sig:   "juniper-junos", product: "Juniper Junos", version: "12.1X44-D35.5", cpe: "cpe:/o:juniper:junos", vend: "Juniper",
		},
		{
			name:  "MikroTik has no version",
			descr: "RouterOS RB951Ui-2HnD",
			oid:   "1.3.6.1.4.1.14988.1",
			sig:   "mikrotik-routeros", product: "MikroTik RouterOS", vend: "MikroTik",
		},
		{
			name:  "ProCurve",
			descr: "ProCurve J9086A Switch 2610-24/12PWR, revision R.11.30, ROM R.10.06 (/sw/code/build/nemo(R_ndx))",
			sig:   "hp-procurve", product: "ProCurve / ArubaOS-Switch", version: "R.11.30", vend: "HPE",
		},
		{
			name:  "APC",
			descr: "APC Web/SNMP Management Card (MB:v4.1.0 PF:v6.4.6 PN:apc_hw05_aos_646.bin AF1:v6.4.6 AN1:apc_hw05_sumx_646.bin MN:AP9631 HR:05 SN: ZA1234567890 MD:01/01/2015)",
			sig:   "apc-nmc", product: "APC Network Management Card AOS", version: "6.4.6", vend: "APC",
		},
		{
			name:  "Windows",
			descr: "Hardware: Intel64 Family 6 Model 85 Stepping 7 AT/AT COMPATIBLE - Software: Windows Version 6.3 (Build 9600 Multiprocessor Free)",
			oid:   "1.3.6.1.4.1.311.1.1.3.1.3",
			sig:   "windows", product: "Windows", version: "6.3", vend: "Microsoft",
		},
		{
			name:  "Linux",
			descr: "Linux nas 5.10.0-21-amd64 #1 SMP Debian 5.10.162-1 (2023-01-21) x86_64",
			oid:   "1.3.6.1.4.1.8072.3.2.10",
			sig:   "linux", product: "Linux kernel", version: "5.10.0", vend: "Linux",
		},
		{
			name:  "enterprise fallback",
			descr: "FortiGate-60E",
			oid:   "1.3.6.1.4.1.12356.101.1.1",
			sig:   "ent-fortinet", vend: "Fortinet",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, ok := Identify(tc.descr, tc.oid)
			if !ok {
				t.Fatal("no match")
			}
			if id.Signature != tc.sig || id.Product != tc.product || id.Version != tc.version || id.CPE != tc.cpe || id.Vendor != tc.vend {
				t.Errorf("got %+v", id)
			}
		})
	}
}

func TestIdentifyNoMatch(t *testing.T) {
	if id, ok := Identify("some appliance", "1.3.6.1.4.1.99999.1"); ok {
		t.Errorf("unexpected match %+v", id)
	}
	if id, ok := Identify("", ""); ok {
		t.Errorf("unexpected match %+v", id)
	}
}

// A classic-IOS sysDescr without train notation must not be read as IOS,
// and an enterprise-gated signature must not match on sysDescr alone.
func TestIdentifyRequiresExactShape(t *testing.T) {
	id, ok := Identify("Cisco IOS Software, Version 12.2.55", "")
	if ok && id.Version != "" {
		t.Errorf("non-train IOS version captured: %+v", id)
	}
	if id, ok := Identify("RouterOS RB750", "1.3.6.1.4.1.9.1.1"); ok && id.Signature == "mikrotik-routeros" {
		t.Errorf("MikroTik signature matched a Cisco OID: %+v", id)
	}
}

// sysDescr is attacker-controlled: control characters and an over-long
// version must not survive into the identity.
func TestIdentifyHostileInput(t *testing.T) {
	descr := "Cisco IOS Software, X Software, Version 15.2(4)M\x1b[31m, RELEASE"
	id, ok := Identify(descr, "")
	if !ok || id.Version != "15.2(4)M" {
		t.Fatalf("got %+v ok=%v", id, ok)
	}
	long := "Cisco IOS Software, Version 15.2(" + strings.Repeat("9", 200) + ")M"
	if id, ok := Identify(long, ""); ok && id.Version != "" {
		t.Errorf("over-long version accepted: %q", id.Version)
	}
	if id, ok := Identify(long, ""); ok && id.CPE != "" {
		t.Errorf("CPE set without an accepted version: %+v", id)
	}
}

func TestSanitizeDescr(t *testing.T) {
	got := SanitizeDescr("line1\r\nline2\t\x00‮end")
	if got != "line1 line2 end" {
		t.Errorf("SanitizeDescr = %q", got)
	}
	if n := len([]rune(SanitizeDescr(strings.Repeat("a", 5000)))); n != MaxDescrRunes {
		t.Errorf("length cap: %d runes", n)
	}
}

func TestEnterpriseOf(t *testing.T) {
	cases := map[string]int{
		"1.3.6.1.4.1.9.1.1208":             9,
		"1.3.6.1.4.1.2636":                 2636,
		"1.3.6.1.2.1.1":                    0,
		"1.3.6.1.4.1.":                     0,
		"garbage":                          0,
		"1.3.6.1.4.1.99999999999999999999": 0,
	}
	for oid, want := range cases {
		if got := EnterpriseOf(oid); got != want {
			t.Errorf("EnterpriseOf(%q) = %d, want %d", oid, got, want)
		}
	}
}

func TestParseSignaturesStrict(t *testing.T) {
	bad := map[string]string{
		"unknown key":         "version: 1\nsignatures:\n  - {name: a, vendor: V, family: os, enterprise: 1, bogus: 1}\n",
		"bad version":         "version: 2\nsignatures:\n  - {name: a, vendor: V, family: os, enterprise: 1}\n",
		"no selector":         "version: 1\nsignatures:\n  - {name: a, vendor: V, family: os}\n",
		"bad family":          "version: 1\nsignatures:\n  - {name: a, vendor: V, family: toaster, enterprise: 1}\n",
		"bad regex":           "version: 1\nsignatures:\n  - {name: a, vendor: V, family: os, descr: '('}\n",
		"cpe with version":    "version: 1\nsignatures:\n  - {name: a, vendor: V, product: P, family: os, descr: '(?P<version>x)', cpe: 'cpe:/o:v:p:1.0'}\n",
		"cpe no version":      "version: 1\nsignatures:\n  - {name: a, vendor: V, product: P, family: os, descr: 'x', cpe: 'cpe:/o:v:p'}\n",
		"duplicate name":      "version: 1\nsignatures:\n  - {name: a, vendor: V, family: os, enterprise: 1}\n  - {name: a, vendor: V, family: os, enterprise: 2}\n",
		"two documents":       "version: 1\nsignatures:\n  - {name: a, vendor: V, family: os, enterprise: 1}\n---\nversion: 1\n",
		"bad vendor":          "version: 1\nsignatures:\n  - {name: a, vendor: 'V<script>', family: os, enterprise: 1}\n",
		"empty":               "version: 1\nsignatures: []\n",
		"negative enterprise": "version: 1\nsignatures:\n  - {name: a, vendor: V, family: os, enterprise: -1}\n",
	}
	for name, doc := range bad {
		if _, err := parseSignatures([]byte(doc), "test"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHasTrainNotation(t *testing.T) {
	if !HasTrainNotation("15.2(4)M") || HasTrainNotation("17.3.4") {
		t.Error("HasTrainNotation wrong")
	}
}
