package reporting

import (
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/TyrusRC/groma/internal/core"
)

// WriteHTML writes a single self-contained HTML page (inline CSS, no
// scripts, no external requests). Every value is escaped by html/template;
// banners and evidence come from the scanned host and are untrusted.
func (r *Report) WriteHTML(w io.Writer) error {
	groups := r.groupByHost()
	view := htmlView{
		Targets:   strings.Join(r.Targets, ", "),
		Generated: r.GeneratedAt.Format(time.RFC3339),
		Duration:  formatDuration(r.DurationMS),
		Summary:   r.Summary,
	}
	for _, g := range groups {
		hv := htmlHost{Host: g.host, OpenPorts: openPortsLine(g.openPorts)}
		if len(g.openPorts) == 0 {
			hv.OpenPorts = ""
		}
		for _, f := range g.findings {
			hv.Findings = append(hv.Findings, f)
		}
		view.Hosts = append(view.Hosts, hv)
	}
	return htmlTemplate.Execute(w, view)
}

type htmlView struct {
	Targets, Generated, Duration string
	Summary                      Summary
	Hosts                        []htmlHost
}

type htmlHost struct {
	Host      string
	OpenPorts string
	Findings  []*core.Finding
}

var htmlTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"join": strings.Join,
	"epss": formatEPSS,
	"cvss": cvssLabel,
}).Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>groma scan report</title>
<style>
body{font:14px/1.45 system-ui,sans-serif;margin:2rem auto;max-width:60rem;padding:0 1rem;color:#1b1f24}
h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem;border-bottom:1px solid #d0d7de}
.meta{color:#57606a}.ports{color:#57606a;font-family:monospace}
.f{border-left:4px solid #8c959f;padding:.4rem .8rem;margin:.6rem 0;background:#f6f8fa}
.critical{border-color:#a40e26}.high{border-color:#d1242f}.medium{border-color:#bf8700}.low{border-color:#0969da}.info{border-color:#8c959f}
.sev{font-weight:700;text-transform:uppercase;font-size:.75rem}
.kev{background:#a40e26;color:#fff;font-weight:700;font-size:.7rem;padding:0 .35rem;border-radius:3px}
.epss{background:#ddf4ff;color:#0a3069;font-size:.7rem;padding:0 .35rem;border-radius:3px}
code,pre{font-family:monospace;white-space:pre-wrap;word-break:break-word}
.sum span{margin-right:1rem}
</style></head><body>
<h1>groma scan report</h1>
<p class="meta">Targets: {{.Targets}} · {{.Generated}} · {{.Duration}}</p>
<p class="sum"><span>critical {{.Summary.Critical}}</span><span>high {{.Summary.High}}</span><span>medium {{.Summary.Medium}}</span><span>low {{.Summary.Low}}</span><span>info {{.Summary.Info}}</span></p>
{{if not .Hosts}}<p>No findings.</p>{{end}}
{{range .Hosts}}
<h2>{{.Host}}</h2>
{{if .OpenPorts}}<p class="ports">{{.OpenPorts}}</p>{{end}}
{{range .Findings}}
<div class="f {{.Severity}}">
<div><span class="sev">{{.Severity}}</span>{{if .KEV}} <span class="kev" title="CISA Known Exploited Vulnerability{{if .KEVDueDate}}; due {{.KEVDueDate}}{{end}}">KEV</span>{{end}}{{if .EPSS}} <span class="epss" title="EPSS probability of exploitation in 30 days">EPSS {{epss .EPSS}}</span>{{end}} {{.Title}}{{if .Port}} ({{.Port}}/{{.Protocol}}){{end}}</div>
{{if .Product}}<div class="meta">{{.Product}} {{.Version}}</div>{{end}}
{{if .Description}}<div>{{.Description}}</div>{{end}}
{{if .Evidence}}<div>evidence: <code>{{.Evidence}}</code></div>{{end}}
{{if or .CWE .CVSS .VersionUnconfirmed}}<div class="meta">{{if .VersionUnconfirmed}}unconfirmed (version-based) {{end}}{{if .CWE}}{{join .CWE ", "}} {{end}}{{if .CVSS}}{{cvss .}}{{end}}</div>{{end}}
{{if .Remediation}}<div>fix: {{.Remediation}}</div>{{end}}
</div>
{{end}}
{{end}}
</body></html>
`))
