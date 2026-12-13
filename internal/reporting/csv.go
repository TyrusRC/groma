package reporting

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var csvHeader = []string{
	"severity", "host", "port", "protocol", "service", "product", "version",
	"type", "title", "cvss", "cwe", "unconfirmed", "evidence", "remediation",
	// Intel columns are appended last so existing column positions stay put.
	"kev", "kev_due_date", "epss", "epss_percentile",
	// CVSS version column likewise go after everything else.
	"cvss_version",
}

// WriteCSV writes one row per finding in report (priority) order, for spreadsheets and
// ticketing imports.
func (r *Report) WriteCSV(w io.Writer) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	for _, f := range r.Findings {
		port := ""
		if f.Port > 0 {
			port = strconv.Itoa(f.Port)
		}
		cvss := ""
		if f.CVSS > 0 {
			cvss = fmt.Sprintf("%.1f", f.CVSS)
		}
		version := ""
		if f.CVSS > 0 || f.CVSSVector != "" {
			version = cvssVersion(f)
		}
		epss, percentile := "", ""
		if f.EPSS > 0 {
			epss = strconv.FormatFloat(f.EPSS, 'f', 4, 64)
			percentile = strconv.FormatFloat(f.EPSSPercentile, 'f', 4, 64)
		}
		row := []string{
			string(f.Severity), f.Host, port, f.Protocol, f.Service, f.Product, f.Version,
			f.Type, f.Title, cvss, strings.Join(f.CWE, ";"), strconv.FormatBool(f.VersionUnconfirmed),
			f.Evidence, f.Remediation,
			strconv.FormatBool(f.KEV), f.KEVDueDate, epss, percentile,
			version,
		}
		for i := range row {
			row[i] = neutralizeFormula(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// neutralizeFormula defuses spreadsheet formula injection: a cell whose first
// meaningful character is =, +, - or @ (ASCII or full-width, after any
// leading whitespace/control characters) is executed as a formula by Excel
// and LibreOffice. Evidence and banners come from the scanned host, so they
// are attacker-controlled. A leading apostrophe makes the cell plain text.
func neutralizeFormula(s string) string {
	trimmed := strings.TrimLeftFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
	if trimmed == "" {
		if s != "" && strings.ContainsAny(s, "\t\r") {
			return "'" + s
		}
		return s
	}
	switch r, _ := utf8.DecodeRuneInString(trimmed); r {
	case '=', '+', '-', '@', '＝', '＋', '－', '＠':
		return "'" + s
	}
	if s[0] == '\t' || s[0] == '\r' {
		return "'" + s
	}
	return s
}
