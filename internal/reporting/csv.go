package reporting

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"
)

var csvHeader = []string{
	"severity", "host", "port", "protocol", "service", "product", "version",
	"type", "title", "cvss", "cwe", "unconfirmed", "evidence", "remediation",
}

// WriteCSV writes one row per finding, worst-first, for spreadsheets and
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
		row := []string{
			string(f.Severity), f.Host, port, f.Protocol, f.Service, f.Product, f.Version,
			f.Type, f.Title, cvss, strings.Join(f.CWE, ";"), strconv.FormatBool(f.VersionUnconfirmed),
			f.Evidence, f.Remediation,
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

// neutralizeFormula defuses spreadsheet formula injection: a cell that
// starts with =, +, - or @ (or a tab/CR) is executed as a formula by Excel
// and LibreOffice. Evidence and banners come from the scanned host, so they
// are attacker-controlled. A leading apostrophe makes the cell plain text.
func neutralizeFormula(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}
