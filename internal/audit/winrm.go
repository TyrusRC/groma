package audit

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/masterzen/winrm"

	"github.com/TyrusRC/groma/internal/checks"
	"github.com/TyrusRC/groma/internal/discovery"
)

// WinCredentials for a WinRM credentialed audit. Like SSH credentials they
// come from environment variables only — never a flag, which would leak the
// secret into the process list and shell history.
type WinCredentials struct {
	User     string // GROMA_WINRM_USER (DOMAIN\user, user@domain, or a local account)
	Password string // GROMA_WINRM_PASSWORD
}

// WinCredentialsFromEnv reads WinRM credentials from the environment.
func WinCredentialsFromEnv() WinCredentials {
	return WinCredentials{
		User:     os.Getenv("GROMA_WINRM_USER"),
		Password: os.Getenv("GROMA_WINRM_PASSWORD"),
	}
}

// WinOptions for a WinRM audit.
type WinOptions struct {
	// HTTP uses plaintext WinRM (port 5985). Credentials stay protected
	// because NTLM message sealing encrypts every SOAP message; the default
	// is HTTPS (5986), which verifies the server certificate.
	HTTP bool
	// Port overrides the default (5986 for HTTPS, 5985 for HTTP).
	Port int
	// InsecureSkipVerify skips HTTPS certificate verification (opt-in, for
	// the self-signed certificates WinRM listeners are created with).
	InsecureSkipVerify bool
	Timeout            time.Duration // default 30s per request
}

func (o WinOptions) withDefaults() WinOptions {
	if o.Port == 0 {
		o.Port = 5986
		if o.HTTP {
			o.Port = 5985
		}
	}
	if o.Timeout == 0 {
		o.Timeout = 30 * time.Second
	}
	return o
}

// windowsInventoryScript is ONE fixed script: it enumerates the OS and the
// installed products from the registry uninstall keys, never interpolating
// caller input, so there is no command-injection surface. Output is
// tab-separated "KIND\tfield...\n" lines.
const windowsInventoryScript = `$ErrorActionPreference = 'Stop'
$os = Get-CimInstance Win32_OperatingSystem
"OS` + "`t" + `$($os.Caption)` + "`t" + `$($os.Version)"
$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and $_.DisplayVersion } | ForEach-Object { "PKG` + "`t" + `$($_.DisplayName)` + "`t" + `$($_.DisplayVersion)" }
`

// QueryWindows connects to host over WinRM, inventories the OS and installed
// products, and returns one checks.Observation per product (Protocol
// "local", like the SSH audit). Observations flow through the same
// version-match engine as every other source.
func QueryWindows(ctx context.Context, host string, creds WinCredentials, opts WinOptions) ([]checks.Observation, error) {
	if creds.User == "" || creds.Password == "" {
		return nil, fmt.Errorf("audit: GROMA_WINRM_USER and GROMA_WINRM_PASSWORD must be set")
	}
	opts = opts.withDefaults()

	// Reach the address the scan pinned. The sealed-HTTP transport has no dial
	// hook, so there the endpoint itself is the address; over HTTPS the name
	// stays, for the certificate check.
	endpointHost := host
	if pin, ok := discovery.PinFrom(ctx); ok && opts.HTTP {
		endpointHost = pin.Addr().String()
	}
	dial := func(_, addr string) (net.Conn, error) { return discovery.DialSession(ctx, addr, opts.Timeout) }
	if opts.HTTP {
		// Nor can its connections be paced one by one: the session waits once.
		if err := discovery.WaitTurn(ctx, net.JoinHostPort(host, strconv.Itoa(opts.Port))); err != nil {
			return nil, fmt.Errorf("audit: %s: winrm: %w", host, err)
		}
	}
	endpoint := winrm.NewEndpoint(endpointHost, opts.Port, !opts.HTTP, opts.InsecureSkipVerify, nil, nil, nil, opts.Timeout)
	if opts.InsecureSkipVerify {
		fmt.Fprintln(os.Stderr, "groma: WARNING: WinRM TLS certificate verification disabled (--winrm-insecure) — vulnerable to MITM, use only against a known lab target")
	}

	params, err := newWinRMParameters(opts.HTTP, dial)
	if err != nil {
		return nil, err
	}

	client, err := winrm.NewClientWithParameters(endpoint, creds.User, creds.Password, params)
	if err != nil {
		return nil, fmt.Errorf("audit: winrm client: %w", err)
	}

	runCtx, cancel := context.WithTimeout(ctx, 2*opts.Timeout)
	defer cancel()
	stdout, stderr, code, err := client.RunPSWithContext(runCtx, windowsInventoryScript)
	if err != nil {
		return nil, fmt.Errorf("audit: %s: winrm: %w", host, err)
	}
	if code != 0 {
		return nil, fmt.Errorf("audit: %s: inventory script exited %d: %s", host, code, firstLine(stderr))
	}
	return parseWindowsInventory(host, stdout), nil
}

// newWinRMParameters returns a private copy of the library defaults with its
// own transport. winrm.DefaultParameters is a shared pointer: mutating it
// would let parallel host audits overwrite each other's transport (and so
// mix NTLM sealing state between hosts).
func newWinRMParameters(useHTTP bool, dial func(network, addr string) (net.Conn, error)) (*winrm.Parameters, error) {
	var transport winrm.Transporter
	if useHTTP {
		enc, err := winrm.NewEncryption("ntlm") // sealed NTLM: safe without TLS
		if err != nil {
			return nil, fmt.Errorf("audit: winrm encryption: %w", err)
		}
		transport = enc
	} else {
		transport = winrm.NewClientNTLMWithDial(dial)
	}
	p := *winrm.DefaultParameters
	p.TransportDecorator = func() winrm.Transporter { return transport }
	return &p, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// parseWindowsInventory turns the script's output into observations: one
// "windows" observation carrying the OS build, plus one per installed
// product with a normalized name. Malformed lines are skipped.
func parseWindowsInventory(host, out string) []checks.Observation {
	var obs []checks.Observation
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Split(strings.TrimRight(sc.Text(), "\r\n"), "\t")
		switch {
		case len(f) == 3 && f[0] == "OS" && f[2] != "":
			obs = append(obs, checks.Observation{Host: host, Protocol: "local", Product: "windows", Version: strings.TrimSpace(f[2])})
		case len(f) == 3 && f[0] == "PKG":
			name, version := normalizeWindowsProduct(f[1]), strings.TrimSpace(f[2])
			if name == "" || version == "" {
				continue
			}
			obs = append(obs, checks.Observation{Host: host, Protocol: "local", Product: name, Version: version})
		}
	}
	return obs
}

var (
	winParenRe   = regexp.MustCompile(`\s*\([^)]*\)`)
	winVersionRe = regexp.MustCompile(`\s+v?\d+(\.\d+)+\S*`)
	winTrailRe   = regexp.MustCompile(`[\s\-–]+$`)
)

// normalizeWindowsProduct turns an Add/Remove Programs DisplayName into the
// bare product name a check would name: lowercase, with architecture and
// locale parentheticals ("(x64)", "(64-bit)", "(en-US)") and embedded
// version numbers removed — "7-Zip 23.01 (x64)" becomes "7-zip".
func normalizeWindowsProduct(display string) string {
	n := strings.ToLower(strings.TrimSpace(display))
	n = winParenRe.ReplaceAllString(n, "")
	n = winVersionRe.ReplaceAllString(n, "")
	n = winTrailRe.ReplaceAllString(n, "")
	return strings.Join(strings.Fields(n), " ")
}
