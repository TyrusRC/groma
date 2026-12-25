package exposure

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/TyrusRC/groma/internal/discovery"
)

const maxEtcdReply = 64 << 10

// etcdCountAll counts every key from "\x00" up and returns no key or value:
// the least an authenticated-only read can be asked for.
const etcdCountAll = `{"key":"AA==","range_end":"AA==","count_only":true}`

// EtcdAnonymousRead reports whether the v3 JSON gateway answers a count-only
// range without credentials, and how many keys it counted.
func EtcdAnonymousRead(ctx context.Context, host string, port int) (open bool, keys int64, err error) {
	client := &http.Client{
		Timeout: ioTimeout,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- inspecting an authorised target
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return discovery.DialTCP(ctx, addr, dialTimeout)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	var firstErr error
	for _, scheme := range []string{"http", "https"} {
		status, body, err := etcdPost(ctx, client, scheme+"://"+addr+"/v3/kv/range")
		if err == nil && status == http.StatusNotFound { // etcd 3.3
			status, body, err = etcdPost(ctx, client, scheme+"://"+addr+"/v3beta/kv/range")
		}
		if err != nil {
			// A listener that demands a client certificate has refused us.
			var op *net.OpError
			if errors.As(err, &op) && op.Op == "remote error" && strings.Contains(op.Err.Error(), "certificate") {
				return false, 0, nil
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		// A TLS listener answers cleartext with a 400: ask again over TLS.
		if scheme == "http" && status == http.StatusBadRequest && strings.Contains(strings.ToLower(body), "https") {
			continue
		}
		return etcdVerdict(status, body)
	}
	if firstErr == nil {
		firstErr = inconclusive("no usable reply")
	}
	return false, 0, firstErr
}

func etcdPost(ctx context.Context, client *http.Client, url string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(etcdCountAll))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxEtcdReply))
	if err != nil {
		return 0, "", err
	}
	return resp.StatusCode, string(body), nil
}

func etcdVerdict(status int, body string) (bool, int64, error) {
	switch {
	case status == http.StatusOK:
		var reply struct {
			Header *struct{} `json:"header"`
			Count  string    `json:"count"` // int64 as a string; absent when 0
		}
		if json.Unmarshal([]byte(body), &reply) != nil || reply.Header == nil {
			return false, 0, nil // not etcd
		}
		n, _ := strconv.ParseInt(reply.Count, 10, 64)
		return true, n, nil
	case status == http.StatusTooManyRequests || status >= 500:
		// etcd maps "no leader", "too many requests" and timeouts here.
		return false, 0, inconclusive("etcd answered HTTP %d", status)
	}
	return false, 0, nil // 401/403, "user name is empty" (400), no gateway
}
