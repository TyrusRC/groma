package checks

import "testing"

func TestCheckPayloadSafeRejectsPipelinedAndRedisWrites(t *testing.T) {
	bad := []string{
		"GET / HTTP/1.1\r\nHost: x\r\n\r\nPOST /containers/create HTTP/1.1\r\nHost: x\r\n\r\n",
		"HSET k f v\r\n", "SADD s m\r\n", "BGSAVE\r\n", "crst\n",
	}
	for _, p := range bad {
		if checkPayloadSafe(p) == nil {
			t.Errorf("payload %q passed the safety check", p)
		}
	}
	for _, p := range []string{"GET / HTTP/1.1\r\nHost: x\r\n\r\n", "INFO\r\n", "PING\r\n", "ruok"} {
		if err := checkPayloadSafe(p); err != nil {
			t.Errorf("payload %q rejected: %v", p, err)
		}
	}
}
