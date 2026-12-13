package compliance

import "testing"

func TestLimitedBufferCapsOutput(t *testing.T) {
	b := &limitedBuffer{limit: 10}
	for i := 0; i < 5; i++ {
		if n, err := b.Write([]byte("abcdef")); n != 6 || err != nil {
			t.Fatalf("write must report full consumption, got %d %v", n, err)
		}
	}
	if b.buf.Len() != 10 || !b.overflow {
		t.Fatalf("len=%d overflow=%v", b.buf.Len(), b.overflow)
	}
}
