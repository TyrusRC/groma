package updater

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUpdateSkipIfCurrentAvoidsReinstall(t *testing.T) {
	bundle := tarGz(t, []entry{{name: "a.yaml", body: goodCheck}})
	srv := server(t, map[string][]byte{
		"/b.tgz":        bundle,
		"/b.tgz.sha256": []byte(digest(bundle)),
	})
	data := t.TempDir()
	opts := Options{URL: srv.URL + "/b.tgz", DataDir: data, Client: srv.Client(), SkipIfCurrent: true, AllowUnsigned: true}
	ctx := context.Background()

	first, err := Update(ctx, opts)
	if err != nil || first.Unchanged {
		t.Fatalf("first update must install: %+v, %v", first, err)
	}
	second, err := Update(ctx, opts)
	if err != nil || !second.Unchanged {
		t.Fatalf("second update must be a no-op: %+v, %v", second, err)
	}
	if _, err := os.Stat(filepath.Join(data, previousDirName)); err == nil {
		t.Error("an unchanged bundle must not rotate the previous set")
	}
}

func TestSkipIfCurrentRequiresSameSigner(t *testing.T) {
	bundle := tarGz(t, []entry{{name: "a.yaml", body: goodCheck}})
	pub, priv, _ := ed25519.GenerateKey(nil)
	srv := server(t, map[string][]byte{
		"/b.tgz":        bundle,
		"/b.tgz.sha256": []byte(digest(bundle)),
		"/b.tgz.sig":    ed25519.Sign(priv, bundle),
	})
	data := t.TempDir()
	ctx := context.Background()
	// Installed unsigned first.
	if _, err := Update(ctx, Options{URL: srv.URL + "/b.tgz", DataDir: data, Client: srv.Client(), AllowUnsigned: true}); err != nil {
		t.Fatal(err)
	}
	st, err := Check(ctx, Options{URL: srv.URL + "/b.tgz", DataDir: data, Client: srv.Client(), PublicKey: pub})
	if err != nil || st.UpToDate {
		t.Fatalf("an unsigned install must not satisfy a signing key: %+v, %v", st, err)
	}
	res, err := Update(ctx, Options{URL: srv.URL + "/b.tgz", DataDir: data, Client: srv.Client(), PublicKey: pub, SkipIfCurrent: true})
	if err != nil || res.Unchanged {
		t.Fatalf("must reinstall with signature verification: %+v, %v", res, err)
	}
	res, err = Update(ctx, Options{URL: srv.URL + "/b.tgz", DataDir: data, Client: srv.Client(), PublicKey: pub, SkipIfCurrent: true})
	if err != nil || !res.Unchanged {
		t.Fatalf("verified install with the same key is current: %+v, %v", res, err)
	}
}

func TestCheckDryRunChangesNothing(t *testing.T) {
	bundle := tarGz(t, []entry{{name: "a.yaml", body: goodCheck}})
	srv := server(t, map[string][]byte{"/b.tgz.sha256": []byte(digest(bundle))})
	data := t.TempDir()
	st, err := Check(context.Background(), Options{URL: srv.URL + "/b.tgz", DataDir: data, Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if st.UpToDate || st.Installed != nil || st.Latest != digest(bundle) {
		t.Errorf("status: %+v", st)
	}
	if entries, _ := os.ReadDir(data); len(entries) != 0 {
		t.Errorf("dry run wrote %d entries", len(entries))
	}
}

func TestNotFoundIsDistinguishable(t *testing.T) {
	srv := server(t, map[string][]byte{})
	_, err := Update(context.Background(), Options{URL: srv.URL + "/missing.tgz", DataDir: t.TempDir(), Client: srv.Client(), AllowUnsigned: true})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestLockedIsDistinguishableAndWaitUnlocked(t *testing.T) {
	data := t.TempDir()
	unlock, err := lock(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lock(data); !errors.Is(err, ErrLocked) {
		t.Fatalf("second lock: want ErrLocked, got %v", err)
	}
	if WaitUnlocked(data, 50*time.Millisecond) {
		t.Error("WaitUnlocked must time out while the lock is held")
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		unlock()
	}()
	if !WaitUnlocked(data, 5*time.Second) {
		t.Error("WaitUnlocked must return once the lock is released")
	}
}

func TestStateRoundTripIsPrivateAndTolerant(t *testing.T) {
	data := t.TempDir()
	if st := LoadState(data); !st.LastChecksSuccess.IsZero() {
		t.Errorf("missing state must be empty: %+v", st)
	}
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if err := SaveState(data, AutoState{LastChecksSuccess: now, LastVersionCheck: now}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(data, StateFileName))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("state file mode %o, want 600", perm)
	}
	if st := LoadState(data); !st.LastChecksSuccess.Equal(now) || !st.LastVersionCheck.Equal(now) {
		t.Errorf("round trip: %+v", st)
	}
	if err := os.WriteFile(filepath.Join(data, StateFileName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := LoadState(data); !st.LastChecksSuccess.IsZero() {
		t.Errorf("corrupt state must load empty: %+v", st)
	}
}
