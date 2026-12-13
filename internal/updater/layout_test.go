package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

// The release workflow packs the bundle with `tar -C stage .`, whose members
// are named "./" and "./<file>". The extractor must accept that layout.
func TestExtractAcceptsDotSlashPrefixedMembers(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755})
	for name, body := range map[string]string{"./a.yaml": "id: x\n", "./VERSION": "1.2.3\n"} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()

	dest := t.TempDir()
	if err := extract(buf.Bytes(), dest); err != nil {
		t.Fatalf("extract: %v", err)
	}
	for _, name := range []string{"a.yaml", "VERSION"} {
		if _, err := os.Stat(filepath.Join(dest, name)); err != nil {
			t.Errorf("%s not extracted: %v", name, err)
		}
	}
}
