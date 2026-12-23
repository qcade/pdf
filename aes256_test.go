package pdf

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Synthetic single-page fixtures written by pikepdf (qpdf), with uncompressed
// content streams so trailing padding is visible to the test.
func TestAES256(t *testing.T) {
	for _, tc := range []struct {
		file, password string
		restricted     bool
	}{
		{"r5", "", false}, {"r6", "café", false}, {"r6", "owner", false}, {"restricted", "", true},
	} {
		t.Run(tc.file, func(t *testing.T) {
			data, err := os.ReadFile("testdata/aes256-" + tc.file + ".pdf")
			if err != nil {
				t.Fatal(err)
			}
			passwords := []string{"incorrect", tc.password, ""}
			r, err := NewReaderEncrypted(bytes.NewReader(data), int64(len(data)), func() string { pw := passwords[0]; passwords = passwords[1:]; return pw })
			if err != nil {
				t.Fatal(err)
			}
			if r.CopyRestricted() != tc.restricted {
				t.Fatal("incorrect copy permissions")
			}
			if tc.restricted {
				return
			}
			if title := r.Trailer().Key("Info").Key("Title").Text(); title != "Encrypted sample" {
				t.Fatalf("title %q", title)
			}
			rd := r.Page(1).V.Key("Contents").Reader()
			defer rd.Close()
			content, err := io.ReadAll(rd)
			if err != nil || string(content) != "BT /F1 12 Tf 30 700 Td (A sample encrypted document with enough text for a test page.) Tj ET" {
				t.Fatalf("contents %q, %v", content, err)
			}
		})
	}
}

func TestAES256PasswordRequired(t *testing.T) {
	data, err := os.ReadFile("testdata/aes256-r6.pdf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewReader(bytes.NewReader(data), int64(len(data))); err != ErrInvalidPassword {
		t.Fatalf("got %v", err)
	}
}

func TestAES256InconsistentPermissions(t *testing.T) {
	data, err := os.ReadFile("testdata/aes256-restricted.pdf")
	if err != nil {
		t.Fatal(err)
	}
	// A damaged Perms block must fail the open even with a valid password.
	start := bytes.Index(data, []byte("/Perms <"))
	if start < 0 {
		t.Fatal("fixture has no Perms")
	}
	i := start + len("/Perms <")
	if data[i] == '0' {
		data[i] = '1'
	} else {
		data[i] = '0'
	}
	if _, err := NewReader(bytes.NewReader(data), int64(len(data))); err == nil || err == ErrInvalidPassword {
		t.Fatalf("got %v", err)
	}
}

// padAES256Entries appends n bytes of fill to the fixture's O and U entries.
// The fixtures end with the encryption dictionary, so only startxref moves.
func padAES256Entries(t *testing.T, data []byte, n int, fill string) []byte {
	t.Helper()
	padding := strings.Repeat(fill, n)
	out := regexp.MustCompile(`/([OU]) <([0-9a-f]{96})>`).ReplaceAll(data, []byte("/$1 <${2}"+padding+">"))
	if len(out) != len(data)+2*len(padding) {
		t.Fatal("fixture has no 48-byte O and U entries")
	}
	xref := bytes.LastIndex(out, []byte("\nxref\n")) + 1
	return regexp.MustCompile(`startxref\n\d+`).ReplaceAll(out, []byte(fmt.Sprintf("startxref\n%d", xref)))
}

// Workiva's Wdesk zero-pads O and U to 127 bytes.
func TestAES256PaddedEntries(t *testing.T) {
	for _, tc := range []struct{ file, password string }{{"r5", ""}, {"r6", "café"}, {"r6", "owner"}} {
		t.Run(tc.file+" "+tc.password, func(t *testing.T) {
			data, err := os.ReadFile("testdata/aes256-" + tc.file + ".pdf")
			if err != nil {
				t.Fatal(err)
			}
			open := func(data []byte) (*Reader, error) {
				passwords := []string{tc.password, ""}
				return NewReaderEncrypted(bytes.NewReader(data), int64(len(data)), func() string { pw := passwords[0]; passwords = passwords[1:]; return pw })
			}
			r, err := open(padAES256Entries(t, data, 79, "00"))
			if err != nil {
				t.Fatal(err)
			}
			if title := r.Trailer().Key("Info").Key("Title").Text(); title != "Encrypted sample" {
				t.Fatalf("title %q", title)
			}
			if _, err := open(padAES256Entries(t, data, 79, "01")); err == nil || !strings.Contains(err.Error(), "entry") {
				t.Fatalf("non-zero padding: got %v", err)
			}
		})
	}
}
