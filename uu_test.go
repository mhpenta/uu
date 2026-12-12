package uu

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

const (
	encodedLine1 = `K5&AE('%U:6-K(&)R;W=N(&9O>"!J=6UP<R!O=F5R('1H92!L87IY(&1O9P`
	clear1       = `The quick brown fox jumps over the lazy dog`
	clear3       = `The name "uuencoding" is derived from "Unix-to-Unix encoding",` +
		` i.e. the idea of using a safe encoding to transfer Unix files from one` +
		` Unix system to another Unix system but without guarantee that the` +
		` intervening links would all be Unix systems.`
)

var encodedBlock3 = []string{
	"M5&AE(&YA;64@(G5U96YC;V1I;F<B(&ES(&1E<FEV960@9G)O;2 B56YI>\"UT",
	"M;RU5;FEX(&5N8V]D:6YG(BP@:2YE+B!T:&4@:61E82!O9B!U<VEN9R!A('-A",
	`M9F4@96YC;V1I;F<@=&\@=')A;G-F97(@56YI>"!F:6QE<R!F<F]M(&]N92!5`,
	"M;FEX('-Y<W1E;2!T;R!A;F]T:&5R(%5N:7@@<WES=&5M(&)U=\"!W:71H;W5T",
	"M(&=U87)A;G1E92!T:&%T('1H92!I;G1E<G9E;FEN9R!L:6YK<R!W;W5L9\"!A",
	"3;&P@8F4@56YI>\"!S>7-T96US+@``",
}

func TestEncodeAndDecodeExactRoundTrip(t *testing.T) {
	cases := []struct {
		name     string
		data     []byte
		filename string
		mode     string
	}{
		{"empty", []byte{}, "empty.bin", "644"},
		{"1 byte", []byte{0x00}, "zero.bin", "644"},
		{"2 bytes", []byte{0xff, 0x00}, "two.bin", "644"},
		{"3 bytes", []byte{0x01, 0x02, 0x03}, "three.bin", "644"},
		{"quick brown fox", []byte(clear1), "stuff.txt", "644"},
		{"paragraph", []byte(clear3), "file.dat", "0744"},
		{"filename with spaces", []byte("hello world"), "my report 2026.xlsx", "644"},
		{"all 256 byte values", func() []byte {
			b := make([]byte, 256)
			for i := range b {
				b[i] = byte(i)
			}
			return b
		}(), "bytes.bin", "600"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enc, err := Encode(tc.data, tc.filename, tc.mode)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			got, err := Decode(enc)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if got.Filename != tc.filename {
				t.Fatalf("filename = %q, want %q", got.Filename, tc.filename)
			}
			if got.Mode != tc.mode {
				t.Fatalf("mode = %q, want %q", got.Mode, tc.mode)
			}
			if !bytes.Equal(got.Data, tc.data) {
				t.Fatalf("data len=%d (%x), want len=%d (%x)", len(got.Data), got.Data, len(tc.data), tc.data)
			}
		})
	}
}

func TestDecodeVariantsAndQuirks(t *testing.T) {
	variants := []struct {
		name  string
		input string
		want  string
		file  string
		mode  string
	}{
		{
			name:  "backtick terminator without trailing newline",
			input: "begin 644 stuff.txt\n" + encodedLine1 + "\n`\nend",
			want:  clear1, file: "stuff.txt", mode: "644",
		},
		{
			name:  "space terminator",
			input: "begin 644 stuff.txt\n" + encodedLine1 + "\n \nend\n",
			want:  clear1, file: "stuff.txt", mode: "644",
		},
		{
			name:  "blank terminator",
			input: "begin 644 stuff.txt\n" + encodedLine1 + "\n\nend\n",
			want:  clear1, file: "stuff.txt", mode: "644",
		},
		{
			name:  "CRLF line endings with leading blank line",
			input: "\r\nbegin 0744 file.dat\r\n" + strings.Join(encodedBlock3, "\r\n") + "\r\n`\r\nend\r\n",
			want:  clear3, file: "file.dat", mode: "0744",
		},
		{
			name:  "single M all-zero 45-byte SEC line",
			input: "begin 644 zeros.bin\nM\n`\nend\n",
			want:  string(make([]byte, 45)), file: "zeros.bin", mode: "644",
		},
		{
			name:  "trailing spaces stripped from encoded line",
			input: "begin 644 stripped.bin\n#00\n`\nend\n",
			want:  "A\x00\x00", file: "stripped.bin", mode: "644",
		},
		{
			name:  "SMTP dot-stuffed 14-byte line",
			input: "begin 644 dot.bin\n..*Y)/WF>U2BO9Q]$?_]D_\n`\nend\n",
			want:  "\x2b\x92\x4f\xde\x67\xb5\x4a\x2b\xd9\xc7\xd1\x1f\xff\xd9", file: "dot.bin", mode: "644",
		},
		{
			name:  "extra data after end is ignored",
			input: "begin 644 stuff.txt\n" + encodedLine1 + "\n`\nend\ntrailing garbage\n",
			want:  clear1, file: "stuff.txt", mode: "644",
		},
	}

	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Decode([]byte(tc.input))
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if got.Filename != tc.file || got.Mode != tc.mode {
				t.Fatalf("meta = (%q, %q), want (%q, %q)", got.Filename, got.Mode, tc.file, tc.mode)
			}
			if string(got.Data) != tc.want {
				t.Fatalf("data = %q (len %d), want %q (len %d)", got.Data, len(got.Data), tc.want, len(tc.want))
			}
		})
	}
}

func TestDecodeErrors(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantErr error
	}{
		{"empty", "", ErrInvalidHeader},
		{"bare begin", "begin", ErrInvalidHeader},
		{"begin without filename", "begin 644", ErrInvalidHeader},
		{"begin without filename trailing space", "begin 644   ", ErrInvalidHeader},
		{"missing end", "begin 644 a.txt\n" + encodedLine1 + "\n`", ErrMissingEnd},
		{"malformed single char line", "begin 644 image.jpg\n8\n`\nend", ErrInvalidLine},
		{"out of range length byte low", "begin 644 a.txt\n\x01abc\n`\nend", ErrInvalidLine},
		{"out of range length byte high", "begin 644 a.txt\n~abc\n`\nend", ErrInvalidLine},
		{"out of range payload byte", "begin 644 a.txt\n#abc~\n`\nend", ErrInvalidLine},
		{"unexpected data after zero line", "begin 644 a.txt\n`\n" + encodedLine1 + "\nend", ErrInvalidLine},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Decode([]byte(tc.input))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Decode(%q) err = %v, want %v", tc.input, err, tc.wantErr)
			}
		})
	}
}

func TestDecodeLine(t *testing.T) {
	got, err := DecodeLine([]byte(encodedLine1))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != clear1 {
		t.Fatalf("DecodeLine = %q, want %q", got, clear1)
	}
}

func FuzzDecodeAndRoundTrip(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte(clear1))
	f.Add([]byte(clear3))
	f.Add([]byte("begin 644 a.bin\nM\n`\nend"))
	f.Add([]byte("begin"))
	f.Fuzz(func(t *testing.T, data []byte) {
		// Decoding arbitrary input must never panic.
		_, _ = Decode(data)

		// Round-tripping arbitrary bytes must be exact.
		if len(data) > 4096 {
			return
		}
		enc, err := Encode(data, "fuzz.bin", "644")
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		dec, err := Decode(enc)
		if err != nil {
			t.Fatalf("Decode(Encode): %v", err)
		}
		if !bytes.Equal(dec.Data, data) {
			t.Fatalf("round trip mismatch: got len %d, want len %d", len(dec.Data), len(data))
		}
	})
}

func BenchmarkDecode(b *testing.B) {
	payload := bytes.Repeat([]byte(clear3), 200) // ~45 KB
	enc, err := Encode(payload, "filing.jpg", "644")
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		dec, err := Decode(enc)
		if err != nil || len(dec.Data) != len(payload) {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncode(b *testing.B) {
	payload := bytes.Repeat([]byte(clear3), 200)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		enc, err := Encode(payload, "filing.jpg", "644")
		if err != nil || len(enc) == 0 {
			b.Fatal(err)
		}
	}
}
