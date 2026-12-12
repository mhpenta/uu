// Package uu encodes and decodes Unix-to-Unix (uuencoded) data streams.
//
// It handles both standard POSIX uuencoding (space = 0) and BSD/SEC EDGAR
// variants (backtick = 0, stripped trailing spaces including single-'M'
// all-zero 45-byte lines, and CRLF line endings) with zero external
// dependencies and streaming io.Reader / io.Writer support.
package uu

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
)

const maxBytesPerLine = 45

var (
	// ErrInvalidHeader is returned when the input does not begin with a valid
	// "begin <mode> <filename>" header line.
	ErrInvalidHeader = errors.New("uu: invalid begin header")

	// ErrMissingEnd is returned when the input reaches EOF without an "end" marker.
	ErrMissingEnd = errors.New("uu: missing end marker")

	// ErrInvalidLine is returned when an encoded body line has an invalid
	// length byte, unexpected length, or out-of-range character.
	ErrInvalidLine = errors.New("uu: invalid encoded line")
)

// File holds the decoded payload and header metadata of a uuencoded block.
type File struct {
	Data     []byte
	Filename string
	Mode     string
}

// Decode decodes a uuencoded block from data into memory.
func Decode(data []byte) (*File, error) {
	var buf bytes.Buffer
	// Decoded data is at most ~3/4 of the encoded byte length.
	if len(data) > 0 {
		buf.Grow((len(data) * 3) / 4)
	}
	filename, mode, err := DecodeReader(bytes.NewReader(data), &buf)
	if err != nil {
		return nil, err
	}
	return &File{
		Data:     buf.Bytes(),
		Filename: filename,
		Mode:     mode,
	}, nil
}

// DecodeReader streams a single uuencoded block from r and writes the decoded
// bytes to w, returning the header filename and file mode. Anything after the
// first "end" line is ignored.
func DecodeReader(r io.Reader, w io.Writer) (filename, mode string, err error) {
	br := bufio.NewReader(r)

	// Locate the "begin <mode> <filename>" header, skipping leading blank lines.
	var headerLine []byte
	for {
		line, readErr := readLine(br)
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return "", "", ErrInvalidHeader
			}
			return "", "", readErr
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		headerLine = line
		break
	}

	mode, filename, err = parseBeginHeader(headerLine)
	if err != nil {
		return "", "", err
	}

	var outBuf [64]byte // max decodable bytes per line is 63 (0x5f - 0x20)
	bodyLineNum := 0
	sawZeroLine := false

	for {
		line, readErr := readLine(br)
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return filename, mode, ErrMissingEnd
			}
			return filename, mode, readErr
		}

		if bytes.Equal(line, []byte("end")) {
			return filename, mode, nil
		}

		// A zero-length terminator line ("`", " ", or empty line) precedes "end".
		if len(line) == 0 || (len(line) == 1 && (line[0] == '`' || line[0] == ' ')) {
			sawZeroLine = true
			continue
		}

		if sawZeroLine {
			// Tolerate trailing whitespace around the terminator before "end",
			// but reject unexpected payload after a zero-length terminator.
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			bodyLineNum++
			return filename, mode, fmt.Errorf("%w: line %d: unexpected data after zero-length line", ErrInvalidLine, bodyLineNum)
		}

		bodyLineNum++
		n, lineErr := decodeLine(outBuf[:], line)
		if lineErr != nil {
			return filename, mode, fmt.Errorf("line %d: %w", bodyLineNum, lineErr)
		}
		if n > 0 {
			if _, writeErr := w.Write(outBuf[:n]); writeErr != nil {
				return filename, mode, writeErr
			}
		}
	}
}

// DecodeLine decodes a single uuencoded body line (including its leading length
// character) into exact decoded bytes.
func DecodeLine(line []byte) ([]byte, error) {
	line = bytes.TrimSuffix(line, []byte("\r"))
	if len(line) == 0 || (len(line) == 1 && (line[0] == '`' || line[0] == ' ')) {
		return nil, nil
	}
	var buf [64]byte
	n, err := decodeLine(buf[:], line)
	if err != nil {
		return nil, err
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	return out, nil
}

// Encode encodes data into standard uuencoded format with header and footer.
// If mode is empty it defaults to "644".
func Encode(data []byte, filename, mode string) ([]byte, error) {
	var buf bytes.Buffer
	// Each 45-byte chunk encodes to 62 bytes (length + 60 chars + newline).
	buf.Grow(len(data)*62/45 + 64 + len(filename))
	if err := EncodeWriter(&buf, bytes.NewReader(data), filename, mode); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncodeWriter streams data from r in standard uuencoded format to w.
// If mode is empty it defaults to "644".
func EncodeWriter(w io.Writer, r io.Reader, filename, mode string) error {
	if mode == "" {
		mode = "644"
	}
	if strings.ContainsAny(mode, " \t\r\n") {
		return fmt.Errorf("%w: mode contains whitespace", ErrInvalidHeader)
	}
	if filename == "" || strings.ContainsAny(filename, "\r\n") {
		return fmt.Errorf("%w: invalid filename", ErrInvalidHeader)
	}

	bw := bufio.NewWriter(w)
	if _, err := fmt.Fprintf(bw, "begin %s %s\n", mode, filename); err != nil {
		return err
	}

	var inBuf [maxBytesPerLine]byte
	var lineBuf [1 + 4*((maxBytesPerLine+2)/3) + 1]byte // 1 + 60 + 1 = 62 bytes

	for {
		n, readErr := io.ReadFull(r, inBuf[:])
		if n > 0 {
			encodedLen := encodeLine(lineBuf[:], inBuf[:n])
			if _, err := bw.Write(lineBuf[:encodedLen]); err != nil {
				return err
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
				break
			}
			return readErr
		}
	}

	if _, err := bw.WriteString("`\nend\n"); err != nil {
		return err
	}
	return bw.Flush()
}

func parseBeginHeader(line []byte) (mode, filename string, err error) {
	s := string(line)
	if !strings.HasPrefix(s, "begin ") && !strings.HasPrefix(s, "begin\t") {
		return "", "", fmt.Errorf("%w: missing 'begin' prefix", ErrInvalidHeader)
	}
	rest := strings.TrimLeft(s[len("begin"):], " \t")
	sep := strings.IndexAny(rest, " \t")
	if sep <= 0 {
		return "", "", fmt.Errorf("%w: missing mode or filename", ErrInvalidHeader)
	}
	mode = rest[:sep]
	filename = strings.TrimLeft(rest[sep:], " \t")
	if filename == "" {
		return "", "", fmt.Errorf("%w: missing filename", ErrInvalidHeader)
	}
	return mode, filename, nil
}

// decodeLine decodes one UU body line into dst (which must have length >= 64)
// and returns the exact number of decoded bytes.
func decodeLine(dst, line []byte) (int, error) {
	if len(line) == 0 {
		return 0, nil
	}
	// RFC 5321 / SEC EDGAR gateways dot-stuff lines beginning with '.' (length
	// byte 14, normally 1 + 20 = 21 chars) into ".." (22 chars). A valid
	// 14-byte line has 20 payload chars (a multiple of 4), never 21, so
	// un-stuffing when len(line) == 22 is unambiguous.
	if len(line) == 22 && line[0] == '.' && line[1] == '.' {
		line = line[1:]
	}
	lenByte := line[0]
	if lenByte == '`' || lenByte == ' ' {
		return 0, nil
	}
	if lenByte < 0x21 || lenByte > 0x5f {
		return 0, fmt.Errorf("%w: invalid length byte 0x%02x", ErrInvalidLine, lenByte)
	}
	expected := int(lenByte - 0x20)

	// SEC EDGAR and some mailers strip trailing spaces from all-zero lines,
	// turning a full 45-byte zero line ("M   ...   ") into a single "M".
	// Other single-character lines indicate malformed/truncated data.
	if len(line) == 1 {
		if lenByte == 'M' {
			clear(dst[:maxBytesPerLine])
			return maxBytesPerLine, nil
		}
		return 0, fmt.Errorf("%w: unexpected single-character line %q (0x%02x)", ErrInvalidLine, lenByte, lenByte)
	}

	payload := line[1:]
	// Decode groups of 4 characters -> 3 bytes. If trailing spaces were
	// stripped from the line, missing characters default to 0 (space).
	groups := (expected + 2) / 3
	outPos := 0
	for g := 0; g < groups; g++ {
		base := g * 4
		var v [4]byte
		for k := 0; k < 4; k++ {
			idx := base + k
			if idx >= len(payload) {
				v[k] = 0
				continue
			}
			c := payload[idx]
			if c < 0x20 || c > 0x60 {
				return 0, fmt.Errorf("%w: invalid character 0x%02x at column %d", ErrInvalidLine, c, idx+1)
			}
			v[k] = (c - 0x20) & 0x3f
		}
		b0 := (v[0] << 2) | (v[1] >> 4)
		b1 := (v[1] << 4) | (v[2] >> 2)
		b2 := (v[2] << 6) | v[3]
		if outPos < expected {
			dst[outPos] = b0
			outPos++
		}
		if outPos < expected {
			dst[outPos] = b1
			outPos++
		}
		if outPos < expected {
			dst[outPos] = b2
			outPos++
		}
	}
	return expected, nil
}

// encodeLine encodes 1..45 bytes from src into dst as a full UU line including
// its leading length byte and trailing '\n'.
func encodeLine(dst, src []byte) int {
	n := len(src)
	dst[0] = byte(n + 0x20)
	pos := 1
	for i := 0; i < n; i += 3 {
		b0 := src[i]
		var b1, b2 byte
		if i+1 < n {
			b1 = src[i+1]
		}
		if i+2 < n {
			b2 = src[i+2]
		}
		dst[pos] = encByte(b0 >> 2)
		dst[pos+1] = encByte(((b0 & 0x03) << 4) | (b1 >> 4))
		dst[pos+2] = encByte(((b1 & 0x0f) << 2) | (b2 >> 6))
		dst[pos+3] = encByte(b2 & 0x3f)
		pos += 4
	}
	dst[pos] = '\n'
	return pos + 1
}

func encByte(v byte) byte {
	return v + 0x20
}

// readLine reads a single LF-terminated (or EOF-terminated) line without the
// trailing \n or \r\n. The returned slice is only valid until the next readLine
// call. Returns io.EOF only when no bytes remain.
func readLine(br *bufio.Reader) ([]byte, error) {
	line, err := br.ReadSlice('\n')
	if err == nil {
		line = line[:len(line)-1] // strip '\n'
		return bytes.TrimSuffix(line, []byte("\r")), nil
	}
	if errors.Is(err, io.EOF) {
		if len(line) > 0 {
			return bytes.TrimSuffix(line, []byte("\r")), nil
		}
		return nil, io.EOF
	}
	if !errors.Is(err, bufio.ErrBufferFull) {
		return nil, err
	}
	// Rare path: line longer than bufio's buffer.
	full := append([]byte(nil), line...)
	for errors.Is(err, bufio.ErrBufferFull) {
		line, err = br.ReadSlice('\n')
		full = append(full, line...)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	full = bytes.TrimSuffix(full, []byte("\n"))
	return bytes.TrimSuffix(full, []byte("\r")), nil
}
