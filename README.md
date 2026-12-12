# uu

Fast, streaming, zero-dependency Unix-to-Unix (`uuencode`/`uudecode`) encoder and decoder for Go.

```go
go get github.com/mhpenta/uu
```

## Usage

```go
package main

import (
	"fmt"

	"github.com/mhpenta/uu"
)

func main() {
	encoded, err := uu.Encode([]byte("hello world"), "hello.txt", "644")
	if err != nil {
		panic(err)
	}

	file, err := uu.Decode(encoded)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s (%s): %s\n", file.Filename, file.Mode, file.Data)
}
```

For large files (such as SEC EDGAR binary attachments), use the streaming `DecodeReader(r, w)` and `EncodeWriter(w, r, filename, mode)` APIs directly.

## Real-World Compatibility

- Supports both POSIX (`' '` = 0) and BSD (`` '`' `` = 0) encodings interchangeably during decoding.
- Handles both LF and CRLF line endings, filenames containing spaces, and trailing data after `end`.
- Tolerates trailing spaces stripped from encoded lines (including single-character `M` all-zero 45-byte lines common in SEC EDGAR submissions) while slicing each line to its exact declared byte length.
- Un-stuffs RFC 5321 / SEC EDGAR SMTP dot-stuffed 14-byte lines (`".."` with 21 payload characters → `"."` + 20 payload characters).
- Returns typed sentinel errors (`ErrInvalidHeader`, `ErrMissingEnd`, `ErrInvalidLine`) and never panics on malformed input.

## Benchmarks

Measured on Apple M2 Max (`darwin/arm64`, ~48 KB payload):

- `Decode`: `344 MB/s`, `7 allocs/op` (constant O(1) allocations regardless of input size)
- `Encode`: `803 MB/s`, `9 allocs/op`

## License

MIT — see [LICENSE](LICENSE).
