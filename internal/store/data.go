package store

import (
	"bytes"
	"fmt"
	"os"
	"sync"

	"github.com/klauspost/compress/zstd"
)

// Data files under the results directory are stored zstd-compressed as
// "<name>.zst". Callers use the logical name (e.g. "hostnames.txt"); these
// helpers add the suffix. Reads fall back to the uncompressed file so older
// checkouts keep working.

const zstSuffix = ".zst"

var (
	encOnce sync.Once
	enc     *zstd.Encoder
	encMu   sync.Mutex
	dec     *zstd.Decoder
	decOnce sync.Once
)

func encoder() *zstd.Encoder {
	encOnce.Do(func() {
		// Single-threaded with a fixed level so identical input always gives
		// identical bytes, which keeps git from seeing spurious changes.
		e, err := zstd.NewWriter(nil,
			zstd.WithEncoderLevel(zstd.SpeedBestCompression),
			zstd.WithEncoderConcurrency(1),
			zstd.WithZeroFrames(true))
		if err != nil {
			panic(err)
		}
		enc = e
	})
	return enc
}

func decoder() *zstd.Decoder {
	decOnce.Do(func() {
		d, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1))
		if err != nil {
			panic(err)
		}
		dec = d
	})
	return dec
}

// Compress returns the zstd encoding of content.
func Compress(content []byte) []byte {
	encMu.Lock()
	defer encMu.Unlock()
	return encoder().EncodeAll(content, nil)
}

// Decompress decodes zstd data.
func Decompress(data []byte) ([]byte, error) {
	return decoder().DecodeAll(data, nil)
}

// ReadData reads the data file at the logical path, preferring path+".zst".
// The returned error satisfies os.IsNotExist when neither file exists.
func ReadData(path string) ([]byte, error) {
	raw, err := os.ReadFile(path + zstSuffix)
	if err == nil {
		out, err := Decompress(raw)
		if err != nil {
			return nil, fmt.Errorf("decompress %s%s: %w", path, zstSuffix, err)
		}
		return out, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	return os.ReadFile(path)
}

// WriteData stores content compressed at path+".zst", leaving the file
// untouched when its content is unchanged, and removes any uncompressed copy.
func WriteData(path string, content []byte) error {
	if existing, err := ReadData(path); err == nil && bytes.Equal(existing, content) && fileExists(path+zstSuffix) {
		return nil
	}
	if err := WriteIfChanged(path+zstSuffix, Compress(content)); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return nil
}

// RemoveData deletes the data file at the logical path in either form.
func RemoveData(path string) error {
	for _, p := range []string{path + zstSuffix, path} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", p, err)
		}
	}
	return nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
