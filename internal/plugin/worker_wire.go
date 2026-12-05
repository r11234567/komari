package plugin

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Keep the length prefix outside of JSON so an untrusted worker cannot
// force the panel to buffer arbitrarily large messages while decoding.
const maxWorkerFrameBytes = 48 << 20

func readWorkerFrame(r io.Reader, dst any, limit uint32) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > limit || n > maxWorkerFrameBytes {
		return errors.New("plugin worker frame exceeds its limit")
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(r, raw); err != nil {
		return err
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("invalid plugin worker frame: %w", err)
	}
	return nil
}

func writeWorkerFrame(w io.Writer, value any, limit uint32) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(raw) > int(min(limit, maxWorkerFrameBytes)) {
		return errors.New("plugin worker frame exceeds its limit")
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(raw)))
	if _, err := w.Write(size[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}
