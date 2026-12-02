package metric

import (
	"io"

	"github.com/klauspost/compress/zstd"
)

// One idle decoder per archive format. A busy reader owns its decoder, and
// surplus decoders from concurrent reads are closed instead of being retained.
type archiveDecoderPool struct {
	idle   chan *zstd.Decoder
	memory uint64
	window uint64
}

var (
	scalarArchiveDecoders = archiveDecoderPool{make(chan *zstd.Decoder, 1), 4 << 20, 2 << 20}
	legacyArchiveDecoders = archiveDecoderPool{make(chan *zstd.Decoder, 1), 16 << 20, 8 << 20}
)

func (p *archiveDecoderPool) get(input io.Reader) (*zstd.Decoder, error) {
	select {
	case d := <-p.idle:
		if err := d.Reset(input); err != nil {
			d.Close()
			return nil, err
		}
		return d, nil
	default:
		return zstd.NewReader(input, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(p.memory), zstd.WithDecoderMaxWindow(p.window))
	}
}

func (p *archiveDecoderPool) put(d *zstd.Decoder) {
	if err := d.Reset(nil); err != nil {
		d.Close()
		return
	}
	select {
	case p.idle <- d:
	default:
		d.Close()
	}
}
