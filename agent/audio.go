package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

var invalid = errors.New("invalid data or protocol")
var order = binary.LittleEndian

type history struct {
	data []byte
	end  int64
}

func (h *history) add(b []byte) {
	for len(b) > 0 {
		at := int(h.end%int64(len(h.data)/2)) * 2
		n := copy(h.data[at:], b)
		h.end += int64(n / 2)
		b = b[n:]
	}
}
func (h *history) from(at int64) ([]byte, error) {
	if at < 0 || at > h.end || (h.end-at)*2 > int64(len(h.data)) {
		return nil, errors.New("HANDOFF_TRUNCATED")
	}
	p := make([]byte, 2*(h.end-at))
	i := int(at%int64(len(h.data)/2)) * 2
	n := copy(p, h.data[i:])
	copy(p[n:], h.data)
	return p, nil
}
func pcmInput(r io.Reader) (io.Reader, error) {
	var h [12]byte
	if _, e := io.ReadFull(r, h[:]); e != nil || string(h[:4]) != "RIFF" || string(h[8:]) != "WAVE" {
		return nil, invalid
	}
	limit := int64(order.Uint32(h[4:])) - 4
	fmtOK := false
	for limit >= 8 {
		var ch [8]byte
		if _, e := io.ReadFull(r, ch[:]); e != nil {
			return nil, e
		}
		n := int64(order.Uint32(ch[4:]))
		limit -= 8
		if n > limit {
			return nil, invalid
		}
		switch string(ch[:4]) {
		case "fmt ":
			var h [16]byte
			if n != 16 || fmtOK {
				return nil, invalid
			}
			if _, e := io.ReadFull(r, h[:]); e != nil {
				return nil, e
			}
			fmtOK = order.Uint16(h[:]) == 1 && order.Uint16(h[2:]) == 1 && order.Uint32(h[4:]) == 16000 && order.Uint32(h[8:]) == 32000 && order.Uint16(h[12:]) == 2 && order.Uint16(h[14:]) == 16
		case "data":
			if !fmtOK || n%2 != 0 || n == 0 {
				return nil, invalid
			}
			return &exactPCM{r, n}, nil
		default:
			if n > 1<<20 {
				return nil, invalid
			}
			if _, e := io.CopyN(io.Discard, r, n); e != nil {
				return nil, e
			}
		}
		if n%2 != 0 {
			if _, e := io.CopyN(io.Discard, r, 1); e != nil {
				return nil, e
			}
		}
		limit -= n + n%2
	}
	return nil, invalid
}

type exactPCM struct {
	r io.Reader
	n int64
}

func (x *exactPCM) Read(p []byte) (int, error) {
	if x.n == 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > x.n {
		p = p[:x.n]
	}
	n, e := x.r.Read(p)
	x.n -= int64(n)
	if e == io.EOF && x.n > 0 {
		e = invalid
	}
	return n, e
}
func wavePCM(data []byte) []byte {
	var b bytes.Buffer
	b.WriteString("RIFF")
	binary.Write(&b, order, uint32(len(data)+36))
	b.WriteString("WAVEfmt ")
	for _, n := range []any{uint32(16), uint16(1), uint16(1), uint32(16000), uint32(32000), uint16(2), uint16(16)} {
		binary.Write(&b, order, n)
	}
	b.WriteString("data")
	binary.Write(&b, order, uint32(len(data)))
	b.Write(data)
	return b.Bytes()
}
