package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 8 && os.Args[1] == "initial" {
		fmt.Println("READY 1 1.28.2")
		var end int64
		for {
			var h [3]byte
			if _, e := io.ReadFull(os.Stdin, h[:]); e == io.EOF {
				os.Exit(0)
			} else if e != nil {
				os.Exit(2)
			}
			n := int(binary.LittleEndian.Uint16(h[1:]))
			b := make([]byte, n*2)
			if _, e := io.ReadFull(os.Stdin, b); e != nil {
				os.Exit(3)
			}
			end += int64(n)
			var c int64
			if end%64000 == 3200 {
				c = end - 1600
			}
			fmt.Printf("FRAME %d %d\n", end, c)
		}
	}
	os.Exit(m.Run())
}
func TestFramedHandoff(t *testing.T) {
	exe, _ := os.Executable()
	s, m, close, e := local("")
	if e != nil {
		t.Fatal(e)
	}
	defer close()
	pcm := bytes.Repeat([]byte{17, 0}, 5401)
	ctx, stop := context.WithTimeout(context.Background(), 7*time.Second)
	defer stop()
	r, e := run(ctx, settings{exe, t.TempDir(), "initial", "", 2, false}, bytes.NewReader(pcm), s)
	if e != nil {
		t.Fatal(e)
	}
	if len(r.Turns) != 1 || r.Turns[0].Status != "OK" || r.Samples != 5401 || m.stats.Hash != fmt.Sprintf("%x", sha256.Sum256(pcm)) {
		t.Fatalf("bad handoff %+v", r)
	}
}
