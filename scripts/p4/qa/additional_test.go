//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Stand-in child for transport faults; never compiled into the agent.
func controlledChild(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "detector")
	program := `#!/usr/bin/python3
import sys,time
src=sys.stdin.buffer
print("READY 1 1.28.2",flush=True)
end=0
while True:
    h=src.read(3)
    if not h:break
    n=int.from_bytes(h[1:],"little")
    assert len(src.read(n*2))==n*2
    end+=n
` + body
	if err := os.WriteFile(path, []byte(program), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}
func TestExtraDelayedHandoff(t *testing.T) {
	for _, seconds := range []int{2, 4, 5} {
		// Complete marker preceding confirmation, already in the ring before detection.
		data := make([]byte, 32000)
		for i := 4480; i < 5120; i++ {
			data[i] = byte(i % 251)
		}
		exe := controlledChild(t, "    print('FRAME',end,1600 if end==6400 else 0,flush=True)\n")
		s, m, clean, e := local("")
		if e != nil {
			t.Fatal(e)
		}
		got, e := run(context.Background(), settings{exe, t.TempDir(), "initial", "", seconds, false}, bytes.NewReader(data), s)
		clean()
		h := fmt.Sprintf("%x", sha256.Sum256(data))
		if e != nil || len(got.Turns) != 1 || m.stats.Hash != h || got.Turns[0].InputSHA != h || got.Turns[0].Start != 0 || got.Turns[0].End != 16000 {
			t.Fatal(seconds, e)
		}
	}
}
func TestExtraStaleExitOverflow(t *testing.T) {
	for name, body := range map[string]string{
		"stale":    "    print('FRAME',end-1,0,flush=True)\n",
		"exit":     "    sys.exit(2)\n",
		"overflow": "    time.sleep(2);print('FRAME',end,0,flush=True)\n",
	} {
		t.Run(name, func(t *testing.T) {
			s, m, clean, e := local("")
			if e != nil {
				t.Fatal(e)
			}
			defer clean()
			exe := controlledChild(t, body)
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			_, e = run(ctx, settings{exe, t.TempDir(), "initial", "", 2, false}, io.LimitReader(zeros{}, 96000), s)
			if e == nil || m.stats.ASR+m.stats.LLM+m.stats.TTS != 0 {
				t.Fatal("accepted invalid transport")
			}
		})
	}
}
func TestExtraPlaybackFailureAndGuard(t *testing.T) {
	for _, sinkFails := range []bool{false, true} {
		dir := t.TempDir()
		out := filepath.Join(dir, "reply")
		if sinkFails {
			if e := os.WriteFile(out, []byte("preserve"), 0600); e != nil {
				t.Fatal(e)
			}
		}
		// One accepted event and frequent repeated events while the pipeline is busy or draining.
		exe := controlledChild(t, "    print('FRAME',end,(end-320) if 3200<=end<=24000 else 0,flush=True)\n")
		s, m, clean, e := local("")
		if e != nil {
			t.Fatal(e)
		}
		got, e := run(context.Background(), settings{exe, dir, "initial", out, 2, false}, io.LimitReader(zeros{}, 96000), s)
		clean()
		if e != nil || len(got.Turns) != 1 || m.stats.ASR != 1 || got.Turns[0].RearmMS <= got.Turns[0].WakeMS {
			t.Fatal(sinkFails, e, len(got.Turns))
		}
		if sinkFails {
			v, _ := os.ReadFile(out)
			if string(v) != "preserve" || got.Turns[0].Status != "PLAYBACK_ERROR" {
				t.Fatal("sink overwrite or hidden error")
			}
		} else if got.Turns[0].Status != "OK" {
			t.Fatal("guard")
		}
	}
}
func TestExtraTTSFormats(t *testing.T) {
	for _, tc := range []struct {
		body string
		ok   bool
	}{
		{`{"audioChunk":{"data":"AQI="}}`, true}, {`{"result":{"audioChunk":{"data":"AQI="}}}`, true},
		{`{"error":{"code":7}}`, false}, {`{"audioChunk":{"data":"%%%"}}`, false},
		{`{"audioChunk":{"data":"AQ=="}}`, false}, {`{"audioChunk":{"data":"UklGRg=="}}`, false},
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, tc.body) }))
		s := services{http: server.Client(), ttsURL: server.URL}
		pcm, e := s.synthesize(context.Background(), "Ответ")
		server.Close()
		if (e == nil) != tc.ok || tc.ok && !bytes.Equal(pcm, []byte{1, 2}) {
			t.Fatal(tc.ok, e)
		}
	}
}
func TestExtraPlainAndLimits(t *testing.T) {
	sample := "## **Цена** −2,5 руб. [1], 12 кг, 100 ₸; т. е. [источник](https://example.invalid)"
	if speakable(sample) != strings.TrimPrefix(strings.ReplaceAll(sample, "**", ""), "## ") {
		t.Fatal("semantics lost")
	}
	if _, e := (services{}).synthesize(context.Background(), strings.Repeat("ю", 1201)); e == nil {
		t.Fatal("excessive text")
	}
}
