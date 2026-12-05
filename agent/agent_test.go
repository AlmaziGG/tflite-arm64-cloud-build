package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRingWindows(t *testing.T) {
	for _, s := range []int{2, 4, 5} {
		r := history{data: make([]byte, 32000*s)}
		source := bytes.Repeat([]byte{11, 22, 33, 44}, 8000*(s+1))
		for i := 0; i < len(source); i += 160 {
			r.add(source[i : i+160])
		}
		start := r.end - int64(s*16000)
		got, e := r.from(start)
		if e != nil || !bytes.Equal(got, source[start*2:]) {
			t.Fatal(s)
		}
		if _, e = r.from(start - 1); e == nil {
			t.Fatal("expired")
		}
	}
}
func TestWave(t *testing.T) {
	b := wavePCM([]byte{0, 0, 1, 1})
	for _, idx := range []int{0, 8, 20, 22, 24, 28, 32, 34} {
		x := bytes.Clone(b)
		x[idx] ^= 1
		if _, e := pcmInput(bytes.NewReader(x)); e == nil {
			t.Fatal(idx)
		}
	}
	r, e := pcmInput(bytes.NewReader(b[:len(b)-1]))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = io.ReadAll(r); e == nil {
		t.Fatal("truncated")
	}
}
func TestText(t *testing.T) {
	for k, v := range map[string]string{"Алиса, привет": "привет", "Где Алиса?": "Где Алиса?", "АЛИСА": "", "Алиса2": "Алиса2"} {
		if command(k) != v {
			t.Fatal(k)
		}
	}
	if speakable("## **Цена** −2,5 руб. [1]") != "Цена −2,5 руб. [1]" {
		t.Fatal("semantic loss")
	}
}
func TestTurns(t *testing.T) {
	for i := 0; i < 22; i++ {
		failure := ""
		if i < 6 {
			failure = []string{"asr", "llm", "tts"}[i%3]
		}
		s, m, close, e := local(failure)
		if e != nil {
			t.Fatal(e)
		}
		ch := make(chan []byte, 1)
		ch <- []byte{12, 0}
		closeAudio(ch)
		o := process(context.Background(), s, ch, nil, turn{ID: i + 1}, time.Now(), "")
		close()
		if (o.turn.Status == "OK") != (failure == "") || m.stats.ASR != 1 || m.stats.Samples != 1 {
			t.Fatal(i, o.turn.Status)
		}
		if failure == "asr" && m.stats.LLM != 0 || failure == "llm" && m.stats.TTS != 0 {
			t.Fatal("downstream call")
		}
	}
}
func closeAudio(ch chan []byte) { close(ch) }
func TestCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s, _, cleanup, e := local("")
	if e != nil {
		t.Fatal(e)
	}
	defer cleanup()
	if _, e = s.recognize(ctx, make(chan []byte)); e == nil {
		t.Fatal("cancel")
	}
}
func TestProtocolFailures(t *testing.T) {
	for _, body := range []string{"data: broken\n", "data: [DONE]\n", "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"secret\"},\"finish_reason\":\"stop\"}]}\ndata: [DONE]\n", "data: " + strings.Repeat("a", 70000)} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, body)
		}))
		s := services{http: srv.Client(), llmURL: srv.URL, ttsURL: srv.URL}
		if _, e := s.answer(context.Background(), nil, "q"); e == nil {
			t.Fatal("bad SSE")
		}
		if _, e := s.synthesize(context.Background(), "q"); e == nil {
			t.Fatal("bad audio")
		}
		srv.Close()
	}
}
func TestGrant(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX owner mode")
	}
	b := []byte{1}
	g := grant{fmt.Sprintf("%x", sha256.Sum256(b)), "kz", true, true, time.Now().Add(time.Minute), 100, 7, 5, .10}
	p := filepath.Join(t.TempDir(), "grant")
	write := func() {
		d, _ := json.Marshal(g)
		if err := os.WriteFile(p, d, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	if consume(p, []byte{2}) == nil {
		t.Fatal("unapproved audio")
	}
	g.TTS1200KZT = 150
	write()
	if consume(p, b) == nil {
		t.Fatal("over budget")
	}
	g.TTS1200KZT = 5
	write()
	if consume(p, b) != nil || consume(p, b) == nil {
		t.Fatal("restart replay")
	}
}
