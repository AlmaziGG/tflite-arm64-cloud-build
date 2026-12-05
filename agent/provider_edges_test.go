package main

import (
	"context"
	"encoding/json"
	"fmt"
	stt "github.com/yandex-cloud/go-genproto/yandex/cloud/ai/stt/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type scripted struct {
	stt.UnimplementedRecognizerServer
	scenario string
}

func (d scripted) RecognizeStreaming(s stt.Recognizer_RecognizeStreamingServer) error {
	first, e := s.Recv()
	if e != nil {
		return e
	}
	model := first.GetSessionOptions().GetRecognitionModel()
	raw := model.GetAudioFormat().GetRawAudio()
	if model.GetModel() != "general" || raw.GetAudioEncoding() != stt.RawAudio_LINEAR16_PCM || raw.GetAudioChannelCount() != 1 || raw.GetSampleRateHertz() != 16000 || strings.Join(model.GetLanguageRestriction().GetLanguageCode(), "") != "ru-RU" {
		return status.Error(codes.InvalidArgument, "options")
	}
	for {
		r, e := s.Recv()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		if string(r.GetChunk().GetData()) != "ab" {
			return invalid
		}
	}
	alt := func(x string) *stt.AlternativeUpdate {
		return &stt.AlternativeUpdate{Alternatives: []*stt.Alternative{{Text: x}}}
	}
	if e := s.Send(&stt.StreamingResponse{Event: &stt.StreamingResponse_Partial{Partial: alt("ignored")}}); e != nil {
		return e
	}
	switch d.scenario {
	case "empty":
		return nil
	case "auth":
		return status.Error(codes.PermissionDenied, "mock")
	case "limited":
		return status.Error(codes.ResourceExhausted, "mock")
	}
	for i, x := range []string{"raw", "second"} {
		if e = s.Send(&stt.StreamingResponse{AudioCursors: &stt.AudioCursors{FinalIndex: int64(i)}, Event: &stt.StreamingResponse_Final{Final: alt(x)}}); e != nil {
			return e
		}
	}
	return s.Send(&stt.StreamingResponse{Event: &stt.StreamingResponse_FinalRefinement{FinalRefinement: &stt.FinalRefinement{FinalIndex: 0, Type: &stt.FinalRefinement_NormalizedText{NormalizedText: alt("first")}}}})
}
func TestRecognitionContract(t *testing.T) {
	for _, mode := range []string{"empty", "auth", "limited", "multiple"} {
		t.Run(mode, func(t *testing.T) {
			l := bufconn.Listen(32000)
			s := grpc.NewServer()
			stt.RegisterRecognizerServer(s, scripted{scenario: mode})
			go s.Serve(l)
			defer s.Stop()
			defer l.Close()
			c, e := grpc.NewClient("passthrough:///fixture", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return l.DialContext(ctx) }))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			ch := make(chan []byte, 1)
			ch <- []byte("ab")
			close(ch)
			got, e := (services{stt: stt.NewRecognizerClient(c)}).recognize(context.Background(), ch)
			if (e == nil) != (mode == "empty" || mode == "multiple") || mode == "multiple" && got != "first second" || mode == "empty" && got != "" {
				t.Fatal(got, e)
			}
		})
	}
}
func TestFragmentedAnswer(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Thinking struct{ Type string }
			Max      int `json:"max_tokens"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.Thinking.Type != "disabled" || req.Max != 256 {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for _, b := range []byte(": keepalive\ndata: {\"choices\":[{\"delta\":{\"content\":\"Привет\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n") {
			w.Write([]byte{b})
			w.(http.Flusher).Flush()
		}
	}))
	defer s.Close()
	p := services{llmURL: s.URL, http: s.Client()}
	text, e := p.answer(context.Background(), nil, "x")
	if text != "Привет" || e != nil {
		t.Fatal(e)
	}
	p.http = &http.Client{Timeout: time.Second}
	if _, e = p.answer(context.Background(), nil, "x"); e == nil {
		t.Fatal("untrusted certificate accepted")
	}
}

type faultTransport struct {
	base     http.RoundTripper
	requests int
}

func (f *faultTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/chat/completions") {
		f.requests++
		if f.requests%4 == 2 && f.requests <= 18 {
			return nil, fmt.Errorf("test disconnect")
		}
	}
	return f.base.RoundTrip(r)
}
func TestPersistentRecovery(t *testing.T) {
	if os.Getenv("P4_LONG") != "1" {
		t.Skip("dedicated timed job")
	}
	s, m, cleanup, e := local("")
	if e != nil {
		t.Fatal(e)
	}
	defer cleanup()
	s.http.Transport = &faultTransport{base: s.http.Transport}
	exe, _ := os.Executable()
	r, e := run(context.Background(), settings{exe, t.TempDir(), "initial", "", 2, false}, io.LimitReader(zeros{}, int64(22*4*32000)), s)
	if e != nil || len(r.Turns) != 22 || m.stats.ASR != 22 || m.stats.TTS != 17 {
		t.Fatalf("turns=%d counts=%+v error=%v", len(r.Turns), m.stats, e)
	}
	for i, x := range r.Turns {
		fail := (i+1)%4 == 2 && i+1 <= 18
		if (x.Status == "OK") == fail || x.RearmMS <= x.WakeMS {
			t.Fatal(i, x.Status)
		}
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
