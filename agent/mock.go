package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	stt "github.com/yandex-cloud/go-genproto/yandex/cloud/ai/stt/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
)

type meter struct {
	ASR, LLM, TTS int
	Samples       int
	Hash          string
}
type mock struct {
	stt.UnimplementedRecognizerServer
	mu    sync.Mutex
	stats meter
	fail  string
}

func (m *mock) RecognizeStreaming(s stt.Recognizer_RecognizeStreamingServer) error {
	m.mu.Lock()
	m.stats.ASR++
	m.mu.Unlock()
	md, _ := metadata.FromIncomingContext(s.Context())
	if strings.Join(md.Get("authorization"), "") != "Api-Key mock" {
		return invalid
	}
	o, e := s.Recv()
	if e != nil || !proto.Equal(o, options()) {
		return invalid
	}
	h := sha256.New()
	size := 0
	for {
		r, e := s.Recv()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		b := r.GetChunk().GetData()
		if len(b) == 0 || len(b)%2 != 0 || len(b) > 3200 {
			return invalid
		}
		size += len(b)
		h.Write(b)
	}
	m.mu.Lock()
	m.stats.Samples = size / 2
	m.stats.Hash = fmt.Sprintf("%x", h.Sum(nil))
	m.mu.Unlock()
	if size == 0 || m.fail == "asr" {
		return invalid
	}
	a := &stt.AlternativeUpdate{Alternatives: []*stt.Alternative{{Text: "Алиса, какой сегодня день?"}}}
	return s.Send(&stt.StreamingResponse{Event: &stt.StreamingResponse_Final{Final: a}})
}
func local(failure string) (services, *mock, func(), error) {
	m := &mock{fail: failure}
	l := bufconn.Listen(64 << 10)
	server := grpc.NewServer()
	stt.RegisterRecognizerServer(server, m)
	go server.Serve(l)
	c, e := grpc.NewClient("passthrough:///mock", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return l.DialContext(ctx) }))
	if e != nil {
		server.Stop()
		return services{}, nil, nil, e
	}
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v map[string]any
		if r.Method != "POST" || json.NewDecoder(io.LimitReader(r.Body, 24000)).Decode(&v) != nil {
			http.Error(w, "request", 400)
			return
		}
		switch r.URL.Path {
		case "/chat/completions":
			m.mu.Lock()
			m.stats.LLM++
			m.mu.Unlock()
			msgs, ok := v["messages"].([]any)
			if !ok || len(msgs) < 2 || r.Header.Get("Authorization") != "Bearer mock" || v["model"] != "deepseek-flash" || v["stream"] != true || m.fail == "llm" {
				http.Error(w, "request", 400)
				return
			}
			last, _ := msgs[len(msgs)-1].(map[string]any)
			if last["content"] != "какой сегодня день?" {
				http.Error(w, "transcript", 400)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"model\":\"deepseek-flash\",\"choices\":[{\"delta\":{\"reasoning_content\":\"private\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"Тестовый ответ.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
		case "/tts/v3/utteranceSynthesis":
			m.mu.Lock()
			m.stats.TTS++
			m.mu.Unlock()
			if v["text"] != "Тестовый ответ." || r.Header.Get("Authorization") != "Api-Key mock" || m.fail == "tts" {
				http.Error(w, "request", 400)
				return
			}
			for i := 0; i < 2; i++ {
				json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"audioChunk": map[string]any{"data": make([]byte, 1600)}}})
			}
		default:
			http.NotFound(w, r)
		}
	}))
	return services{stt.NewRecognizerClient(c), web.Client(), web.URL + "/chat/completions", web.URL + "/tts/v3/utteranceSynthesis", "mock", "mock", "alena"}, m, func() { web.Close(); c.Close(); server.Stop(); l.Close() }, nil
}
