package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	stt "github.com/yandex-cloud/go-genproto/yandex/cloud/ai/stt/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type grant struct {
	WAVSHA256, Region                                   string
	AllowAudio, AllowCharges                            bool
	Expires                                             time.Time
	MaxSpeechKZT, ASR20sKZT, TTS1200KZT, MaxDeepSeekUSD float64
}

func validKeys() bool {
	for _, k := range []string{"DEEPSEEK_API_KEY", "YANDEX_API_KEY"} {
		v := os.Getenv(k)
		if len(v) < 12 || strings.ContainsAny(v, " \r\n<>") || strings.Contains(strings.ToLower(v), "example") {
			return false
		}
	}
	return os.Getenv("YANDEX_REGION") == "kz" && (os.Getenv("DEEPSEEK_MODEL") == "" || os.Getenv("DEEPSEEK_MODEL") == "deepseek-flash")
}
func consume(path string, wav []byte) error {
	fi, e := os.Lstat(path)
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Size() > 4096 {
		return invalid
	}
	data, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	var g grant
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&g) != nil || !g.AllowAudio || !g.AllowCharges || g.Region != "kz" || g.WAVSHA256 != fmt.Sprintf("%x", sha256.Sum256(wav)) || time.Until(g.Expires) <= 0 || time.Until(g.Expires) > time.Hour || g.ASR20sKZT <= 0 || g.TTS1200KZT <= 0 || g.MaxSpeechKZT > 100 || g.ASR20sKZT+g.TTS1200KZT > g.MaxSpeechKZT || g.MaxDeepSeekUSD < 0.01 || g.MaxDeepSeekUSD > 0.10 {
		return invalid
	}
	f, e := os.OpenFile(path+".used", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	return f.Close()
}
func entry() error {
	mode := flag.String("mode", "mock", "mock or live")
	file := flag.String("wav", "", "input PCM WAV (default raw stdin)")
	out := flag.String("output", "", "new WAV path (default timed discard)")
	exe := flag.String("detector", "", "path to skat-wake")
	model := flag.String("model-dir", "", "model directory")
	policy := flag.String("policy", "initial", "initial or mock-only anywhere")
	seconds := flag.Int("ring", 2, "2 to 5 seconds")
	approval := flag.String("grant", "", "local single-use grant")
	check := flag.Bool("check-config", false, "offline configuration check")
	version := flag.Bool("version", false, "print version")
	self := flag.Bool("self-test", false, "offline PCM test")
	flag.Parse()
	if *version {
		fmt.Println("skat-agent phase4 / protocol 1")
		return nil
	}
	if *self {
		r, e := pcmInput(bytes.NewReader(wavePCM([]byte{1, 2})))
		if e != nil {
			return e
		}
		b, e := io.ReadAll(r)
		if e != nil || !bytes.Equal(b, []byte{1, 2}) {
			return invalid
		}
		fmt.Println("PCM self-test OK")
		return nil
	}
	live := *mode == "live"
	if !live && *mode != "mock" || *seconds < 2 || *seconds > 5 || *policy != "initial" && (*policy != "anywhere" || live) {
		return invalid
	}
	if live && (!validKeys() || os.Getenv("CI") != "") {
		return invalid
	}
	if *check {
		fmt.Println("configuration OK")
		return nil
	}
	if *exe == "" || *model == "" {
		return invalid
	}
	var input io.Reader = os.Stdin
	var wav []byte
	if *file != "" {
		f, e := os.Open(*file)
		if e != nil {
			return invalid
		}
		defer f.Close()
		var source io.Reader = f
		if live {
			wav, e = io.ReadAll(io.LimitReader(f, 4<<20))
			if e != nil || len(wav) >= 4<<20 {
				return invalid
			}
			source = bytes.NewReader(wav)
		}
		input, e = pcmInput(source)
		if e != nil {
			return invalid
		}
	}
	var svc services
	var m *mock
	if live {
		if *file == "" || consume(*approval, wav) != nil {
			return invalid
		}
		opts := credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})
		conn, e := grpc.NewClient("dns:///stt.api.ml.yandexcloud.kz:443", grpc.WithTransportCredentials(opts), grpc.WithDisableRetry(), grpc.WithNoProxy(), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(128<<10)))
		if e != nil {
			return e
		}
		defer conn.Close()
		svc = services{stt.NewRecognizerClient(conn), &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, "https://api.deepseek.com/chat/completions", "https://tts.api.ml.yandexcloud.kz/tts/v3/utteranceSynthesis", os.Getenv("YANDEX_API_KEY"), os.Getenv("DEEPSEEK_API_KEY"), "alena"}
	} else {
		var close func()
		var e error
		svc, m, close, e = local("")
		if e != nil {
			return e
		}
		defer close()
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	res, e := run(ctx, settings{*exe, *model, *policy, *out, *seconds, live}, input, svc)
	if e != nil {
		return e
	}
	if m != nil {
		m.mu.Lock()
		copy := m.stats
		res.Mock = &copy
		m.mu.Unlock()
	}
	if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
		return err
	}
	for _, t := range res.Turns {
		if t.Status != "OK" {
			return invalid
		}
	}
	return nil
}
func main() {
	if err := entry(); err != nil {
		if stage, ok := err.(fault); ok {
			fmt.Fprintln(os.Stderr, "stage", stage)
		}
		fmt.Fprintln(os.Stderr, "agent stopped: configuration, input, detector or session error")
		os.Exit(1)
	}
}

type fault string

func (f fault) Error() string { return string(f) }
