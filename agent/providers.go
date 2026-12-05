package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	stt "github.com/yandex-cloud/go-genproto/yandex/cloud/ai/stt/v3"
	"google.golang.org/grpc/metadata"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type services struct {
	stt                               stt.RecognizerClient
	http                              *http.Client
	llmURL, ttsURL, ykey, dkey, voice string
}
type msg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func options() *stt.StreamingRequest {
	return &stt.StreamingRequest{Event: &stt.StreamingRequest_SessionOptions{SessionOptions: &stt.StreamingOptions{RecognitionModel: &stt.RecognitionModelOptions{Model: "general", AudioFormat: &stt.AudioFormatOptions{AudioFormat: &stt.AudioFormatOptions_RawAudio{RawAudio: &stt.RawAudio{AudioEncoding: stt.RawAudio_LINEAR16_PCM, SampleRateHertz: 16000, AudioChannelCount: 1}}}, LanguageRestriction: &stt.LanguageRestrictionOptions{RestrictionType: stt.LanguageRestrictionOptions_WHITELIST, LanguageCode: []string{"ru-RU"}}}}}}
}
func (s services) recognize(parent context.Context, frames <-chan []byte) (string, error) {
	ctx, cancel := context.WithTimeout(metadata.AppendToOutgoingContext(parent, "authorization", "Api-Key "+s.ykey), 27*time.Second)
	defer cancel()
	stream, e := s.stt.RecognizeStreaming(ctx)
	if e != nil {
		return "", e
	}
	if e = stream.Send(options()); e != nil {
		return "", e
	}
	type response struct {
		text string
		err  error
	}
	done := make(chan response, 1)
	go func() {
		parts := map[int64]string{}
		normalized := map[int64]bool{}
		var events int
		for {
			r, e := stream.Recv()
			if e == io.EOF {
				ids := make([]int64, 0, len(parts))
				for k := range parts {
					ids = append(ids, k)
				}
				sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
				var words []string
				for _, id := range ids {
					words = append(words, parts[id])
				}
				done <- response{strings.Join(words, " "), nil}
				return
			}
			if e != nil {
				done <- response{"", e}
				return
			}
			events++
			if events > 2048 {
				done <- response{"", invalid}
				return
			}
			if r.GetPartial() != nil {
				mark(ctx, "asr_partial")
			}
			a := r.GetFinal()
			if a != nil {
				mark(ctx, "asr_final")
			}
			key := r.GetAudioCursors().GetFinalIndex()
			if z := r.GetFinalRefinement(); z != nil {
				a = z.GetNormalizedText()
				key = z.GetFinalIndex()
				normalized[key] = true
			} else if normalized[key] {
				continue
			}
			if a != nil && len(a.Alternatives) > 0 {
				t := a.Alternatives[0].Text
				if len(t) > 4096 || len(parts) > 16 {
					done <- response{"", invalid}
					return
				}
				parts[key] = t
			}
		}
	}()
	total := 0
	started := time.Now()
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case v := <-done:
			if v.err != nil {
				return "", v.err
			}
			return "", invalid
		case b, ok := <-frames:
			if !ok {
				mark(ctx, "capture_sent")
				if e = stream.CloseSend(); e != nil {
					return "", e
				}
				select {
				case v := <-done:
					return v.text, v.err
				case <-time.After(5 * time.Second):
					return "", invalid
				case <-ctx.Done():
					return "", ctx.Err()
				}
			}
			for len(b) > 0 {
				n := min(len(b), 3200)
				if n%2 != 0 || total+n > 640000 {
					return "", invalid
				}
				if e = delay(ctx, time.Until(started.Add(time.Duration(total)*time.Second/32000))); e != nil {
					return "", e
				}
				e = stream.Send(&stt.StreamingRequest{Event: &stt.StreamingRequest_Chunk{Chunk: &stt.AudioChunk{Data: b[:n]}}})
				if e != nil {
					return "", e
				}
				total += n
				b = b[n:]
			}
		}
	}
}
func delay(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s services) post(ctx context.Context, url, key string, body any) (*http.Response, error) {
	b, e := json.Marshal(body)
	if e != nil {
		return nil, e
	}
	req, e := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(b))
	if e != nil {
		return nil, e
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", key)
	r, e := s.http.Do(req)
	if e != nil {
		return nil, e
	}
	if r.StatusCode != 200 {
		r.Body.Close()
		return nil, errors.New("provider status " + http.StatusText(r.StatusCode))
	}
	return r, nil
}
func (s services) answer(ctx context.Context, history []msg, q string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	first := time.AfterFunc(15*time.Second, cancel)
	defer first.Stop()
	m := append([]msg{{"system", "Ты СКАТ. Отвечай по-русски кратко обычным текстом. У тебя нет инструментов."}}, history...)
	m = append(m, msg{"user", q})
	r, e := s.post(ctx, s.llmURL, "Bearer "+s.dkey, map[string]any{"model": "deepseek-flash", "stream": true, "thinking": map[string]string{"type": "disabled"}, "max_tokens": 256, "messages": m})
	if e != nil {
		return "", e
	}
	defer r.Body.Close()
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "text/event-stream") {
		return "", invalid
	}
	scan := bufio.NewScanner(io.LimitReader(r.Body, 262145))
	var out strings.Builder
	stop := false
	for scan.Scan() {
		line := scan.Text()
		if line == "" || strings.HasPrefix(line, ":") {
			continue
		}
		data, ok := strings.CutPrefix(line, "data:")
		if !ok {
			return "", invalid
		}
		data = strings.TrimSpace(data)
		if data == "[DONE]" {
			if stop && out.Len() > 0 {
				return out.String(), nil
			}
			return "", invalid
		}
		var p struct {
			Error   json.RawMessage
			Model   string
			Choices []struct {
				Delta struct {
					Content string
					Refusal string
				}
				Finish string `json:"finish_reason"`
			}
		}
		if !utf8.ValidString(data) || json.Unmarshal([]byte(data), &p) != nil || len(p.Error) > 0 || len(p.Choices) > 1 {
			return "", invalid
		}
		for _, c := range p.Choices {
			if c.Delta.Refusal != "" || (c.Finish != "" && c.Finish != "stop") || stop {
				return "", invalid
			}
			if c.Delta.Content != "" {
				mark(ctx, "llm_first_answer")
				first.Stop()
				out.WriteString(c.Delta.Content)
			}
			stop = c.Finish == "stop"
			if utf8.RuneCountInString(out.String()) > 1200 {
				return "", invalid
			}
		}
	}
	return "", invalid
}
func speakable(t string) string {
	t = strings.ReplaceAll(t, "**", "")
	t = strings.TrimSpace(strings.TrimLeft(t, "#"))
	return strings.Join(strings.FieldsFunc(t, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
}
func (s services) synthesize(ctx context.Context, text string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	timer := time.AfterFunc(10*time.Second, cancel)
	defer timer.Stop()
	text = speakable(text)
	if text == "" || utf8.RuneCountInString(text) > 1200 {
		return nil, invalid
	}
	r, e := s.post(ctx, s.ttsURL, "Api-Key "+s.ykey, map[string]any{"text": text, "hints": []map[string]string{{"voice": s.voice}}, "outputAudioSpec": map[string]any{"rawAudio": map[string]any{"audioEncoding": "LINEAR16_PCM", "sampleRateHertz": "16000"}}})
	if e != nil {
		return nil, e
	}
	defer r.Body.Close()
	limited := &io.LimitedReader{R: r.Body, N: 4 << 20}
	dec := json.NewDecoder(limited)
	var out []byte
	for {
		type chunk struct{ Data []byte }
		var p struct {
			Result     struct{ AudioChunk chunk }
			AudioChunk chunk
			Error      json.RawMessage
		}
		e := dec.Decode(&p)
		if e == io.EOF {
			break
		}
		if e != nil || len(p.Error) > 0 {
			return nil, invalid
		}
		b := p.Result.AudioChunk.Data
		if b == nil {
			b = p.AudioChunk.Data
		}
		if len(b) == 0 || len(out)+len(b) > 2<<20 {
			return nil, invalid
		}
		timer.Stop()
		mark(ctx, "tts_first_pcm")
		out = append(out, b...)
	}
	if limited.N == 0 || len(out) == 0 || len(out)%2 != 0 || bytes.HasPrefix(out, []byte("RIFF")) {
		return nil, invalid
	}
	return out, nil
}
