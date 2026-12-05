package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

type turn struct {
	Marks                                         map[string]int64
	ID                                            int
	Candidate, Confirmed, Start, End              int64
	InputSHA                                      string
	WakeMS, ASRMS, LLMMS, TTSMS, DrainMS, RearmMS int64
	OutputSamples                                 int
	Status                                        string
}
type result struct {
	Version  int
	Samples  int64
	QueueMax int
	Turns    []turn
	Mock     *meter
}
type settings struct {
	exe, model, policy, out string
	seconds                 int
	single                  bool
}

func command(t string) string {
	t = strings.TrimSpace(t)
	i := strings.IndexFunc(t, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) && r != '_' })
	if i < 0 {
		i = len(t)
	}
	if strings.EqualFold(t[:i], "алиса") {
		return strings.TrimLeft(t[i:], " ,.!?:;—-")
	}
	return t
}

type outcome struct {
	turn turn
	q, a string
}

func process(ctx context.Context, svc services, ch <-chan []byte, hist []msg, t turn, start time.Time, out string) (o outcome) {
	timer := &timeline{start: start, marks: map[string]int64{}}
	ctx = context.WithValue(ctx, timeKey{}, timer)
	defer func() { o.turn.Marks = timer.snapshot() }()
	o.turn = t
	o.turn.Status = "ASR_ERROR"
	q, e := svc.recognize(ctx, ch)
	if e != nil {
		return
	}
	q = command(q)
	o.turn.ASRMS = time.Since(start).Milliseconds()
	if q == "" || len(q) > 4096 {
		o.turn.Status = "EMPTY"
		return
	}
	o.turn.Status = "LLM_ERROR"
	a, e := svc.answer(ctx, hist, q)
	if e != nil {
		return
	}
	o.turn.LLMMS = time.Since(start).Milliseconds()
	o.turn.Status = "TTS_ERROR"
	pcm, e := svc.synthesize(ctx, a)
	if e != nil {
		return
	}
	o.turn.TTSMS = time.Since(start).Milliseconds()
	o.turn.Status = "PLAYBACK_ERROR"
	if out != "" {
		name := out
		if t.ID > 1 {
			name = fmt.Sprintf("%s.%d.wav", out, t.ID)
		}
		f, e := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return
		}
		_, e = f.Write(wavePCM(pcm))
		closeErr := f.Close()
		if e != nil || closeErr != nil {
			return
		}
	}
	mark(ctx, "sink_start")
	if delay(ctx, time.Duration(len(pcm))*time.Second/32000) != nil {
		return
	}
	o.turn.DrainMS = time.Since(start).Milliseconds()
	o.turn.OutputSamples = len(pcm) / 2
	o.turn.Status = "OK"
	o.q = q
	o.a = a
	return
}
func run(parent context.Context, c settings, in io.Reader, svc services) (res result, err error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	exe, e := filepath.Abs(c.exe)
	if e != nil {
		return res, e
	}
	var child *exec.Cmd
	var w io.WriteCloser
	var scan *bufio.Scanner
	for attempt := 0; attempt < 2; attempt++ {
		child = exec.CommandContext(ctx, exe, c.policy, "1", "0", "1", "20", "0", "0")
		child.Dir = c.model
		child.Env = []string{"LD_LIBRARY_PATH=" + os.Getenv("LD_LIBRARY_PATH"), "LANG=C"}
		w, e = child.StdinPipe()
		if e != nil {
			return res, e
		}
		stdout, e := child.StdoutPipe()
		if e != nil {
			return res, e
		}
		if e = child.Start(); e != nil {
			return res, e
		}
		scan = bufio.NewScanner(stdout)
		process := child.Process
		readyTimeout := time.AfterFunc(15*time.Second, func() { process.Kill() })
		ready := scan.Scan() && scan.Text() == "READY 1 1.28.2"
		stopped := readyTimeout.Stop()
		if ready && stopped {
			break
		}
		w.Close()
		child.Process.Kill()
		child.Wait()
		if attempt == 1 || delay(ctx, 250*time.Millisecond) != nil {
			return res, fault("detector_ready")
		}
	}
	defer func() { w.Close(); cancel(); child.Wait() }()
	start := time.Now()
	res.Version = 1
	frames := make(chan []byte, 50)
	producer := make(chan error, 1)
	go func() {
		defer close(frames)
		count := 0
		for {
			b := make([]byte, 640)
			n, e := io.ReadFull(in, b)
			if n%2 != 0 || e != nil && e != io.ErrUnexpectedEOF && e != io.EOF {
				producer <- invalid
				return
			}
			if n > 0 {
				count += n
				if delay(ctx, time.Until(start.Add(time.Duration(count)*time.Second/32000))) != nil {
					producer <- ctx.Err()
					return
				}
				select {
				case frames <- b[:n]:
				default:
					producer <- fmt.Errorf("capture overflow")
					cancel()
					return
				}
			}
			if e != nil {
				producer <- nil
				return
			}
		}
	}()
	ring := history{data: make([]byte, c.seconds*32000)}
	var ch chan []byte
	var done chan outcome
	var stop context.CancelFunc
	var cut, guard int64
	var quiet int
	var hist []msg
	var expires time.Time
	var hash = sha256.New()
	var end int64
	reset := false
	finish := func(o outcome) {
		if ch != nil {
			close(ch)
			ch = nil
		}
		stop()
		done = nil
		o.turn.End = end
		o.turn.InputSHA = fmt.Sprintf("%x", hash.Sum(nil))
		guard = ring.end + 6400
		res.Turns = append(res.Turns, o.turn)
		if o.turn.Status == "OK" {
			hist = append(hist, msg{"user", o.q}, msg{"assistant", o.a})
			for len(hist) > 12 || historySize(hist) > 12288 {
				hist = hist[2:]
			}
			expires = time.Now().Add(15 * time.Minute)
		}
	}
	defer func() {
		if ch != nil {
			close(ch)
		}
		if done != nil {
			stop()
			<-done
		}
	}()
	for {
		var b []byte
		var ok bool
		select {
		case <-ctx.Done():
			return res, ctx.Err()
		case b, ok = <-frames:
		}
		if !ok {
			break
		}
		res.QueueMax = max(res.QueueMax, len(frames)+1)
		if done != nil {
			select {
			case o := <-done:
				finish(o)
			default:
			}
		}
		if guard > 0 && ring.end >= guard {
			reset = true
			guard = 0
			res.Turns[len(res.Turns)-1].RearmMS = time.Since(start).Milliseconds()
		}
		var header [3]byte
		if reset {
			header[0] = 1
			reset = false
		}
		order.PutUint16(header[1:], uint16(len(b)/2))
		watch := time.AfterFunc(3*time.Second, cancel)
		_, e = w.Write(append(header[:], b...))
		if e != nil || !scan.Scan() {
			watch.Stop()
			return res, fault("detector_frame_io")
		}
		watch.Stop()
		ring.add(b)
		res.Samples = ring.end
		var position, candidate int64
		if n, e := fmt.Sscanf(scan.Text(), "FRAME %d %d", &position, &candidate); n != 2 || e != nil || position != ring.end || candidate < 0 || candidate > position {
			return res, fault("detector_frame_order")
		}
		if ch != nil {
			select {
			case ch <- b:
				hash.Write(b)
				end = position
			default:
				stop()
				close(ch)
				ch = nil
				continue
			}
			if loud(b) {
				quiet = 0
			} else {
				quiet += len(b) / 2
			}
			if quiet >= 16000 || position >= cut {
				close(ch)
				ch = nil
			}
			continue
		}
		if candidate == 0 || done != nil || guard != 0 || c.single && len(res.Turns) > 0 {
			continue
		}
		if len(res.Turns) >= 256 {
			return res, fault("session_limit")
		}
		first := max(int64(0), candidate-16000)
		prefix, e := ring.from(first)
		if e != nil {
			return res, e
		}
		ch = make(chan []byte, 260)
		ch <- prefix
		hash.Reset()
		hash.Write(prefix)
		end = position
		cut = first + 320000
		quiet = 0
		session, sc := context.WithTimeout(ctx, 75*time.Second)
		stop = sc
		done = make(chan outcome, 1)
		if time.Now().After(expires) {
			hist = nil
		}
		t := turn{ID: len(res.Turns) + 1, Candidate: candidate, Confirmed: position, Start: first, WakeMS: time.Since(start).Milliseconds()}
		go func(ch <-chan []byte, d chan outcome, history []msg) {
			d <- process(session, svc, ch, history, t, start, c.out)
		}(ch, done, append([]msg(nil), hist...))
	}
	if e := <-producer; e != nil {
		return res, e
	}
	if ch != nil {
		close(ch)
		ch = nil
	}
	if done != nil {
		finish(<-done)
	}
	return res, ctx.Err()
}
func historySize(m []msg) int {
	n := 0
	for _, x := range m {
		n += len(x.Content)
	}
	return n
}
func loud(b []byte) bool {
	var power int64
	for i := 0; i < len(b); i += 2 {
		x := int64(int16(order.Uint16(b[i:])))
		power += x * x
	}
	return power > int64(len(b)/2)*240*240
}
