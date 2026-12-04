package main

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Nazgulion/pqc-check/internal/scan"
)

// palette adds ANSI colors when on.
type palette struct{ on bool }

func (p palette) wrap(code, s string) string {
	if !p.on || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p palette) bold(s string) string   { return p.wrap("1", s) }
func (p palette) dim(s string) string    { return p.wrap("2", s) }
func (p palette) red(s string) string    { return p.wrap("31", s) }
func (p palette) green(s string) string  { return p.wrap("32", s) }
func (p palette) yellow(s string) string { return p.wrap("33", s) }
func (p palette) cyan(s string) string   { return p.wrap("36", s) }

func (p palette) grade(g string) string {
	switch g {
	case "A":
		return p.wrap("1;32", g)
	case "B":
		return p.wrap("32", g)
	case "C":
		return p.wrap("1;33", g)
	case "D":
		return p.wrap("31", g)
	case "F":
		return p.wrap("1;31", g)
	}
	return g
}

func (p palette) severity(sev string) string {
	label := strings.ToUpper(sev)
	switch sev {
	case "critical":
		return p.wrap("1;31", label)
	case "high":
		return p.wrap("31", label)
	case "medium":
		return p.wrap("33", label)
	case "low":
		return p.wrap("36", label)
	case "pass":
		return p.wrap("32", label)
	}
	return p.dim(label)
}

func (p palette) yesNo(ok bool) string {
	if ok {
		return p.green("yes")
	}
	return p.red("no")
}

// code renders `backtick` spans: highlighted with colors, kept as-is without.
// inCode carries an unclosed span across wrapped lines.
func (p palette) code(line string, inCode *bool) string {
	if !p.on {
		return line
	}
	var b strings.Builder
	for _, part := range strings.SplitAfter(line, "`") {
		text, tick := strings.CutSuffix(part, "`")
		if *inCode {
			b.WriteString(p.cyan(text))
		} else {
			b.WriteString(text)
		}
		if tick {
			*inCode = !*inCode
		}
	}
	return b.String()
}

var ansi = regexp.MustCompile("\x1b\\[[0-9;]*m")

func visibleLen(s string) int { return utf8.RuneCountInString(ansi.ReplaceAllString(s, "")) }

// clean removes control characters from text that came from a scanned
// server (banners, headers, certificate names), so a hostile server cannot
// inject terminal escape sequences into the report.
func clean(s string) string {
	if strings.IndexFunc(s, unicode.IsControl) < 0 {
		return s
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}

// wrapText breaks text into lines of at most width visible characters.
func wrapText(text string, width int) []string {
	words := strings.Fields(text)
	var lines []string
	var cur strings.Builder
	for _, w := range words {
		if cur.Len() > 0 && utf8.RuneCountInString(cur.String())+1+utf8.RuneCountInString(w) > width {
			lines = append(lines, cur.String())
			cur.Reset()
		}
		if cur.Len() > 0 {
			cur.WriteByte(' ')
		}
		cur.WriteString(w)
	}
	if cur.Len() > 0 {
		lines = append(lines, cur.String())
	}
	return lines
}

// table prints rows with columns padded to their widest visible cell.
func table(w io.Writer, indent string, rows [][]string) {
	if len(rows) == 0 {
		return
	}
	widths := make([]int, len(rows[0]))
	for _, r := range rows {
		for i, c := range r {
			widths[i] = max(widths[i], visibleLen(c))
		}
	}
	for _, r := range rows {
		var b strings.Builder
		b.WriteString(indent)
		for i, c := range r {
			b.WriteString(c)
			if i < len(r)-1 {
				b.WriteString(strings.Repeat(" ", widths[i]-visibleLen(c)+2))
			}
		}
		fmt.Fprintln(w, strings.TrimRight(b.String(), " "))
	}
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// progress shows a one-line status on stderr while a target is scanned.
type progress struct {
	w       io.Writer
	enabled bool
	tty     bool

	mu          sync.Mutex
	host        string
	total, done int
	start       time.Time
	stop        chan struct{}
	wg          sync.WaitGroup
}

func newProgress(w io.Writer, enabled, tty bool) *progress {
	return &progress{w: w, enabled: enabled, tty: tty}
}

func (p *progress) begin(host string) {
	if !p.enabled {
		return
	}
	p.mu.Lock()
	p.host, p.total, p.done, p.start = host, 0, 0, time.Now()
	p.mu.Unlock()
	if !p.tty {
		fmt.Fprintf(p.w, "Scanning %s ...\n", host)
		return
	}
	frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	if runtime.GOOS == "windows" {
		frames = []string{"|", "/", "-", "\\"}
	}
	p.stop = make(chan struct{})
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		t := time.NewTicker(120 * time.Millisecond)
		defer t.Stop()
		for i := 0; ; i++ {
			p.mu.Lock()
			state := "resolving..."
			if p.total > 0 {
				state = fmt.Sprintf("%d of %d checks done", p.done, p.total)
			}
			line := fmt.Sprintf("%s Scanning %s · %s · %s", frames[i%len(frames)], p.host, state, time.Since(p.start).Round(time.Second))
			p.mu.Unlock()
			fmt.Fprint(p.w, "\r\x1b[K"+line)
			select {
			case <-p.stop:
				return
			case <-t.C:
			}
		}
	}()
}

func (p *progress) event(e scan.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch e.Type {
	case "dns_done":
		if m, ok := e.Data.(map[string]any); ok {
			if eps, ok := m["endpoints"].([]scan.EndpointRef); ok {
				p.total = len(eps)
			}
		}
	case "endpoint_done":
		p.done++
	}
}

func (p *progress) end() {
	if !p.enabled || !p.tty {
		return
	}
	close(p.stop)
	p.wg.Wait()
	fmt.Fprint(p.w, "\r\x1b[K")
}
