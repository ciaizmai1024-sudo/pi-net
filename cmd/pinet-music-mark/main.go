// pinet-music-mark records user-entered experiment markers only. It does not
// capture packets, access the vehicle, or measure traffic.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type marker struct {
	Event     string    `json:"event"`
	Timestamp time.Time `json:"timestamp"`
}

var allowed = map[string]bool{"start": true, "pause": true, "play1": true, "play2": true, "play3": true, "switch": true, "return": true, "end": true}

func record(input io.Reader, output io.Writer, feedback io.Writer, now func() time.Time) error {
	scan := bufio.NewScanner(input)
	scan.Buffer(make([]byte, 128), 1024)
	encoder := json.NewEncoder(output)
	started := false
	for scan.Scan() {
		event := strings.TrimSpace(scan.Text())
		if !allowed[event] {
			fmt.Fprintln(feedback, "unknown marker; use start pause play1 play2 play3 switch return end")
			continue
		}
		if !started && event != "start" {
			fmt.Fprintln(feedback, "mark start first")
			continue
		}
		if started && event == "start" {
			fmt.Fprintln(feedback, "already started")
			continue
		}
		if err := encoder.Encode(marker{Event: event, Timestamp: now().UTC()}); err != nil {
			return err
		}
		fmt.Fprintf(feedback, "recorded %s\n", event)
		started = true
		if event == "end" {
			return nil
		}
	}
	if err := scan.Err(); err != nil {
		return err
	}
	return errors.New("input ended before end marker; experiment incomplete")
}
func main() {
	path := flag.String("out", "", "new marker JSONL file inside an existing private directory")
	flag.Parse()
	if *path == "" || !filepath.IsAbs(*path) || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "an absolute -out path in a private directory is required")
		os.Exit(2)
	}
	dir, err := os.Stat(filepath.Dir(*path))
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		fmt.Fprintln(os.Stderr, "output directory must exist and be private (mode 0700)")
		os.Exit(2)
	}
	f, err := os.OpenFile(*path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	fmt.Fprintln(os.Stderr, "Enter: start, pause, play1, play2, play3, switch, return, end. No traffic capture is started.")
	err = record(os.Stdin, f, os.Stderr, time.Now)
	if syncErr := f.Sync(); err == nil {
		err = syncErr
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
