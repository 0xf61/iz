package main

import (
	"bytes"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

func TestJoinArgs(t *testing.T) {
	cases := []struct {
		in   []string
		want string
	}{
		{[]string{"nmap", "-sV", "10.0.0.1"}, "nmap -sV 10.0.0.1"},
		{[]string{"echo", "hello world"}, `echo 'hello world'`},
		{[]string{"sh", "-c", "printf \"hi\"\n"}, "sh -c 'printf \"hi\"\n'"},
		{[]string{"grep", "it's"}, `grep 'it'\''s'`},
		{[]string{"echo", ""}, `echo ''`},
		{[]string{"echo", "hello!"}, `echo 'hello!'`},
		{[]string{"curl", "https://example.com/a!b"}, `curl 'https://example.com/a!b'`},
		{[]string{"!", "foo"}, `'!' foo`},
	}
	for _, c := range cases {
		if got := joinArgs(c.in); got != c.want {
			t.Errorf("joinArgs(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestHumanBytes(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{500, "500B"}, {2048, "2KB"}, {5 * 1024 * 1024, "5MB"}, {3 * 1024 * 1024 * 1024, "3GB"},
	}
	for _, c := range cases {
		if got := humanBytes(c.in); got != c.want {
			t.Errorf("humanBytes(%d) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestIsToolName(t *testing.T) {
	for _, ok := range []string{"nmap", "nuclei", "nxc", "ferox-buster", "ffuf2", "evil-winrm"} {
		if !isToolName(ok) || !wrappable(ok) {
			t.Errorf("isToolName/wrappable(%q) should be true", ok)
		}
	}
	// a leading '-' reads as an option: `iz a --help` must not add "--help"
	for _, bad := range []string{"", "rm -rf", "a;b", "$(x)", "x y", "-x", "--help"} {
		if isToolName(bad) {
			t.Errorf("isToolName(%q) should be false", bad)
		}
	}
	// shell builtins/keywords (bash, zsh, fish) and iz itself are never wrapped
	for _, bad := range []string{"iz", "cd", "if", "function", "end", "string", "status", "time", "bind", "bindkey", "zle", "commandline"} {
		if wrappable(bad) {
			t.Errorf("wrappable(%q) should be false", bad)
		}
	}
}

func countRuns(t *testing.T, path string) int {
	t.Helper()
	db, err := openDBAt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM runs`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// lastRun returns the newest run and its stored output.
func lastRun(t *testing.T, path string) (Run, string) {
	t.Helper()
	db, err := openDBAt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var id int64
	if err := db.QueryRow(`SELECT max(id) FROM runs`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	raw, r, err := getMeta(db, id)
	if err != nil {
		t.Fatal(err)
	}
	return r, string(ungz(raw))
}

// A command that cannot start exits like the shell would (127) and records
// nothing — it used to report exit=0 and save an empty run.
func TestRunRecordMissingBinary(t *testing.T) {
	path := testDB(t)
	t.Setenv("IZ", path)
	if code := runRecord([]string{"--", "iz-no-such-binary-4242"}); code != 127 {
		t.Errorf("missing binary exit=%d, want 127", code)
	}
	if n := countRuns(t, path); n != 0 {
		t.Errorf("missing binary recorded %d run(s), want 0", n)
	}
}

// Without a terminal (go test), runs go through pipe mode: the exit code is
// passed through and stdout+stderr are recorded.
func TestRunRecordPipeMode(t *testing.T) {
	path := testDB(t)
	t.Setenv("IZ", path)
	if code := runRecord([]string{"sh", "-c", "echo out-line; echo err-line >&2; exit 3"}); code != 3 {
		t.Fatalf("exit=%d, want 3", code)
	}
	r, out := lastRun(t, path)
	if !r.ExitCode.Valid || r.ExitCode.Int64 != 3 || r.Tool != "sh" {
		t.Errorf("run = %+v", r)
	}
	if !strings.Contains(out, "out-line") || !strings.Contains(out, "err-line") {
		t.Errorf("output = %q", out)
	}
}

// Pipe mode must preserve all output when a downstream reader stalls longer
// than drainTimeout with more data than fits in the downstream pipe buffer.
func TestRunRecordPipeModeSlowReader(t *testing.T) {
	path := testDB(t)
	t.Setenv("IZ", path)
	t.Setenv("IZ_SHELL_CMD", "")
	t.Setenv("IZ_PIPELINE_ID", "")

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStdout := os.Stdout
	os.Stdout = w
	defer func() {
		os.Stdout = oldStdout
		_ = w.Close()
		_ = r.Close()
	}()

	type readRes struct {
		data []byte
		err  error
	}
	done := make(chan readRes, 1)
	go func() {
		time.Sleep(drainTimeout + 250*time.Millisecond)
		b, err := io.ReadAll(r)
		done <- readRes{b, err}
	}()

	// Emit 112 KiB + marker: exceeds a 64 KiB downstream pipe + 32 KiB io.Copy
	// buffer so the copy goroutine blocks on stdout while the remaining bytes
	// fit in the child->iz pipe, letting the child exit before the reader wakes.
	const marker = "SLOW_READER_END_MARKER\n"
	const payloadBytes = 112 * 1024
	awkProg := `BEGIN { s = "0123456789abcdef"; for (i = 0; i < 6; i++) s = s s; for (i = 0; i < 112; i++) printf "%s", s; print "SLOW_READER_END_MARKER" }`
	code := runRecord([]string{"awk", awkProg})
	os.Stdout = oldStdout
	_ = w.Close()

	res := <-done
	if res.err != nil {
		t.Fatalf("downstream read: %v", res.err)
	}
	if code != 0 {
		t.Fatalf("exit=%d, want 0", code)
	}
	wantLen := payloadBytes + len(marker)
	if len(res.data) != wantLen || !strings.HasSuffix(string(res.data), marker) {
		t.Errorf("downstream got %d bytes (suffix=%q), want %d bytes ending with %q",
			len(res.data), string(res.data[max(0, len(res.data)-32):]), wantLen, marker)
	}
	run, recorded := lastRun(t, path)
	if !run.ExitCode.Valid || run.ExitCode.Int64 != 0 {
		t.Errorf("recorded exit = %+v, want 0", run.ExitCode)
	}
	if len(recorded) != wantLen || !strings.HasSuffix(recorded, marker) {
		t.Errorf("recorded got %d bytes (suffix=%q), want %d bytes ending with %q",
			len(recorded), recorded[max(0, len(recorded)-32):], wantLen, marker)
	}
}

// Pipe mode must return after drainTimeout (~500ms) when a lingering grandchild
// keeps stdout/stderr open after the child exits, without waiting for it.
func TestRunRecordPipeModeLingeringGrandchild(t *testing.T) {
	path := testDB(t)
	t.Setenv("IZ", path)
	t.Setenv("IZ_SHELL_CMD", "")
	t.Setenv("IZ_PIPELINE_ID", "")

	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = inW.WriteString("\n")
	_ = inW.Close()
	oldStdin := os.Stdin
	os.Stdin = inR
	defer func() {
		os.Stdin = oldStdin
		_ = inR.Close()
	}()

	start := time.Now()
	code := runRecord([]string{"sh", "-c", "sleep 4 & echo hi"})
	elapsed := time.Since(start)
	if code != 0 {
		t.Fatalf("exit=%d, want 0", code)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("lingering grandchild stalled runRecord for %s, want ~%s", elapsed, drainTimeout)
	}
	r, out := lastRun(t, path)
	if !r.ExitCode.Valid || r.ExitCode.Int64 != 0 {
		t.Errorf("recorded exit = %+v, want 0", r.ExitCode)
	}
	if strings.TrimSpace(out) != "hi" {
		t.Errorf("recorded output = %q, want %q", out, "hi")
	}
}

// Pipe mode relays SIGTERM to the child once it has started (the forwarder
// reads cmd.Process: -race catches a goroutine started before Start), and the
// run is saved with the shell's 128+N status.
func TestRunRecordPipeModeForwardsSignal(t *testing.T) {
	path := testDB(t)
	t.Setenv("IZ", path)
	t.Setenv("IZ_RECORD_ERRORS", "1")
	// Keep SIGTERM caught by the test too: if it ever arrived before iz
	// registers its forwarder, the test fails instead of killing the binary.
	guard := make(chan os.Signal, 1)
	signal.Notify(guard, syscall.SIGTERM)
	t.Cleanup(func() { signal.Stop(guard) })

	start := time.Now()
	code := runRecord([]string{"sh", "-c", "sleep 0.5; kill -TERM $PPID; exec sleep 10"})
	if code != 128+int(syscall.SIGTERM) {
		t.Errorf("exit=%d, want %d", code, 128+int(syscall.SIGTERM))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("child not signaled (took %s)", d)
	}
	if r, _ := lastRun(t, path); r.ExitCode.Int64 != 128+int64(syscall.SIGTERM) {
		t.Errorf("recorded exit=%d", r.ExitCode.Int64)
	}
}

// The capture buffer keeps head and tail of huge outputs within maxCapture.
func TestCaptureBounded(t *testing.T) {
	c := newCapture()
	chunk := bytes.Repeat([]byte("0123456789abcde\n"), 1<<16) // 1 MiB of lines
	c.Write([]byte("FIRST LINE\n"))                           //nolint
	for range maxCapture/len(chunk) + 8 {
		c.Write(chunk) //nolint
	}
	c.Write([]byte("LAST LINE\n")) //nolint

	out := c.Bytes()
	if len(out) > maxCapture+128 {
		t.Errorf("captured %d bytes, cap is %d", len(out), maxCapture)
	}
	if !bytes.HasPrefix(out, []byte("FIRST LINE\n")) || !bytes.HasSuffix(out, []byte("LAST LINE\n")) {
		t.Error("head or tail of the output lost")
	}
	if !bytes.Contains(out, []byte("[iz] output truncated:")) {
		t.Error("missing truncation marker")
	}
	// the tail resumes at a full line
	_, after, _ := bytes.Cut(out, []byte("not recorded\n"))
	if !bytes.HasPrefix(after, []byte("0123456789abcde\n")) {
		t.Errorf("tail starts mid-line: %q", after[:min(32, len(after))])
	}

	// the head ends on a full line, colors are reset before the marker
	if !bytes.Contains(out, []byte("0123456789abcde\n\x1b[0m[iz] output truncated:")) {
		t.Error("head not cut at a line end before the marker")
	}

	small := newCapture()
	small.Write([]byte("hello")) //nolint
	if string(small.Bytes()) != "hello" {
		t.Errorf("small capture = %q", small.Bytes())
	}
}

func TestPartialRune(t *testing.T) {
	for in, want := range map[string]int{
		"":                 0,
		"abc":              0,
		"aş":               0,
		"aş"[:2]:           1,
		"a€"[:3]:           2,
		"a\xff":            0, // invalid, not incomplete
		"a😀"[:4]:           3,
		"\x80\x80\x80\x80": 0,
	} {
		if got := partialRune([]byte(in)); got != want {
			t.Errorf("partialRune(%q) = %d, want %d", in, got, want)
		}
	}
}

// Once stopped (the child is reaped), the forwarder relays nothing — its pid
// may already belong to another process — but still catches the signal.
func TestForwardSignalsStop(t *testing.T) {
	guard := make(chan os.Signal, 1) // the test binary never takes SIGUSR1's default action
	signal.Notify(guard, syscall.SIGUSR1)
	t.Cleanup(func() { signal.Stop(guard) })

	f := forwardSignals(false, syscall.SIGUSR1)
	defer f.release()
	child := exec.Command("sleep", "10")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer child.Process.Kill() //nolint
	exited := make(chan struct{})
	go func() { child.Wait(); close(exited) }() //nolint

	f.to(child.Process)
	f.stop()
	syscall.Kill(os.Getpid(), syscall.SIGUSR1) //nolint
	select {
	case <-exited:
		t.Fatal("signal relayed after stop")
	case <-time.After(200 * time.Millisecond):
	}

	f.to(child.Process)
	syscall.Kill(os.Getpid(), syscall.SIGUSR1) //nolint
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("signal not relayed while forwarding")
	}
	if ws, ok := child.ProcessState.Sys().(syscall.WaitStatus); !ok || ws.Signal() != syscall.SIGUSR1 {
		t.Errorf("child state = %v", child.ProcessState)
	}
	f.release()
	f.release() // idempotent (deferred again above)
}

// Runs get millisecond timestamps.
func TestRunRecordMillisTimestamp(t *testing.T) {
	path := testDB(t)
	t.Setenv("IZ", path)
	if code := runRecord([]string{"true"}); code != 0 {
		t.Fatalf("exit=%d", code)
	}
	if r, _ := lastRun(t, path); r.Ts != math.Round(r.Ts*1e3)/1e3 {
		t.Errorf("ts = %v, not millisecond precision", r.Ts)
	}
}

// One huge line with nothing but multi-byte characters: the kept tail
// starts on a whole character too.
func TestCaptureTailRuneBoundary(t *testing.T) {
	c := newCapture()
	c.Write(bytes.Repeat([]byte("a"), captureHead))     //nolint
	c.Write(bytes.Repeat([]byte("é"), 3*captureTail/2)) //nolint
	c.Write([]byte("z"))                                // the kept tail is odd-sized: it would start mid-"é"
	out := c.Bytes()
	if !utf8.Valid(out) {
		t.Error("captured output is not valid UTF-8")
	}
	if _, after, _ := bytes.Cut(out, []byte("not recorded\n")); !bytes.HasPrefix(after, []byte("é")) || !bytes.HasSuffix(after, []byte("éz")) {
		t.Errorf("tail = %q…", after[:min(8, len(after))])
	}
}

// Only ls gets the forced-color environment.
func TestPTYEnv(t *testing.T) {
	if env := ptyEnv("sh"); env != nil {
		t.Errorf("ptyEnv(sh) = %d vars, want nil (inherit)", len(env))
	}
	if env := ptyEnv("/bin/ls"); !slices.Contains(env, "CLICOLOR_FORCE=1") {
		t.Error("ptyEnv(ls) lacks CLICOLOR_FORCE=1")
	}
}

func TestRecordPipelineBothOutputs(t *testing.T) {
	path := testDB(t)
	db, err := openDBAt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	id1, _, _, _, _, err := recordPipelineStage(db, PipelineStage{
		PGID: 1234, PidKey: "p-1", StagePos: 0, Ts: 100.0, EndTs: 106.0,
		Tool: "subfinder", Cmd: "subfinder -d de2.in", ShellCmd: "subfinder -d de2.in | httpx -silent",
		Cwd: "/tmp", Hostname: "h", ExitCode: 0, Raw: []byte("a.de2.in\nb.de2.in\n"),
	}, 2)
	if err != nil {
		t.Fatal(err)
	}
	id2, _, exit, dur, _, err := recordPipelineStage(db, PipelineStage{
		PGID: 1234, PidKey: "p-1", StagePos: 2, Ts: 100.0, EndTs: 110.0,
		Tool: "httpx", Cmd: "httpx -silent", ShellCmd: "subfinder -d de2.in | httpx -silent",
		Cwd: "/tmp", Hostname: "h", ExitCode: 0, Raw: []byte("https://a.de2.in\n"),
	}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Fatalf("expected same run id, got %d and %d", id1, id2)
	}
	if n := countRuns(t, path); n != 1 {
		t.Fatalf("runs count = %d, want 1", n)
	}
	if exit != 0 || dur != 10*time.Second {
		t.Errorf("exit=%d dur=%v, want 0 and 10s", exit, dur)
	}
	r, out := lastRun(t, path)
	if r.Cmd != "subfinder -d de2.in | httpx -silent" || r.Tool != "subfinder" {
		t.Errorf("run = %+v", r)
	}
	if !strings.Contains(out, "[1/2] subfinder -d de2.in") || !strings.Contains(out, "[2/2] httpx -silent") {
		t.Errorf("expected both stage sections in output:\n%s", out)
	}
	if !strings.Contains(out, "b.de2.in") || !strings.Contains(out, "https://a.de2.in") {
		t.Errorf("missing stage outputs:\n%s", out)
	}
	var stageRows int
	if err := db.QueryRow(`SELECT count(*) FROM pipeline_stages WHERE pgid=1234 AND pid_key='p-1'`).Scan(&stageRows); err != nil {
		t.Fatal(err)
	}
	if stageRows != 0 {
		t.Errorf("pipeline_stages rows after completion = %d, want 0", stageRows)
	}
}

func TestRecordPipelineStageCleanupPreservesIncomplete(t *testing.T) {
	path := testDB(t)
	db, err := openDBAt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Stage 1 of 2 arrives: row must remain with pending=1.
	_, _, _, _, _, err = recordPipelineStage(db, PipelineStage{
		PGID: 9001, PidKey: "p-inc", StagePos: 0, Ts: 300.0, EndTs: 301.0,
		Tool: "subfinder", Cmd: "subfinder -d a", ShellCmd: "subfinder -d a | httpx",
		Cwd: "/tmp", Hostname: "h", ExitCode: 0, Raw: []byte("a\n"),
	}, 2)
	if err != nil {
		t.Fatal(err)
	}
	var pendingCount int
	if err := db.QueryRow(`SELECT count(*) FROM pipeline_stages WHERE pgid=9001 AND pid_key='p-inc' AND pending=1`).Scan(&pendingCount); err != nil {
		t.Fatal(err)
	}
	if pendingCount != 1 {
		t.Fatalf("incomplete group stage rows = %d, want 1", pendingCount)
	}

	// Completing a different group cleans up only that group.
	_, _, _, _, _, err = recordPipelineStage(db, PipelineStage{
		PGID: 9002, PidKey: "p-done", StagePos: 0, Ts: 300.0, EndTs: 301.0,
		Tool: "subfinder", Cmd: "subfinder -d b", ShellCmd: "subfinder -d b | grep x",
		Cwd: "/tmp", Hostname: "h", ExitCode: 0, Raw: []byte("b\n"),
	}, 1)
	if err != nil {
		t.Fatal(err)
	}
	var doneCount, stillPending int
	db.QueryRow(`SELECT count(*) FROM pipeline_stages WHERE pgid=9002 AND pid_key='p-done'`).Scan(&doneCount)      //nolint
	db.QueryRow(`SELECT count(*) FROM pipeline_stages WHERE pgid=9001 AND pid_key='p-inc'`).Scan(&stillPending) //nolint
	if doneCount != 0 || stillPending != 1 {
		t.Errorf("doneCount=%d stillPending=%d, want 0 and 1", doneCount, stillPending)
	}
}

func TestRecordPipelineEmptyDownstream(t *testing.T) {
	path := testDB(t)
	db, err := openDBAt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	_, _, _, _, _, err = recordPipelineStage(db, PipelineStage{
		PGID: 5678, PidKey: "p-2", StagePos: 0, Ts: 200.0, EndTs: 206.0,
		Tool: "subfinder", Cmd: "subfinder -d de2.in", ShellCmd: "subfinder -d de2.in | httpx -silent",
		Cwd: "/tmp", Hostname: "h", ExitCode: 0, Raw: []byte("a.de2.in\nb.de2.in\n"),
	}, 2)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _, _, err = recordPipelineStage(db, PipelineStage{
		PGID: 5678, PidKey: "p-2", StagePos: 2, Ts: 200.0, EndTs: 210.0,
		Tool: "httpx", Cmd: "httpx -silent", ShellCmd: "subfinder -d de2.in | httpx -silent",
		Cwd: "/tmp", Hostname: "h", ExitCode: 0, Raw: nil,
	}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if n := countRuns(t, path); n != 1 {
		t.Fatalf("runs count = %d, want 1", n)
	}
	r, out := lastRun(t, path)
	if r.Cmd != "subfinder -d de2.in | httpx -silent" {
		t.Errorf("cmd = %q", r.Cmd)
	}
	if out != "a.de2.in\nb.de2.in\n" {
		t.Errorf("expected upstream output directly without empty downstream noise, got %q", out)
	}
}

func TestPipelineHelpers(t *testing.T) {
	tools := []string{"subfinder", "httpx", "gf"}
	if got := pipelineWrappedCount("subfinder -d de2.in | httpx -silent", "subfinder -d de2.in", "subfinder", tools); got != 2 {
		t.Errorf("got %d, want 2", got)
	}
	if got := pipelineWrappedCount("subfinder -d de2.in |& FOO=1 httpx -silent", "subfinder -d de2.in", "subfinder", tools); got != 2 {
		t.Errorf("|& + env prefix: got %d, want 2", got)
	}
	if got := pipelineWrappedCount("subfinder -d de2.in | /usr/bin/httpx -silent", "subfinder -d de2.in", "subfinder", tools); got != 1 {
		t.Errorf("path-qualified downstream should not count as wrapped: got %d, want 1", got)
	}
	if got := pipelineWrappedCount("subfinder -d de2.in | grep api", "subfinder -d de2.in", "subfinder", tools); got != 1 {
		t.Errorf("grep is unwrapped: got %d, want 1", got)
	}
	if got := pipelineWrappedCount("gf a | gf b | grep foo", "gf a", "gf", tools); got != 2 {
		t.Errorf("repeated tool: got %d, want 2", got)
	}
	if got := pipelineWrappedCount("subfinder -d $(cat d | head -1) | httpx", "httpx", "httpx", tools); got != 2 {
		t.Errorf("cmdsub: got %d, want 2", got)
	}
	if got := pipelineWrappedCount("subfinder -d a | grep foo && subfinder -d b | httpx", "subfinder -d b", "subfinder", tools); got != 2 {
		t.Errorf("chained pipeline second segment: got %d, want 2", got)
	}
	if got := pipelineWrappedCount("subfinder -d a.com | grep foo && subfinder -d a | httpx -silent", "subfinder -d a", "subfinder", tools); got != 2 {
		t.Errorf("prefix overlap in chained pipeline: got %d, want 2", got)
	}
	if got := pipelineWrappedCount("iz -- curl -s https://example.com | jq .", "curl -s https://example.com", "curl", tools); got != 1 {
		t.Errorf("explicit iz -- upstream: got %d, want 1", got)
	}
	if got := pipelineWrappedCount("iz -- seq 1 10 | iz -- head -1", "seq 1 10", "seq", tools); got != 2 {
		t.Errorf("explicit iz -- both stages: got %d, want 2", got)
	}
	if got := pipelineWrappedCount("out=$(subfinder -d example.com | httpx -silent)", "httpx -silent", "httpx", tools); got != 2 {
		t.Errorf("command substitution pipeline: got %d, want 2", got)
	}
	if got := pipelineWrappedCount(`out="$(subfinder -d example.com | httpx -silent)"`, "httpx -silent", "httpx", tools); got != 2 {
		t.Errorf("double-quoted command substitution: got %d, want 2", got)
	}
	if got := pipelineWrappedCount(`out=$(subfinder -d "$(cat domain)" | httpx -silent)`, "httpx -silent", "httpx", tools); got != 2 {
		t.Errorf("nested double-quoted cmdsub: got %d, want 2", got)
	}
	if got := pipelineWrappedCount(`out="$(subfinder -d "a;b" | httpx -silent)"`, "httpx -silent", "httpx", tools); got != 2 {
		t.Errorf("inner double quotes with semicolon in cmdsub: got %d, want 2", got)
	}
	if got := pipelineWrappedCount(`subfinder -d "$(echo "a | httpx -v")" | httpx -silent`, "httpx -silent", "httpx", tools); got != 2 {
		t.Errorf("inner double quotes with pipe in cmdsub: got %d, want 2", got)
	}
	if got := pipelineWrappedCount("subfinder -d example.com | command httpx -silent", "subfinder -d example.com", "subfinder", tools); got != 1 {
		t.Errorf("command-bypassed downstream: got %d, want 1", got)
	}
	if got := pipelineWrappedCount("iz -- /usr/bin/curl -s https://example.com | jq .", "/usr/bin/curl -s https://example.com", "curl", tools); got != 1 {
		t.Errorf("iz -- /path/to/cmd: got %d, want 1", got)
	}
	if got := pipelineWrappedCount("iz run -- curl -s https://example.com | jq .", "curl -s https://example.com", "curl", tools); got != 1 {
		t.Errorf("iz run -- cmd: got %d, want 1", got)
	}
	got := extractPipelineCmd("cd /tmp && subfinder -d de2.in | httpx -silent", []PipelineStage{{Tool: "subfinder", Cmd: "subfinder -d de2.in"}, {Tool: "httpx", Cmd: "httpx -silent"}})
	if got != "subfinder -d de2.in | httpx -silent" {
		t.Errorf("extractPipelineCmd = %q", got)
	}
	got2 := extractPipelineCmd("subfinder -d a.com | httpx && subfinder -d a | httpx", []PipelineStage{{Tool: "subfinder", Cmd: "subfinder -d a"}, {Tool: "httpx", Cmd: "httpx"}})
	if got2 != "subfinder -d a | httpx" {
		t.Errorf("extractPipelineCmd prefix overlap = %q", got2)
	}
	got3 := extractPipelineCmd("subfinder -d a | command httpx -silent && subfinder -d a | httpx -silent", []PipelineStage{{Tool: "subfinder", Cmd: "subfinder -d a"}, {Tool: "httpx", Cmd: "httpx -silent"}})
	if got3 != "subfinder -d a | httpx -silent" {
		t.Errorf("extractPipelineCmd bypassWrapper = %q", got3)
	}

	t.Setenv("IZ_SHELL_CMD", "a | b")
	t.Setenv("IZ_PIPELINE_ID", "123-1")
	env := cleanChildEnv(nil)
	for _, kv := range env {
		if strings.HasPrefix(kv, "IZ_SHELL_CMD=") || strings.HasPrefix(kv, "IZ_PIPELINE_ID=") {
			t.Errorf("cleanChildEnv leaked %q", kv)
		}
	}
}

func TestShouldSkipRun(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		exit int
		want bool
	}{
		{"exit0_empty", "", 0, false},
		{"exit1_empty", "", 1, true},
		{"exit1_whitespace", "   \n\t ", 1, true},
		{"exit1_ansi_only", "\x1b[31m\x1b[0m\n", 1, true},
		{"exit2_usage_start", "usage: nmap [Scan Type] target", 2, true},
		{"exit2_usage_colored", "\x1b[31mUsage: tool [options]\x1b[0m\n", 2, true},
		{"exit2_unrecognized_args", "error: unrecognized arguments: --foo", 2, true},
		{"exit2_invalid_flag", "invalid flag: --bogus\n", 2, true},
		{"exit127_cmd_not_found", "bash: foo: command not found\n", 127, true},
		{"exit1_no_such_file", "cat: missing.txt: No such file or directory\n", 1, true},
		{"exit1_try_help", "ls: invalid option -- 'Z'\nTry 'ls --help' for more information.\n", 2, true},
		{"exit1_real_tool_err", "ssh: connect to host 10.0.0.1 port 22: Connection refused\n", 255, false},
		{"exit1_permission_denied", "Error: Permission denied (publickey)\n", 1, false},
		{"exit1_cpu_usage_not_cli", "CPU usage: 99% threshold exceeded\n", 1, false},
		{"exit2_long_usage_kept", "usage: " + strings.Repeat("x", maxSkipErrBytes), 2, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldSkipRun([]byte(tc.raw), tc.exit); got != tc.want {
				t.Errorf("shouldSkipRun(%q, %d) = %v, want %v", tc.raw, tc.exit, got, tc.want)
			}
		})
	}

	for _, v := range []string{"1", "true", "yes"} {
		t.Setenv("IZ_RECORD_ERRORS", v)
		if shouldSkipRun([]byte("usage: foo"), 2) {
			t.Errorf("IZ_RECORD_ERRORS=%q should disable skipping", v)
		}
	}
	for _, v := range []string{"0", "false"} {
		t.Setenv("IZ_RECORD_ERRORS", v)
		if !shouldSkipRun([]byte("usage: foo"), 2) {
			t.Errorf("IZ_RECORD_ERRORS=%q should keep skipping enabled", v)
		}
	}
}

func TestRunRecordErrorFiltering(t *testing.T) {
	path := testDB(t)
	t.Setenv("IZ", path)

	if code := runRecord([]string{"sh", "-c", "exit 2"}); code != 2 {
		t.Fatalf("empty fail exit=%d, want 2", code)
	}
	if code := runRecord([]string{"sh", "-c", "echo 'usage: mytool [opts]' >&2; exit 2"}); code != 2 {
		t.Fatalf("usage fail exit=%d, want 2", code)
	}
	if n := countRuns(t, path); n != 0 {
		t.Fatalf("countRuns = %d, want 0 after filtered failures", n)
	}

	// Real tool error (non-CLI pattern) is still recorded.
	if code := runRecord([]string{"sh", "-c", "echo 'connect: connection refused' >&2; exit 1"}); code != 1 {
		t.Fatalf("real err exit=%d, want 1", code)
	}
	if n := countRuns(t, path); n != 1 {
		t.Fatalf("countRuns = %d, want 1", n)
	}

	// IZ_RECORD_ERRORS=1 records empty failures too.
	t.Setenv("IZ_RECORD_ERRORS", "1")
	if code := runRecord([]string{"sh", "-c", "exit 3"}); code != 3 {
		t.Fatalf("override exit=%d, want 3", code)
	}
	if n := countRuns(t, path); n != 2 {
		t.Fatalf("countRuns = %d, want 2 with IZ_RECORD_ERRORS=1", n)
	}
}

func TestRecordPipelineSkipsEmptyError(t *testing.T) {
	path := testDB(t)
	db, err := openDBAt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Both stages fail with empty output -> no run row and no leftover pipeline_stages.
	s1 := PipelineStage{
		PGID: 1001, PidKey: "p1", StagePos: 0, Ts: 100, EndTs: 101,
		Tool: "subfinder", Cmd: "subfinder -d a", ShellCmd: "subfinder -d a | httpx",
		Cwd: "/tmp", Hostname: "h", ExitCode: 1, Raw: nil,
	}
	if id, _, _, _, _, err := recordPipelineStage(db, s1, 2); err != nil || id != 0 {
		t.Fatalf("stage 1 id=%d err=%v, want 0, nil", id, err)
	}
	s2 := PipelineStage{
		PGID: 1001, PidKey: "p1", StagePos: 2, Ts: 101, EndTs: 102,
		Tool: "httpx", Cmd: "httpx", ShellCmd: "subfinder -d a | httpx",
		Cwd: "/tmp", Hostname: "h", ExitCode: 2, Raw: []byte("usage: httpx"),
	}
	if id, _, _, _, _, err := recordPipelineStage(db, s2, 2); err != nil || id != 0 {
		t.Fatalf("stage 2 id=%d err=%v, want 0, nil", id, err)
	}
	if n := countRuns(t, path); n != 0 {
		t.Errorf("runs = %d, want 0", n)
	}
	var stCount int
	db.QueryRow(`SELECT count(*) FROM pipeline_stages`).Scan(&stCount) //nolint
	if stCount != 0 {
		t.Errorf("pipeline_stages = %d, want 0", stCount)
	}

	// Stage 1 succeeds empty (creates tentative run), stage 2 fails empty -> purges tentative run & FTS.
	p2s1 := PipelineStage{
		PGID: 1002, PidKey: "p2", StagePos: 0, Ts: 200, EndTs: 201,
		Tool: "subfinder", Cmd: "subfinder -d b", ShellCmd: "subfinder -d b | httpx",
		Cwd: "/tmp", Hostname: "h", ExitCode: 0, Raw: nil,
	}
	tentID, _, _, _, _, err := recordPipelineStage(db, p2s1, 2)
	if err != nil || tentID == 0 {
		t.Fatalf("p2 stage 1 tentID=%d err=%v, want >0, nil", tentID, err)
	}
	p2s2 := PipelineStage{
		PGID: 1002, PidKey: "p2", StagePos: 2, Ts: 201, EndTs: 202,
		Tool: "httpx", Cmd: "httpx", ShellCmd: "subfinder -d b | httpx",
		Cwd: "/tmp", Hostname: "h", ExitCode: 2, Raw: nil,
	}
	if id, _, _, _, _, err := recordPipelineStage(db, p2s2, 2); err != nil || id != 0 {
		t.Fatalf("p2 stage 2 id=%d err=%v, want 0, nil", id, err)
	}
	if n := countRuns(t, path); n != 0 {
		t.Errorf("runs after tentative purge = %d, want 0", n)
	}
	var ftsLeft int
	db.QueryRow(`SELECT count(*) FROM outputs_fts WHERE rowid=?`, tentID).Scan(&ftsLeft) //nolint
	if ftsLeft != 0 {
		t.Errorf("outputs_fts = %d, want 0 after tentative purge", ftsLeft)
	}

	// Partial pipeline preservation: stage 1 has output, stage 2 fails empty -> merged run preserved.
	p3s1 := PipelineStage{
		PGID: 1003, PidKey: "p3", StagePos: 0, Ts: 300, EndTs: 301,
		Tool: "subfinder", Cmd: "subfinder -d c", ShellCmd: "subfinder -d c | httpx",
		Cwd: "/tmp", Hostname: "h", ExitCode: 0, Raw: []byte("api.example.com\n"),
	}
	if _, _, _, _, _, err := recordPipelineStage(db, p3s1, 2); err != nil {
		t.Fatal(err)
	}
	p3s2 := PipelineStage{
		PGID: 1003, PidKey: "p3", StagePos: 2, Ts: 301, EndTs: 302,
		Tool: "httpx", Cmd: "httpx", ShellCmd: "subfinder -d c | httpx",
		Cwd: "/tmp", Hostname: "h", ExitCode: 1, Raw: nil,
	}
	keptID, _, _, _, _, err := recordPipelineStage(db, p3s2, 2)
	if err != nil || keptID == 0 {
		t.Fatalf("p3 stage 2 keptID=%d err=%v, want >0, nil", keptID, err)
	}
}
