package main

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func insertCleanTestRun(t *testing.T, db *sql.DB, r Run, raw, text []byte) int64 {
	t.Helper()
	id, err := insertRun(db, r, raw, text)
	if err != nil {
		t.Fatalf("insertRun: %v", err)
	}
	return id
}

func TestCleanArgs(t *testing.T) {
	t.Setenv("IZ", filepath.Join(t.TempDir(), "nonexistent", "dir", "iz.db"))
	if code := cleanCmd([]string{"--help"}); code != 0 {
		t.Errorf("--help exit=%d, want 0", code)
	}
	if code := cleanCmd(nil); code != 2 {
		t.Errorf("bare clean exit=%d, want 2", code)
	}
	if code := cleanCmd([]string{"--unknown"}); code != 2 {
		t.Errorf("unknown flag exit=%d, want 2", code)
	}
	for _, bad := range []string{"0", "-5", "abc"} {
		if code := cleanCmd([]string{"--failed", "--max-bytes", bad}); code != 2 {
			t.Errorf("--max-bytes %s exit=%d, want 2", bad, code)
		}
	}
	for _, badArgs := range [][]string{
		{"--has-raw"},
		{"--tool"},
		{"--tool", ""},
		{"--tool="},
		{"--tool", "--failed"},
		{"--max-bytes"},
	} {
		if code := cleanCmd(badArgs); code != 2 {
			t.Errorf("cleanCmd(%q) exit=%d, want 2", badArgs, code)
		}
	}
	if opts, err := parseCleanArgs([]string{"-n", "--tool=nmap", "--max-bytes=20"}); err != nil || !opts.dryRun || opts.tool != "nmap" || opts.maxBytes != 20 {
		t.Errorf("parseCleanArgs(-n --tool=nmap --max-bytes=20) = %+v, err=%v", opts, err)
	}
}

func TestCleanDryRunLeavesDBUntouched(t *testing.T) {
	path := testDB(t)
	t.Setenv("IZ", path)
	db, err := openDBAt(path)
	if err != nil {
		t.Fatal(err)
	}
	rFailEmpty := sampleRun("nmap", "nmap -sV", "")
	rFailEmpty.ExitCode = ni(2)
	rFailEmpty.Size = ni(int64(len(gz(nil))))
	insertCleanTestRun(t, db, rFailEmpty, gz(nil), nil)

	rOk := sampleRun("nmap", "nmap -sV 10.0.0.1", "80/tcp open")
	insertCleanTestRun(t, db, rOk, gz([]byte("80/tcp open")), []byte("80/tcp open"))
	db.Close()

	if code := cleanCmd([]string{"--dry-run"}); code != 0 {
		t.Fatalf("dry-run exit=%d, want 0", code)
	}
	if n := countRuns(t, path); n != 2 {
		t.Errorf("runs after dry-run = %d, want 2", n)
	}
}

func TestCleanEmptyAndHasRaw(t *testing.T) {
	path := testDB(t)
	t.Setenv("IZ", path)
	db, err := openDBAt(path)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Command-only history row (size=0, raw=empty): e.g. atuin import
	rCmdOnly := sampleRun("ls", "ls -la", "")
	rCmdOnly.Ts = 100
	rCmdOnly.Size = ni(0)
	cmdOnlyID := insertCleanTestRun(t, db, rCmdOnly, nil, nil)

	// 2. Recorded run with empty gzipped output (size > 0, raw = gz(nil))
	rGzEmpty := sampleRun("true", "true", "")
	rGzEmpty.Ts = 101
	rGzEmpty.Size = ni(int64(len(gz(nil))))
	gzEmptyID := insertCleanTestRun(t, db, rGzEmpty, gz(nil), nil)

	// 3. Recorded run with ANSI-only output
	rAnsiEmpty := sampleRun("echo", "echo -n", "")
	rAnsiEmpty.Ts = 102
	ansiRaw := gz([]byte("\x1b[31m\x1b[0m \n"))
	rAnsiEmpty.Size = ni(int64(len(ansiRaw)))
	ansiEmptyID := insertCleanTestRun(t, db, rAnsiEmpty, ansiRaw, nil)

	// 4. Tiny non-empty run ("ok\n")
	rTiny := sampleRun("echo", "echo ok", "ok\n")
	rTiny.Ts = 103
	tinyRaw := gz([]byte("ok\n"))
	rTiny.Size = ni(int64(len(tinyRaw)))
	tinyID := insertCleanTestRun(t, db, rTiny, tinyRaw, []byte("ok\n"))

	// 5. Note in memories must never be touched
	if _, _, err := upsertMemory(db, Memory{Namespace: "ops", Title: "keep", Content: "important", Author: "tester"}, false); err != nil {
		t.Fatal(err)
	}
	db.Close()

	// --empty --has-raw deletes gzEmptyID & ansiEmptyID, keeps cmdOnlyID & tinyID
	if code := cleanCmd([]string{"--empty", "--has-raw"}); code != 0 {
		t.Fatalf("clean --empty --has-raw exit=%d", code)
	}
	db, _ = openDBAt(path)

	for _, deletedID := range []int64{gzEmptyID, ansiEmptyID} {
		var c int
		db.QueryRow(`SELECT count(*) FROM runs WHERE id=?`, deletedID).Scan(&c) //nolint
		if c != 0 {
			t.Errorf("run %d still exists after --empty --has-raw", deletedID)
		}
	}
	for _, keptID := range []int64{cmdOnlyID, tinyID} {
		var c int
		db.QueryRow(`SELECT count(*) FROM runs WHERE id=?`, keptID).Scan(&c) //nolint
		if c != 1 {
			t.Errorf("run %d should be preserved, count=%d", keptID, c)
		}
	}
	var noteCount int
	db.QueryRow(`SELECT count(*) FROM memories`).Scan(&noteCount) //nolint
	if noteCount != 1 {
		t.Errorf("memories count = %d, want 1", noteCount)
	}
	db.Close()

	// --empty without --has-raw also cleans size=0 command-only rows, keeping tinyID
	if code := cleanCmd([]string{"--empty"}); code != 0 {
		t.Fatalf("clean --empty exit=%d", code)
	}
	db, _ = openDBAt(path)
	defer db.Close()
	var cmdCnt, tinyCnt int
	db.QueryRow(`SELECT count(*) FROM runs WHERE id=?`, cmdOnlyID).Scan(&cmdCnt) //nolint
	db.QueryRow(`SELECT count(*) FROM runs WHERE id=?`, tinyID).Scan(&tinyCnt)   //nolint
	if cmdCnt != 0 || tinyCnt != 1 {
		t.Errorf("after --empty: cmdOnly=%d (want 0), tiny=%d (want 1)", cmdCnt, tinyCnt)
	}
}

func TestCleanMaxBytesBoundaryAndRollback(t *testing.T) {
	path := testDB(t)
	t.Setenv("IZ", path)
	db, err := openDBAt(path)
	if err != nil {
		t.Fatal(err)
	}

	// Exact boundary: 19 bytes (< 20 -> deleted) vs 20 bytes (== 20 -> kept)
	under := strings.Repeat("a", 19)
	exact := strings.Repeat("b", 20)
	rUnder := sampleRun("tool", "cmd1", under)
	rUnder.ExitCode = ni(1)
	underID := insertCleanTestRun(t, db, rUnder, gz([]byte(under)), []byte(under))

	rExact := sampleRun("tool", "cmd2", exact)
	rExact.ExitCode = ni(1)
	exactID := insertCleanTestRun(t, db, rExact, gz([]byte(exact)), []byte(exact))
	db.Close()

	if code := cleanCmd([]string{"--failed", "--max-bytes", "20"}); code != 0 {
		t.Fatalf("clean --max-bytes 20 exit=%d", code)
	}
	db, _ = openDBAt(path)
	var uCnt, eCnt int
	db.QueryRow(`SELECT count(*) FROM runs WHERE id=?`, underID).Scan(&uCnt) //nolint
	db.QueryRow(`SELECT count(*) FROM runs WHERE id=?`, exactID).Scan(&eCnt) //nolint
	if uCnt != 0 || eCnt != 1 {
		t.Errorf("boundary check: under=%d (want 0), exact=%d (want 1)", uCnt, eCnt)
	}

	// Rollback check: drop tombstones so deleteRunsWithBytes fails mid-tx
	if _, err := db.Exec(`DROP TABLE tombstones`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := deleteRunsWithBytes(db, []int64{exactID}); err == nil {
		t.Errorf("expected error when tombstones table is missing")
	}
	var stillThere int
	db.QueryRow(`SELECT count(*) FROM runs WHERE id=?`, exactID).Scan(&stillThere) //nolint
	if stillThere != 1 {
		t.Errorf("rollback failed: exactID count=%d, want 1", stillThere)
	}
	db.Close()
}

func TestCleanFailedFiltersAndTombstoneSync(t *testing.T) {
	dir := t.TempDir()
	localPath := filepath.Join(dir, "local.db")
	remotePath := filepath.Join(dir, "remote.db")
	t.Setenv("IZ", localPath)

	local, err := openDBAt(localPath)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := openDBAt(remotePath)
	if err != nil {
		t.Fatal(err)
	}

	// Short failed nmap run (< 20 bytes)
	rShortFail := sampleRun("nmap", "nmap --bad", "usage: nmap")
	rShortFail.Ts = 200
	rShortFail.ExitCode = ni(2)
	rawShort := gz([]byte("usage: nmap"))
	rShortFail.Size = ni(int64(len(rawShort)))
	shortID := insertCleanTestRun(t, local, rShortFail, rawShort, []byte("usage: nmap"))

	// Long failed nmap run (>= 20 bytes)
	longOut := strings.Repeat("x", 30)
	rLongFail := sampleRun("nmap", "nmap -sV 10.0.0.1", longOut)
	rLongFail.Ts = 201
	rLongFail.ExitCode = ni(1)
	rawLong := gz([]byte(longOut))
	rLongFail.Size = ni(int64(len(rawLong)))
	longID := insertCleanTestRun(t, local, rLongFail, rawLong, []byte(longOut))

	// Short failed curl run (different tool)
	rCurlFail := sampleRun("curl", "curl -x", "err")
	rCurlFail.Ts = 202
	rCurlFail.ExitCode = ni(1)
	rawCurl := gz([]byte("err"))
	rCurlFail.Size = ni(int64(len(rawCurl)))
	curlID := insertCleanTestRun(t, local, rCurlFail, rawCurl, []byte("err"))

	// Active pending pipeline run should be protected even if it matches --failed
	rPend := sampleRun("ffuf", "ffuf -u x", "err")
	rPend.Ts = 203
	rPend.ExitCode = ni(1)
	pendID := insertCleanTestRun(t, local, rPend, gz([]byte("err")), []byte("err"))
	if _, err := local.Exec(
		`INSERT INTO pipeline_stages(pgid,pid_key,run_id,stage_pos,pending,ts,end_ts,tool,cmd,shell_cmd,cwd,hostname,exit_code,raw)
		 VALUES(1,'k',?,0,1,?,?,'ffuf','ffuf -u x','ffuf -u x | jq','/tmp','h',1,?)`,
		pendID, float64(time.Now().Unix()), float64(time.Now().Unix()), []byte("err"),
	); err != nil {
		t.Fatal(err)
	}

	// Sync local -> remote first so remote also has rShortFail
	if _, _, err := syncPair(bg, local, remote); err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	local.Close()

	// Clean only failed nmap runs under 20 bytes
	if code := cleanCmd([]string{"--failed", "--tool", "nmap", "--max-bytes", "20"}); code != 0 {
		t.Fatalf("clean exit=%d", code)
	}

	local, _ = openDBAt(localPath)
	defer local.Close()
	defer remote.Close()

	// Verify shortID deleted from runs and outputs_fts, tombstone created
	var runCnt, ftsCnt int
	local.QueryRow(`SELECT count(*) FROM runs WHERE id=?`, shortID).Scan(&runCnt)              //nolint
	local.QueryRow(`SELECT count(*) FROM outputs_fts WHERE rowid=?`, shortID).Scan(&ftsCnt) //nolint
	if runCnt != 0 || ftsCnt != 0 {
		t.Errorf("shortID still present: runs=%d fts=%d", runCnt, ftsCnt)
	}

	wantKey := runKey(rShortFail.Hostname, rShortFail.Ts, rShortFail.Tool, rShortFail.Cmd)
	var tombTs float64
	if err := local.QueryRow(`SELECT ts FROM tombstones WHERE key=?`, wantKey).Scan(&tombTs); err != nil || tombTs <= 0 {
		t.Errorf("tombstone %q missing or undated: ts=%v err=%v", wantKey, tombTs, err)
	}

	// longID, curlID, pendID must be preserved
	for _, keptID := range []int64{longID, curlID, pendID} {
		var c int
		local.QueryRow(`SELECT count(*) FROM runs WHERE id=?`, keptID).Scan(&c) //nolint
		if c != 1 {
			t.Errorf("run %d should be kept, count=%d", keptID, c)
		}
	}

	// Sync again -> tombstone propagates delete to remote and does not resurrect shortID
	if _, _, err := syncPair(bg, local, remote); err != nil {
		t.Fatalf("post-clean sync: %v", err)
	}
	var remoteShort int
	remote.QueryRow(`SELECT count(*) FROM runs WHERE ts=? AND tool=? AND cmd=?`, rShortFail.Ts, rShortFail.Tool, rShortFail.Cmd).Scan(&remoteShort) //nolint
	if remoteShort != 0 {
		t.Errorf("remote still has cleaned run after sync (count=%d)", remoteShort)
	}
}
