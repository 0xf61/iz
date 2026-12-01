package main

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const cleanUsage = `usage: iz clean [options]

Remove noisy runs in a single transaction (updates tombstones & FTS for iz sync).

Options:
  --dry-run, -n        preview matching runs without modifying the database
                       (alone, defaults to --failed --empty)
  --failed             match runs with non-zero exit_code
  --empty              match runs with empty output (includes size=0 unless --has-raw)
  --has-raw            only match runs with stored output (skip size=0 command-only history)
  --tool <name>        filter by tool name
  --max-bytes <N>      match runs with uncompressed output under N bytes
  -h, --help           show this help`

type cleanOpts struct {
	dryRun   bool
	failed   bool
	empty    bool
	hasRaw   bool
	tool     string
	maxBytes int64
	help     bool
}

type cleanCandidate struct {
	Run
	rawSize int64
}

func (o cleanOpts) hasFilter() bool {
	return o.failed || o.empty || o.tool != "" || o.maxBytes > 0
}

func (o cleanOpts) needsRaw() bool {
	return o.empty || o.maxBytes > 0
}

// cleanCmd implements `iz clean`.
func cleanCmd(args []string) int {
	opts, err := parseCleanArgs(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "iz:", err)
		fmt.Fprintln(os.Stderr, cleanUsage)
		return 2
	}
	if opts.help {
		fmt.Println(cleanUsage)
		return 0
	}
	defaultPreset := false
	if !opts.hasFilter() {
		if !opts.dryRun {
			fmt.Fprintln(os.Stderr, cleanUsage)
			return 2
		}
		opts.failed = true
		opts.empty = true
		defaultPreset = true
	}

	db, err := openDB()
	if err != nil {
		fmt.Fprintln(os.Stderr, "iz:", err)
		return 2
	}
	defer db.Close()

	candidates, err := findCleanCandidates(db, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "iz: clean:", err)
		return 1
	}
	if opts.dryRun {
		printCleanDryRun(candidates, opts.hasRaw && defaultPreset, defaultPreset)
		return 0
	}
	if len(candidates) == 0 {
		fmt.Fprintf(os.Stderr, "[iz] cleaned 0 run(s) · %s freed\n", humanBytes(0))
		return 0
	}

	ids := make([]int64, len(candidates))
	for i, c := range candidates {
		ids[i] = c.ID
	}
	n, freed, err := deleteRunsWithBytes(db, ids)
	if err != nil {
		fmt.Fprintln(os.Stderr, "iz: clean:", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "[iz] cleaned %d run(s) · %s freed\n", n, humanBytes(freed))
	return 0
}

func parseCleanArgs(args []string) (cleanOpts, error) {
	var opts cleanOpts
	for i := 0; i < len(args); i++ {
		name, eqVal, hasEq := strings.Cut(args[i], "=")
		switch name {
		case "-h", "--help":
			opts.help = true
			return opts, nil
		case "--dry-run", "-n":
			opts.dryRun = true
		case "--failed":
			opts.failed = true
		case "--empty":
			opts.empty = true
		case "--has-raw":
			opts.hasRaw = true
		case "--tool":
			val, next, err := flagValue(args, i, name, eqVal, hasEq)
			if err != nil {
				return opts, err
			}
			opts.tool, i = val, next
		case "--max-bytes":
			val, next, err := flagValue(args, i, name, eqVal, hasEq)
			if err != nil {
				return opts, err
			}
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil || n <= 0 {
				return opts, fmt.Errorf("invalid --max-bytes %q: must be a positive integer", val)
			}
			opts.maxBytes, i = n, next
		default:
			return opts, fmt.Errorf("unknown option %q", args[i])
		}
	}
	return opts, nil
}

func flagValue(args []string, i int, name, eqVal string, hasEq bool) (string, int, error) {
	if hasEq {
		if eqVal == "" {
			return "", i, fmt.Errorf("%s requires a value", name)
		}
		return eqVal, i, nil
	}
	if i+1 >= len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "-") {
		return "", i, fmt.Errorf("%s requires a value", name)
	}
	return args[i+1], i + 1, nil
}

func findCleanCandidates(db *sql.DB, opts cleanOpts) ([]cleanCandidate, error) {
	conds := []string{
		`id NOT IN (SELECT run_id FROM pipeline_stages WHERE pending=1 AND run_id>0 AND end_ts > ?)`,
	}
	qArgs := []any{float64(time.Now().Add(-24 * time.Hour).Unix())}

	if opts.failed {
		conds = append(conds, `exit_code IS NOT NULL AND exit_code != 0`)
	}
	if opts.tool != "" {
		conds = append(conds, `tool = ?`)
		qArgs = append(qArgs, opts.tool)
	}
	if opts.hasRaw {
		conds = append(conds, `raw IS NOT NULL AND length(raw) > 0 AND coalesce(size, length(raw), 0) > 0`)
	}

	cols := `id, ts, hostname, tool, cmd, exit_code, coalesce(size, length(raw), 0)`
	if opts.needsRaw() {
		cols += `, raw`
	}
	q := `SELECT ` + cols + ` FROM runs WHERE ` + strings.Join(conds, ` AND `) + ` ORDER BY ts DESC, id DESC`

	rows, err := db.Query(q, qArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []cleanCandidate
	for rows.Next() {
		var c cleanCandidate
		var raw []byte
		dest := []any{&c.ID, &c.Ts, &c.Hostname, &c.Tool, &c.Cmd, &c.ExitCode, &c.rawSize}
		if opts.needsRaw() {
			dest = append(dest, &raw)
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		if opts.needsRaw() && !matchesCleanRaw(raw, opts) {
			continue
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func matchesCleanRaw(raw []byte, opts cleanOpts) bool {
	if opts.empty && !isEmptyOutput(raw) {
		return false
	}
	if opts.maxBytes > 0 && !outputUnderBytes(raw, opts.maxBytes) {
		return false
	}
	return true
}

func isEmptyOutput(raw []byte) bool {
	if len(raw) == 0 {
		return true
	}
	head := ungzLimit(raw, 4096)
	if len(bytes.TrimSpace(stripANSI(head))) > 0 {
		return false
	}
	if len(head) < 4096 {
		return true
	}
	return len(bytes.TrimSpace(stripANSI(ungz(raw)))) == 0
}

func outputUnderBytes(raw []byte, maxBytes int64) bool {
	if len(raw) == 0 {
		return true
	}
	return int64(len(ungzLimit(raw, maxBytes))) < maxBytes
}

func printCleanDryRun(candidates []cleanCandidate, hasRawPreset, defaultPreset bool) {
	var freed int64
	for _, c := range candidates {
		freed += c.rawSize
		exitStr := "-"
		if c.ExitCode.Valid {
			exitStr = strconv.FormatInt(c.ExitCode.Int64, 10)
		}
		fmt.Printf("#%-5d %s  exit=%-3s %-12s %8s  %s\n",
			c.ID, fmtTs(c.Ts), exitStr, c.Tool, humanBytes(c.rawSize), trunc(oneLine(c.Cmd), 120))
	}
	label := "dry-run"
	if defaultPreset {
		label = "dry-run (default: --failed --empty)"
		if hasRawPreset {
			label = "dry-run (default: --failed --empty --has-raw)"
		}
	}
	fmt.Fprintf(os.Stderr, "[iz] %s: %d run(s) would be deleted · %s freed\n",
		label, len(candidates), humanBytes(freed))
}
