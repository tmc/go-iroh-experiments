// Mutants applies each planted fault of the irohtspolicy spec to a copy of
// one source file, runs the test that must catch it through go test
// -overlay, and reports whether that test turned red. The tree is never
// modified.
//
// Usage, from the irohtspolicy module root:
//
//	go run ./testdata/mutants [name ...]
//
// Mutants of the gossip adapter's tailnet test need a go-iroh with
// gossip.WithTopicFilter; set MUTANTS_GOWORK to a go.work that provides
// one.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// A mutant is one planted fault: in File, Old is replaced by New, and the
// test Run in package Pkg must fail. A mutant with Tags runs with those
// build tags and with GOWORK set to $MUTANTS_GOWORK, and is skipped if
// that is unset. A mutant with Env is skipped unless that environment
// variable is set, since its test would skip and pass. A mutant with
// Short runs its test with -short.
type mutant struct {
	Name, Fault string
	File        string
	Old, New    string
	Pkg, Run    string
	Tags        string
	Env         string
	Short       bool // run the test with -short
}

func main() {
	want := map[string]bool{}
	for _, a := range os.Args[1:] {
		want[a] = true
	}
	tmp, err := os.MkdirTemp("", "irohtspolicy-mutants-")
	if err != nil {
		fatal(err)
	}
	defer os.RemoveAll(tmp)
	survived := 0
	for _, m := range mutants {
		if len(want) > 0 && !want[m.Name] {
			continue
		}
		if m.Tags != "" && os.Getenv("MUTANTS_GOWORK") == "" {
			fmt.Printf("%-18s SKIPPED needs -tags %s and MUTANTS_GOWORK\n", m.Name, m.Tags)
			continue
		}
		if m.Env != "" && os.Getenv(m.Env) == "" {
			fmt.Printf("%-18s SKIPPED needs %s\n", m.Name, m.Env)
			continue
		}
		red, out, err := m.run(tmp)
		switch {
		case err != nil:
			fmt.Printf("%-18s ERROR  %v\n", m.Name, err)
			survived++
		case red:
			fmt.Printf("%-18s KILLED %s turned red\n", m.Name, m.Run)
		default:
			fmt.Printf("%-18s SURVIVED %s stayed green\n", m.Name, m.Run)
			survived++
		}
		for _, l := range failLines(out) {
			fmt.Printf("    %s\n", l)
		}
	}
	if survived > 0 {
		os.Exit(1)
	}
}

func (m mutant) run(tmp string) (red bool, out []byte, err error) {
	src, err := os.ReadFile(m.File)
	if err != nil {
		return false, nil, err
	}
	if n := bytes.Count(src, []byte(m.Old)); n != 1 {
		return false, nil, fmt.Errorf("%s: fault text found %d times, want exactly 1", m.File, n)
	}
	mut := bytes.Replace(src, []byte(m.Old), []byte(m.New), 1)
	abs, err := filepath.Abs(m.File)
	if err != nil {
		return false, nil, err
	}
	dst := filepath.Join(tmp, m.Name+"-"+filepath.Base(m.File))
	if err := os.WriteFile(dst, mut, 0o644); err != nil {
		return false, nil, err
	}
	ov, _ := json.Marshal(map[string]any{"Replace": map[string]string{abs: dst}})
	ovPath := filepath.Join(tmp, m.Name+".json")
	if err := os.WriteFile(ovPath, ov, 0o644); err != nil {
		return false, nil, err
	}
	args := []string{"test", "-count=1", "-overlay", ovPath, "-run", m.Run}
	if m.Tags != "" {
		args = append(args, "-tags", m.Tags)
	}
	if m.Short {
		args = append(args, "-short")
	}
	cmd := exec.Command("go", append(args, m.Pkg)...)
	if m.Tags != "" {
		cmd.Env = append(os.Environ(), "GOWORK="+os.Getenv("MUTANTS_GOWORK"))
	}
	out, err = cmd.CombinedOutput()
	if bytes.Contains(out, []byte("[build failed]")) || bytes.Contains(out, []byte("[setup failed]")) {
		return false, out, fmt.Errorf("mutant does not build:\n%s", out)
	}
	top := strings.SplitN(m.Run, "/", 2)[0]
	top = strings.TrimSuffix(strings.TrimPrefix(top, "^"), "$")
	if err == nil {
		return false, out, nil
	}
	if !bytes.Contains(out, []byte("--- FAIL: "+top)) {
		return false, out, fmt.Errorf("go test failed but not in %s:\n%s", top, out)
	}
	return true, out, nil
}

var failRE = regexp.MustCompile(`^\s*(--- FAIL|\S+_test\.go:\d+:)`)

// failLines returns the lines of out that name a failing test or a test
// error message, at most eight.
func failLines(out []byte) []string {
	var ls []string
	for _, l := range strings.Split(string(out), "\n") {
		if failRE.MatchString(l) && len(ls) < 8 {
			ls = append(ls, strings.TrimSpace(l))
		}
	}
	return ls
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(2)
}
