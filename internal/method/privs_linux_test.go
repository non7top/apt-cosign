//go:build linux

package method

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestIsAnyZero(t *testing.T) {
	cases := []struct {
		ids  []int
		want bool
	}{
		{[]int{1001, 1001, 1001, 1001, 1001, 1001}, false},
		{[]int{0, 0, 0, 0, 0, 0}, true},
		{[]int{1001, 1001, 0, 1001, 1001, 1001}, true},
		{[]int{1001, 1001, 1001, 1001, 1001, 0}, true},
		{[]int{1001, 1001, 1001, 0, 1001, 1001}, true},
	}
	for _, c := range cases {
		if got := isAnyZero(c.ids...); got != c.want {
			t.Errorf("isAnyZero(%v) = %v, want %v", c.ids, got, c.want)
		}
	}
}

func TestSetNoNewPrivs_AllThreads(t *testing.T) {
	if os.Getenv("APT_COSIGN_NNP_HELPER") == "1" {
		runNoNewPrivsHelper(t)
		return
	}

	// no_new_privs cannot be unset, so run in a child process.
	cmd := exec.Command(os.Args[0], "-test.run=^TestSetNoNewPrivs_AllThreads$")
	cmd.Env = append(os.Environ(), "APT_COSIGN_NNP_HELPER=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper failed: %v\n%s", err, out)
	}
}

func runNoNewPrivsHelper(t *testing.T) {
	// Pin goroutines to distinct OS threads so several exist before the call.
	const workers = 8
	var ready, done sync.WaitGroup
	release := make(chan struct{})
	ready.Add(workers)
	done.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer done.Done()
			runtime.LockOSThread()
			ready.Done()
			<-release
		}()
	}
	ready.Wait()
	defer func() {
		close(release)
		done.Wait()
	}()

	if err := setNoNewPrivs(); err != nil {
		t.Fatalf("setNoNewPrivs: %v", err)
	}

	tasks, err := filepath.Glob("/proc/self/task/*/status")
	if err != nil || len(tasks) < workers {
		t.Fatalf("found %d threads (err=%v), want at least %d", len(tasks), err, workers)
	}
	for _, status := range tasks {
		data, err := os.ReadFile(status)
		if err != nil {
			continue // thread exited meanwhile
		}
		if !strings.Contains(string(data), "NoNewPrivs:\t1") {
			t.Errorf("%s: no_new_privs not set", status)
		}
	}
}
