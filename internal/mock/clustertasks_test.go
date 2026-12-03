package mock

import "testing"

// PVE's cluster task list carries no pstart, and a pid only while the task runs (the stock task
// lists show every entry with a pid as running).
func TestClusterTasksPidOnlyWhileRunning(t *testing.T) {
	e := newEnv(t, Options{Scenario: "cluster"})
	a := e.login("root@pam", RootPassword)
	tasks := e.mustOK(e.do("GET", "/cluster/tasks", a, nil)).dataList(t)
	if len(tasks) == 0 {
		t.Fatal("no tasks")
	}
	for _, m := range tasks {
		if _, ok := m["pstart"]; ok {
			t.Fatalf("pstart in %v", m)
		}
		_, hasPid := m["pid"]
		_, ended := m["endtime"]
		if hasPid == ended {
			t.Fatalf("pid %v, endtime %v: %v", hasPid, ended, m)
		}
	}
}
