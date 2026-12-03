package mock

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

type taskLine struct {
	at   time.Duration // offset from task start at which the line appears
	text string
}

// task is a PVE worker task. It runs from Start to End (mock time); when the
// clock passes End, finish runs and its return value becomes the exit status.
type task struct {
	UPID       string
	Node       string
	PID        int
	PStart     int64
	Start      time.Time
	Type       string
	ID         string
	User       string
	End        time.Time
	Done       bool
	ExitStatus string
	lines      []taskLine
	finish     func() string
}

func (t *task) statusEntry() map[string]any {
	m := map[string]any{
		"upid":      t.UPID,
		"node":      t.Node,
		"pid":       t.PID,
		"pstart":    t.PStart,
		"starttime": t.Start.Unix(),
		"type":      t.Type,
		"id":        t.ID,
		"user":      t.User,
	}
	if t.Done {
		m["status"] = t.ExitStatus
		m["endtime"] = t.End.Unix()
	}
	return m
}

func formatUPID(node string, pid int, pstart int64, start time.Time, typ, id, user string) string {
	return fmt.Sprintf("UPID:%s:%08X:%08X:%08X:%s:%s:%s:", node, pid, pstart, start.Unix(), typ, id, user)
}

// startTask registers a new worker task. lines are log lines with their
// offset; finish (may be nil) runs at completion and returns "OK" or an error
// message.
func (s *Server) startTask(nodeName, typ, id, user string, dur time.Duration, lines []taskLine, finish func() string) *task {
	now := s.clock.Now()
	n := s.st.nodeByName[nodeName]
	s.st.nextPID += 1 + s.rnd.Intn(40)
	pstart := int64(now.Sub(n.BootTime) / (10 * time.Millisecond))
	t := &task{
		Node:   nodeName,
		PID:    s.st.nextPID,
		PStart: pstart,
		Start:  now,
		Type:   typ,
		ID:     id,
		User:   user,
		End:    now.Add(dur),
		lines:  lines,
		finish: finish,
	}
	t.UPID = formatUPID(nodeName, t.PID, pstart, now, typ, id, user)
	s.st.tasks = append(s.st.tasks, t)
	s.st.taskByID[t.UPID] = t
	s.addLog(nodeName, user, 6, "pvedaemon", fmt.Sprintf("<%s> starting task %s", user, t.UPID))
	return t
}

// failTask registers a task that fails after dur with msg.
func (s *Server) failTask(nodeName, typ, id, user string, dur time.Duration, msg string) *task {
	return s.startTask(nodeName, typ, id, user, dur, nil, func() string { return msg })
}

// tick completes every task whose end time has passed, in end-time order.
func (s *Server) tick() {
	now := s.clock.Now()
	var due []*task
	for _, t := range s.st.tasks {
		if !t.Done && !t.End.After(now) {
			due = append(due, t)
		}
	}
	sort.SliceStable(due, func(i, j int) bool { return due[i].End.Before(due[j].End) })
	for _, t := range due {
		status := "OK"
		if t.finish != nil {
			status = t.finish()
		}
		t.Done = true
		t.ExitStatus = status
		s.addLogAt(t.End, t.Node, t.User, 6, "pvedaemon", fmt.Sprintf("<%s> end task %s %s", t.User, t.UPID, status))
	}
	s.trimTasks()
	s.runEvents(now)
	s.tickRepl(now)
}

// after schedules fn at mock time now+d.
func (s *Server) after(d time.Duration, fn func()) {
	s.st.events = append(s.st.events, timedEvent{at: s.clock.Now().Add(d), fn: fn})
}

func (s *Server) runEvents(now time.Time) {
	for {
		idx := -1
		for i, e := range s.st.events {
			if !e.at.After(now) && (idx < 0 || e.at.Before(s.st.events[idx].at)) {
				idx = i
			}
		}
		if idx < 0 {
			return
		}
		e := s.st.events[idx]
		s.st.events = append(s.st.events[:idx], s.st.events[idx+1:]...)
		e.fn()
	}
}

func (s *Server) trimTasks() {
	const max = 5000
	if len(s.st.tasks) <= max {
		return
	}
	drop := len(s.st.tasks) - max
	for _, t := range s.st.tasks[:drop] {
		delete(s.st.taskByID, t.UPID)
	}
	s.st.tasks = append([]*task(nil), s.st.tasks[drop:]...)
}

func (s *Server) taskLog(t *task) []map[string]any {
	now := s.clock.Now()
	var out []map[string]any
	n := 1
	for _, l := range t.lines {
		if !t.Done && t.Start.Add(l.at).After(now) {
			break
		}
		out = append(out, map[string]any{"n": n, "t": l.text})
		n++
	}
	if t.Done {
		final := "TASK OK"
		switch {
		case t.ExitStatus == "OK":
		case strings.HasPrefix(t.ExitStatus, "WARNINGS"):
			final = "TASK " + t.ExitStatus
		default:
			final = "TASK ERROR: " + t.ExitStatus
		}
		out = append(out, map[string]any{"n": n, "t": final})
	}
	if out == nil {
		out = []map[string]any{{"n": 1, "t": "no content"}}
	}
	return out
}

func (s *Server) canSeeTask(p *principal, t *task) bool {
	if t.User == p.authID() || t.User == p.UserID {
		return true
	}
	return s.canAll(p, "/nodes/"+t.Node, "Sys.Audit")
}

// --- handlers ---

func handleNodeTasks(c *ctx) (any, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	start, err := c.intParam("start", 0)
	if err != nil {
		return nil, err
	}
	limit, err := c.intParam("limit", 50)
	if err != nil {
		return nil, err
	}
	vmid, err := c.intParam("vmid", 0)
	if err != nil {
		return nil, err
	}
	errorsOnly, err := c.boolParam("errors")
	if err != nil {
		return nil, err
	}
	source, err := c.enumParam("source", "archive", "archive", "active", "all")
	if err != nil {
		return nil, err
	}
	since, _ := c.intParam("since", 0)
	until, _ := c.intParam("until", 0)
	typeFilter := c.str("typefilter")
	userFilter := c.str("userfilter")
	statusFilter := splitList(c.str("statusfilter"))

	var out []map[string]any
	for i := len(c.s.st.tasks) - 1; i >= 0; i-- {
		t := c.s.st.tasks[i]
		if t.Node != n.Name || !c.s.canSeeTask(c.who, t) {
			continue
		}
		if source == "active" && t.Done || source == "archive" && !t.Done {
			continue
		}
		if vmid != 0 && t.ID != strconv.Itoa(vmid) {
			continue
		}
		if typeFilter != "" && !strings.Contains(t.Type, typeFilter) {
			continue
		}
		if userFilter != "" && !strings.Contains(t.User, userFilter) {
			continue
		}
		if errorsOnly && (!t.Done || t.ExitStatus == "OK") {
			continue
		}
		if since != 0 && t.Start.Unix() < int64(since) || until != 0 && t.Start.Unix() > int64(until) {
			continue
		}
		if len(statusFilter) > 0 && !matchStatusFilter(t, statusFilter) {
			continue
		}
		out = append(out, t.statusEntry())
	}
	total := len(out)
	if start > len(out) {
		start = len(out)
	}
	out = out[start:]
	if limit > 0 && limit < len(out) {
		out = out[:limit]
	}
	if out == nil {
		out = []map[string]any{}
	}
	c.total = &total
	return out, nil
}

func matchStatusFilter(t *task, filters []string) bool {
	for _, f := range filters {
		switch f {
		case "ok":
			if t.Done && t.ExitStatus == "OK" {
				return true
			}
		case "warning":
			if t.Done && strings.HasPrefix(t.ExitStatus, "WARNINGS") {
				return true
			}
		case "error":
			if t.Done && t.ExitStatus != "OK" && !strings.HasPrefix(t.ExitStatus, "WARNINGS") {
				return true
			}
		case "unknown":
		case "running", "active":
			if !t.Done {
				return true
			}
		}
	}
	return false
}

func (c *ctx) task() (*task, *apiError) {
	n, err := c.node()
	if err != nil {
		return nil, err
	}
	upid := c.vars["upid"]
	t := c.s.st.taskByID[upid]
	if t == nil || t.Node != n.Name {
		if !strings.HasPrefix(upid, "UPID:") {
			return nil, paramErr1("upid", "unable to parse worker upid '"+upid+"'")
		}
		return nil, internalErr("no such task")
	}
	if !c.s.canSeeTask(c.who, t) {
		return nil, permErr("/nodes/"+n.Name, "Sys.Audit")
	}
	return t, nil
}

func handleTaskStatus(c *ctx) (any, *apiError) {
	t, err := c.task()
	if err != nil {
		return nil, err
	}
	m := t.statusEntry()
	delete(m, "endtime")
	if t.Done {
		m["status"] = "stopped"
		m["exitstatus"] = t.ExitStatus
	} else {
		m["status"] = "running"
	}
	return m, nil
}

func handleTaskLog(c *ctx) (any, *apiError) {
	t, err := c.task()
	if err != nil {
		return nil, err
	}
	start, err := c.intParam("start", 0)
	if err != nil {
		return nil, err
	}
	limit, err := c.intParam("limit", 50)
	if err != nil {
		return nil, err
	}
	lines := c.s.taskLog(t)
	total := len(lines)
	if start > len(lines) {
		start = len(lines)
	}
	lines = lines[start:]
	if limit > 0 && limit < len(lines) {
		lines = lines[:limit]
	}
	c.total = &total
	return lines, nil
}

func handleTaskStop(c *ctx) (any, *apiError) {
	t, err := c.task()
	if err != nil {
		return nil, err
	}
	if t.User != c.who.authID() {
		if err := c.require("/nodes/"+t.Node, "Sys.Modify"); err != nil {
			return nil, err
		}
	}
	if !t.Done {
		t.End = c.s.clock.Now()
		t.finish = func() string { return "unexpected status" }
		t.lines = append(t.lines, taskLine{text: "received interrupt"})
		c.s.tick()
	}
	return nil, nil
}

func handleTaskIndex(c *ctx) (any, *apiError) {
	if _, err := c.task(); err != nil {
		return nil, err
	}
	return index("name", "log", "status"), nil
}

func handleClusterTasks(c *ctx) (any, *apiError) {
	var out []map[string]any
	for i := len(c.s.st.tasks) - 1; i >= 0 && len(out) < 1000; i-- {
		t := c.s.st.tasks[i]
		if !c.s.canSeeTask(c.who, t) {
			continue
		}
		m := t.statusEntry()
		// as PVE's active task list (RESTEnvironment::active_workers): no pstart, and no pid once
		// the task has ended (the stock task lists show a running task by its pid)
		delete(m, "pstart")
		m["saved"] = "1"
		if t.Done {
			delete(m, "pid")
		} else {
			m["saved"] = "0"
		}
		out = append(out, m)
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nil
}

// --- cluster log ---

func (s *Server) addLog(nodeName, userid string, pri int, tag, msg string) {
	s.addLogAt(s.clock.Now(), nodeName, userid, pri, tag, msg)
}

func (s *Server) addLogAt(t time.Time, nodeName, userid string, pri int, tag, msg string) {
	s.st.logUID++
	s.st.clusterLog = append(s.st.clusterLog, &logEntry{
		UID: s.st.logUID, Time: t.Unix(), Pri: pri, Tag: tag, PID: 1000 + s.st.logUID%30000,
		Node: nodeName, User: userid, Msg: msg,
	})
	if len(s.st.clusterLog) > 2000 {
		s.st.clusterLog = append([]*logEntry(nil), s.st.clusterLog[len(s.st.clusterLog)-2000:]...)
	}
}

func handleClusterLog(c *ctx) (any, *apiError) {
	max, err := c.intParam("max", 50)
	if err != nil {
		return nil, err
	}
	all := c.s.canAll(c.who, "/", "Sys.Syslog")
	var out []map[string]any
	for i := len(c.s.st.clusterLog) - 1; i >= 0 && (max <= 0 || len(out) < max); i-- {
		e := c.s.st.clusterLog[i]
		if !all && e.User != c.who.UserID {
			continue
		}
		out = append(out, map[string]any{
			"uid": e.UID, "time": e.Time, "pri": e.Pri, "tag": e.Tag, "pid": e.PID,
			"node": e.Node, "user": e.User, "msg": e.Msg,
		})
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nil
}
