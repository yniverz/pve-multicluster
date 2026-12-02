package mock

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// calEvent is a parsed PVE calendar event (the subset of systemd calendar events PVE's job
// schedules use): optional weekdays, an optional [year-]month-day date and an [hour:]minute time.
// Every component is a list of values, ranges (`a..b`) and repetitions (`a/step`, `*/step`).
// A bare value without a colon is the minute ("15" = quarter past every hour); a weekday or date
// without a time means midnight. The mock evaluates events in UTC.
type calEvent struct {
	weekdays            [7]bool // Sunday first, like time.Weekday
	years, months, days calSpec
	hours, minutes      calSpec
}

// calSpec matches values; nil means "any".
type calSpec []calItem

type calItem struct{ from, to, step int } // to < 0: open (until the component's maximum)

func (s calSpec) match(v int) bool {
	if s == nil {
		return true
	}
	for _, it := range s {
		to := it.to
		if to < 0 {
			to = 1 << 30
		}
		if v < it.from || v > to {
			continue
		}
		if it.step <= 1 || (v-it.from)%it.step == 0 {
			return true
		}
	}
	return false
}

var calKeywords = map[string]string{
	"minutely":     "*:*",
	"hourly":       "*:00",
	"daily":        "00:00",
	"weekly":       "mon 00:00",
	"monthly":      "*-*-01 00:00",
	"yearly":       "*-01-01 00:00",
	"annually":     "*-01-01 00:00",
	"quarterly":    "*-01,04,07,10-01 00:00",
	"semiannually": "*-01,07-01 00:00",
}

var calDays = map[string]int{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}

func calErr(s, at, ctx string) error {
	return fmt.Errorf("invalid calendar event '%s' - unable to parse calendar event at '%s' - Context(\"%s\")", s, at, ctx)
}

// parseCalEvent parses a schedule like "mon..fri 02:30", "*/15", "sat 18:15", "*-*-01 00:00".
func parseCalEvent(s string) (*calEvent, error) {
	src := strings.TrimSpace(s)
	if src == "" {
		return nil, calErr(s, "", "weekday")
	}
	if k, ok := calKeywords[strings.ToLower(src)]; ok {
		src = k
	}
	ev := &calEvent{}
	parts := strings.Fields(src)
	i := 0
	// weekdays
	if i < len(parts) && isWeekdayList(parts[i]) {
		for _, item := range strings.Split(parts[i], ",") {
			a, b, isRange := strings.Cut(item, "..")
			from := calDays[strings.ToLower(a)[:3]]
			to := from
			if isRange {
				to = calDays[strings.ToLower(b)[:3]]
			}
			for d := from; ; d = (d + 1) % 7 {
				ev.weekdays[d] = true
				if d == to {
					break
				}
			}
		}
		i++
	} else {
		for d := range ev.weekdays {
			ev.weekdays[d] = true
		}
	}
	timeSet := false
	for ; i < len(parts); i++ {
		p := parts[i]
		switch {
		case strings.Contains(p, "-") && !strings.Contains(p, ":"):
			fs := strings.Split(p, "-")
			var err error
			switch len(fs) {
			case 2:
				ev.months, err = parseCalSpec(fs[0], 1, 12)
				if err == nil {
					ev.days, err = parseCalSpec(fs[1], 1, 31)
				}
			case 3:
				ev.years, err = parseCalSpec(fs[0], 1970, 9999)
				if err == nil {
					ev.months, err = parseCalSpec(fs[1], 1, 12)
				}
				if err == nil {
					ev.days, err = parseCalSpec(fs[2], 1, 31)
				}
			default:
				err = calErr(s, p, "date")
			}
			if err != nil {
				return nil, calErr(s, p, "date")
			}
		case !timeSet:
			fs := strings.Split(p, ":")
			var err error
			switch len(fs) {
			case 1:
				ev.minutes, err = parseCalSpec(fs[0], 0, 59)
			case 2, 3:
				ev.hours, err = parseCalSpec(fs[0], 0, 23)
				if err == nil {
					ev.minutes, err = parseCalSpec(fs[1], 0, 59)
				}
			default:
				err = calErr(s, p, "time")
			}
			if err != nil {
				ctx := "time"
				if i == 0 {
					ctx = "weekday"
				}
				return nil, calErr(s, p, ctx)
			}
			timeSet = true
		default:
			return nil, calErr(s, p, "time")
		}
	}
	if !timeSet {
		ev.hours = calSpec{{0, 0, 1}}
		ev.minutes = calSpec{{0, 0, 1}}
	}
	return ev, nil
}

func isWeekdayList(p string) bool {
	for _, item := range strings.Split(p, ",") {
		a, b, isRange := strings.Cut(item, "..")
		if !isDay(a) || isRange && !isDay(b) {
			return false
		}
	}
	return true
}

func isDay(s string) bool {
	s = strings.ToLower(s)
	if len(s) < 3 {
		return false
	}
	_, ok := calDays[s[:3]]
	return ok
}

func parseCalSpec(p string, lo, hi int) (calSpec, error) {
	if p == "*" {
		return nil, nil
	}
	var out calSpec
	for _, item := range strings.Split(p, ",") {
		it := calItem{step: 1}
		body, step, hasStep := strings.Cut(item, "/")
		if hasStep {
			n, err := strconv.Atoi(step)
			if err != nil || n < 1 {
				return nil, fmt.Errorf("bad step")
			}
			it.step = n
		}
		switch {
		case body == "*":
			it.from, it.to = lo, -1
		case strings.Contains(body, ".."):
			a, b, _ := strings.Cut(body, "..")
			x, err1 := strconv.Atoi(a)
			y, err2 := strconv.Atoi(b)
			if err1 != nil || err2 != nil || x > y {
				return nil, fmt.Errorf("bad range")
			}
			it.from, it.to = x, y
		default:
			x, err := strconv.Atoi(body)
			if err != nil {
				return nil, fmt.Errorf("bad value")
			}
			it.from, it.to = x, x
			if hasStep {
				it.to = -1
			}
		}
		if it.from < lo || it.from > hi || it.to > hi {
			return nil, fmt.Errorf("out of range")
		}
		out = append(out, it)
	}
	return out, nil
}

// next returns the first matching minute strictly after t (UTC), or false within ~5 years.
func (ev *calEvent) next(t time.Time) (time.Time, bool) {
	t = t.UTC().Truncate(time.Minute).Add(time.Minute)
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	for n := 0; n < 5*366; n++ {
		d := day.AddDate(0, 0, n)
		if !ev.weekdays[d.Weekday()] || !ev.years.match(d.Year()) || !ev.months.match(int(d.Month())) || !ev.days.match(d.Day()) {
			continue
		}
		for h := 0; h < 24; h++ {
			if !ev.hours.match(h) {
				continue
			}
			for m := 0; m < 60; m++ {
				c := d.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute)
				if c.Before(t) || !ev.minutes.match(m) {
					continue
				}
				return c, true
			}
		}
	}
	return time.Time{}, false
}

// checkSchedule validates a schedule parameter like PVE's pve-calendar-event format check.
func checkSchedule(field, s string) *apiError {
	if _, err := parseCalEvent(s); err != nil {
		return paramErr1(field, "invalid format - "+err.Error()+"\n")
	}
	return nil
}

// handleScheduleAnalyze: GET /cluster/jobs/schedule-analyze.
func handleScheduleAnalyze(c *ctx) (any, *apiError) {
	sched := c.str("schedule")
	if sched == "" {
		return nil, paramErr1("schedule", "property is missing and it is not optional")
	}
	ev, err := parseCalEvent(sched)
	if err != nil {
		return nil, paramErr1("schedule", "invalid format - "+err.Error()+"\n")
	}
	iter, aerr := c.intParam("iterations", 10)
	if aerr != nil {
		return nil, aerr
	}
	if iter < 1 || iter > 100 {
		return nil, paramErr1("iterations", "value must have a minimum value of 1")
	}
	start := c.s.clock.Now()
	if c.has("starttime") {
		st, aerr := c.intParam("starttime", 0)
		if aerr != nil {
			return nil, aerr
		}
		start = time.Unix(int64(st), 0)
	}
	out := []map[string]any{}
	at := start
	for len(out) < iter {
		nx, ok := ev.next(at)
		if !ok {
			break
		}
		out = append(out, map[string]any{"timestamp": nx.Unix(), "utc": nx.UTC().Format("Mon Jan _2 15:04:05 2006")})
		at = nx
	}
	return out, nil
}
