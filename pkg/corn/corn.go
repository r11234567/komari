package corn

import (
	"context"
	"fmt"
	logger "github.com/komari-monitor/komari/utils/log"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Func 是 corn 调度器执行的任务函数。
// 调度器会为每次执行传入可取消的 context，便于任务在重载或关闭时尽快退出。
type Func func(ctx context.Context)

type job struct {
	cancel context.CancelFunc
}

type schedule interface {
	Next(time.Time) time.Time
}

type everySchedule struct {
	interval time.Duration
}

type phasedSchedule struct {
	interval time.Duration
	phase    time.Duration
}

func (s phasedSchedule) Next(t time.Time) time.Time {
	inCycle := time.Duration(t.UnixNano() % int64(s.interval))
	if inCycle < 0 {
		inCycle += s.interval
	}
	offset := inCycle - s.phase
	if offset < 0 {
		return t.Add(-offset)
	}
	return t.Add(s.interval - offset)
}

func (s everySchedule) Next(t time.Time) time.Time {
	return t.Add(s.interval)
}

type cronSchedule struct {
	seconds  map[int]struct{}
	minutes  map[int]struct{}
	hours    map[int]struct{}
	dom      map[int]struct{}
	months   map[int]struct{}
	dow      map[int]struct{}
	location *time.Location
}

func (s cronSchedule) Next(t time.Time) time.Time {
	loc := s.location
	if loc == nil {
		loc = time.Local
	}
	cur := t.In(loc).Truncate(time.Second).Add(time.Second)
	allowSecondFold := len(s.hours) == 24
	cand := s.nextWallClock(t, cur, loc, allowSecondFold)
	if allowSecondFold {
		// When cur is still in the first occurrence of a DST fall-back overlap
		// hour, stepping wall-clock forward misses the repeated hour after end.
		// Probe starting at end (first instant of the post-transition offset).
		if _, end := cur.ZoneBounds(); !end.IsZero() && (cand.IsZero() || cand.After(end)) {
			_, offCur := cur.Zone()
			_, offAfter := end.In(loc).Zone()
			if offAfter < offCur {
				if overlapCand := s.nextWallClock(t, end.In(loc), loc, true); !overlapCand.IsZero() && (cand.IsZero() || overlapCand.Before(cand)) {
					return overlapCand
				}
			}
		}
	}
	return cand
}

func (s cronSchedule) nextWallClock(after, start time.Time, loc *time.Location, allowSecondFold bool) time.Time {
	year, month, day := start.Date()
	hour, minute, second := start.Clock()
	maxYear := year + 8

	// Advance calendar fields using UTC arithmetic so DST gaps/overlaps do not
	// distort stepping, then verify the candidate wall-clock instant in loc.
	stepDate := func(y int, mon time.Month, d int) (int, time.Month, int) {
		u := time.Date(y, mon, d, 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1)
		return u.Date()
	}
	stepMonth := func(y int, mon time.Month) (int, time.Month) {
		mon++
		if mon > time.December {
			y++
			mon = time.January
		}
		return y, mon
	}

	for year <= maxYear {
		if _, ok := s.months[int(month)]; !ok {
			year, month = stepMonth(year, month)
			day, hour, minute, second = 1, 0, 0, 0
			continue
		}
		weekday := time.Date(year, month, day, 0, 0, 0, 0, time.UTC).Weekday()
		_, okDOM := s.dom[day]
		_, okDOW := s.dow[int(weekday)]
		if !okDOM || !okDOW {
			year, month, day = stepDate(year, month, day)
			hour, minute, second = 0, 0, 0
			continue
		}
		if _, ok := s.hours[hour]; !ok {
			hour++
			minute, second = 0, 0
			if hour >= 24 {
				year, month, day = stepDate(year, month, day)
				hour = 0
			}
			continue
		}
		if _, ok := s.minutes[minute]; !ok {
			minute++
			second = 0
			if minute >= 60 {
				hour++
				minute = 0
				if hour >= 24 {
					year, month, day = stepDate(year, month, day)
					hour = 0
				}
			}
			continue
		}
		if _, ok := s.seconds[second]; !ok {
			second++
			if second >= 60 {
				minute++
				second = 0
				if minute >= 60 {
					hour++
					minute = 0
					if hour >= 24 {
						year, month, day = stepDate(year, month, day)
						hour = 0
					}
				}
			}
			continue
		}

		cand := time.Date(year, month, day, hour, minute, second, 0, loc)
		// Verify exact wall-clock roundtrip so spring-forward nonexistent times
		// are skipped. Fixed-hour schedules also skip the second occurrence of
		// a DST fall-back overlap hour; every-hour schedules continue through it.
		if matchesWallClock(cand, year, month, day, hour, minute, second) {
			if cand.After(after) {
				return cand.UTC()
			}
			if allowSecondFold {
				if cand2, ok := resolveFallBackSecondOccurrence(cand, year, month, day, hour, minute, second, loc); ok && cand2.After(after) {
					return cand2.UTC()
				}
			}
		}
		second++
		if second >= 60 {
			minute++
			second = 0
			if minute >= 60 {
				hour++
				minute = 0
				if hour >= 24 {
					year, month, day = stepDate(year, month, day)
					hour = 0
				}
			}
		}
	}
	return time.Time{}
}

func matchesWallClock(ts time.Time, year int, month time.Month, day, hour, minute, second int) bool {
	cy, cmon, cd := ts.Date()
	ch, cmin, csec := ts.Clock()
	return cy == year && cmon == month && cd == day && ch == hour && cmin == minute && csec == second
}

func resolveFallBackSecondOccurrence(cand1 time.Time, year int, month time.Month, day, hour, minute, second int, loc *time.Location) (time.Time, bool) {
	_, end := cand1.ZoneBounds()
	if end.IsZero() {
		return time.Time{}, false
	}
	_, off1 := cand1.Zone()
	_, off2 := end.In(loc).Zone()
	if off2 >= off1 {
		return time.Time{}, false
	}
	cand2 := cand1.Add(time.Duration(off1-off2) * time.Second).In(loc)
	if !cand2.After(cand1) || !matchesWallClock(cand2, year, month, day, hour, minute, second) {
		return time.Time{}, false
	}
	return cand2, true
}

type Manager struct {
	mu   sync.Mutex
	wg   sync.WaitGroup
	jobs map[string]job
}

var defaultManager = NewManager()

func NewManager() *Manager {
	return &Manager{jobs: make(map[string]job)}
}

// AddFunc 按 cron 表达式注册一个任务，fn 会在独立 goroutine 中执行。
// 支持 5 字段、6 字段 cron 表达式，以及 @every 1m 这类固定间隔表达式。
func AddFunc(name string, spec string, fn func()) error {
	return AddContextFunc(name, spec, false, func(context.Context) { fn() })
}

// AddContextFunc 按 cron 表达式注册一个任务，支持传递带 context 的 func。
func AddContextFunc(name string, spec string, runImmediately bool, fn Func) error {
	return defaultManager.AddContextFunc(name, spec, runImmediately, fn)
}

// AddFuncInLocation registers a cron job evaluated in the supplied wall-clock timezone.
func AddFuncInLocation(name string, spec string, location *time.Location, fn func()) error {
	return defaultManager.AddContextFuncInLocation(name, spec, location, false, func(context.Context) { fn() })
}

func Every(duration time.Duration) string {
	return "@every " + duration.String()
}

// AddPhasedFunc runs an elapsed-time job at a fixed phase relative to the Unix
// epoch. A delayed callback skips missed slots and cannot overlap itself.
func AddPhasedFunc(name string, interval, phase time.Duration, fn Func) error {
	if name == "" || fn == nil || interval <= 0 || phase < 0 || phase >= interval {
		return fmt.Errorf("invalid phased corn job %q", name)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defaultManager.replaceAndTrack(name, cancel)
	go defaultManager.run(ctx, name, phasedSchedule{interval: interval, phase: phase}, false, fn)
	return nil
}

func Remove(name string) {
	defaultManager.Remove(name)
}

func RemovePrefix(prefix string) {
	defaultManager.RemovePrefix(prefix)
}

func StopAll() {
	defaultManager.StopAll()
}

func StopAllContext(ctx context.Context) error {
	return defaultManager.StopAllContext(ctx)
}

func (m *Manager) AddFunc(name string, spec string, fn func()) error {
	return m.AddContextFunc(name, spec, false, func(context.Context) { fn() })
}

func (m *Manager) AddContextFunc(name string, spec string, runImmediately bool, fn Func) error {
	return m.AddContextFuncInLocation(name, spec, time.Local, runImmediately, fn)
}

func (m *Manager) AddContextFuncInLocation(name string, spec string, location *time.Location, runImmediately bool, fn Func) error {
	if name == "" {
		return fmt.Errorf("corn job name is empty")
	}
	s, err := ParseInLocation(spec, location)
	if err != nil {
		return fmt.Errorf("corn job %q spec is invalid: %w", name, err)
	}
	if fn == nil {
		return fmt.Errorf("corn job %q func is nil", name)
	}

	ctx, cancel := context.WithCancel(context.Background())
	m.replaceAndTrack(name, cancel)
	go m.run(ctx, name, s, runImmediately, fn)
	return nil
}

func (m *Manager) Remove(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if old, ok := m.jobs[name]; ok {
		old.cancel()
		delete(m.jobs, name)
	}
}

func (m *Manager) RemovePrefix(prefix string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for name, old := range m.jobs {
		if strings.HasPrefix(name, prefix) {
			old.cancel()
			delete(m.jobs, name)
		}
	}
}

func (m *Manager) StopAll() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = m.StopAllContext(ctx)
}

func (m *Manager) StopAllContext(ctx context.Context) error {
	m.mu.Lock()
	for name, old := range m.jobs {
		old.cancel()
		delete(m.jobs, name)
	}
	m.mu.Unlock()

	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) replaceAndTrack(name string, cancel context.CancelFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if old, ok := m.jobs[name]; ok {
		old.cancel()
	}
	m.jobs[name] = job{cancel: cancel}
	m.wg.Add(1)
}

func (m *Manager) run(ctx context.Context, name string, s schedule, runImmediately bool, fn Func) {
	defer m.wg.Done()
	if runImmediately {
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			safeRun(ctx, name, fn)
		}()
	}

	nextTick := s.Next(time.Now())
	if nextTick.IsZero() {
		logger.Warnf("scheduler", "corn job %s has no next run time", name)
		return
	}
	timer := time.NewTimer(time.Until(nextTick))
	defer timer.Stop()
	_, phased := s.(phasedSchedule)

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if phased {
				safeRun(ctx, name, fn)
				nextTick = s.Next(time.Now())
			} else {
				m.wg.Add(1)
				go func() {
					defer m.wg.Done()
					safeRun(ctx, name, fn)
				}()
				nextTick = s.Next(time.Now())
			}
			if nextTick.IsZero() {
				return
			}
			resetTimer(timer, time.Until(nextTick))
		}
	}
}

func resetTimer(timer *time.Timer, duration time.Duration) {
	if duration < 0 {
		duration = 0
	}
	timer.Reset(duration)
}

func safeRun(ctx context.Context, name string, fn Func) {
	defer func() {
		if r := recover(); r != nil {
			logger.Errorf("scheduler", "corn job %s panic: %v", name, r)
		}
	}()

	select {
	case <-ctx.Done():
		return
	default:
		fn(ctx)
	}
}

// Parse 解析 corn 表达式。
// 支持：
//   - 5 字段：minute hour day-of-month month day-of-week
//   - 6 字段：second minute hour day-of-month month day-of-week
//   - @every 1m / @every 30s
//
// 字段支持 *、*/n、a-b、a-b/n、逗号列表和具体数字。
func Parse(spec string) (schedule, error) {
	return ParseInLocation(spec, time.Local)
}

// ParseInLocation parses a cron expression using location for calendar fields.
func ParseInLocation(spec string, location *time.Location) (schedule, error) {
	if location == nil {
		return nil, fmt.Errorf("location is nil")
	}
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("empty spec")
	}
	if strings.HasPrefix(spec, "@every ") {
		duration, err := time.ParseDuration(strings.TrimSpace(strings.TrimPrefix(spec, "@every ")))
		if err != nil {
			return nil, err
		}
		if duration <= 0 {
			return nil, fmt.Errorf("@every duration must be positive")
		}
		return everySchedule{interval: duration}, nil
	}

	fields := strings.Fields(spec)
	if len(fields) == 5 {
		fields = append([]string{"0"}, fields...)
	}
	if len(fields) != 6 {
		return nil, fmt.Errorf("expected 5 or 6 fields, got %d", len(fields))
	}

	seconds, err := parseField(fields[0], 0, 59)
	if err != nil {
		return nil, fmt.Errorf("second: %w", err)
	}
	minutes, err := parseField(fields[1], 0, 59)
	if err != nil {
		return nil, fmt.Errorf("minute: %w", err)
	}
	hours, err := parseField(fields[2], 0, 23)
	if err != nil {
		return nil, fmt.Errorf("hour: %w", err)
	}
	dom, err := parseField(fields[3], 1, 31)
	if err != nil {
		return nil, fmt.Errorf("day-of-month: %w", err)
	}
	months, err := parseField(fields[4], 1, 12)
	if err != nil {
		return nil, fmt.Errorf("month: %w", err)
	}
	dow, err := parseField(fields[5], 0, 7)
	if err != nil {
		return nil, fmt.Errorf("day-of-week: %w", err)
	}
	if _, ok := dow[7]; ok {
		dow[0] = struct{}{}
		delete(dow, 7)
	}

	return cronSchedule{seconds: seconds, minutes: minutes, hours: hours, dom: dom, months: months, dow: dow, location: location}, nil
}

func parseField(field string, min int, max int) (map[int]struct{}, error) {
	values := make(map[int]struct{})
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty part")
		}

		base := part
		step := 1
		if strings.Contains(part, "/") {
			parts := strings.Split(part, "/")
			if len(parts) != 2 {
				return nil, fmt.Errorf("invalid step %q", part)
			}
			base = parts[0]
			parsedStep, err := strconv.Atoi(parts[1])
			if err != nil || parsedStep <= 0 {
				return nil, fmt.Errorf("invalid step %q", parts[1])
			}
			step = parsedStep
		}

		start, end, err := parseRange(base, min, max)
		if err != nil {
			return nil, err
		}
		for i := start; i <= end; i += step {
			values[i] = struct{}{}
		}
	}
	return values, nil
}

func parseRange(base string, min int, max int) (int, int, error) {
	if base == "*" || base == "" {
		return min, max, nil
	}
	if strings.Contains(base, "-") {
		parts := strings.Split(base, "-")
		if len(parts) != 2 {
			return 0, 0, fmt.Errorf("invalid range %q", base)
		}
		start, err := strconv.Atoi(parts[0])
		if err != nil {
			return 0, 0, fmt.Errorf("invalid range start %q", parts[0])
		}
		end, err := strconv.Atoi(parts[1])
		if err != nil {
			return 0, 0, fmt.Errorf("invalid range end %q", parts[1])
		}
		if start > end || start < min || end > max {
			return 0, 0, fmt.Errorf("range %q out of bounds %d-%d", base, min, max)
		}
		return start, end, nil
	}

	value, err := strconv.Atoi(base)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid value %q", base)
	}
	if value < min || value > max {
		return 0, 0, fmt.Errorf("value %d out of bounds %d-%d", value, min, max)
	}
	return value, value, nil
}
