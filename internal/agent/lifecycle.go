package agent

import (
	"errors"
	"reflect"
	"syscall"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

var errBusyPort = errors.New("port occupied")

const launchStabilityPeriod = 5 * time.Minute

type lifecycle struct {
	Good         domain.Resource
	Image        string
	AttemptImage string
	Generation   int
	Attempts     int
	Reason       string
	Last         int64
	Next         int64
	Locked       bool
	Fallback     bool
}

func (n *Agent) life(id uuid.UUID) (lifecycle, error) {
	var l lifecycle

	err := n.LoadLifecycle(id, &l)

	return l, err
}

// An image change is independent of the configuration generation. Remember
// failed attempts so reverting the image also clears its retry lock.
func (l *lifecycle) selectImage(image string) bool {
	if !imageID.MatchString(image) {
		return false
	}

	previous := l.AttemptImage
	if previous == "" {
		previous = l.Image
	}

	l.AttemptImage = image
	if previous == "" || previous == image {
		return false
	}

	*l = lifecycle{Good: l.Good, Image: previous, Generation: l.Generation, AttemptImage: image}

	return true
}

func (n *Agent) launchState(v domain.Resource, now time.Time) (lifecycle, *launchTimer, error) {
	l, e := n.life(v.ID)
	if e != nil {
		return l, nil, e
	}

	if (!l.Fallback || !awgSwitch(l.Good, v)) && l.selectImage(resourceImage(v)) {
		delete(n.timers, v.ID)
	}

	if l.Generation != v.Generation {
		l = lifecycle{Good: l.Good, Image: l.Image, AttemptImage: l.AttemptImage, Generation: v.Generation}
	}

	if n.timers == nil {
		n.timers = map[uuid.UUID]*launchTimer{}
	}

	timer := n.timers[v.ID]
	if timer == nil || timer.generation != v.Generation {
		timer = &launchTimer{generation: v.Generation}

		if l.Next != 0 {
			remaining := min(max(l.Next-now.Unix(), int64(0)), l.Next-l.Last)
			timer.next = now.Add(time.Duration(remaining) * time.Second)
		}

		n.timers[v.ID] = timer
	}

	return l, timer, nil
}

func (l lifecycle) waiting(timer *launchTimer, now time.Time) bool {
	return l.Locked || now.Before(timer.next)
}

func (l lifecycle) portEdit(v domain.Resource, image string) bool {
	old := l.Good

	return v.LocalPort == 0 && old.ID == v.ID && old.Generation < v.Generation && old.Kind == v.Kind &&
		old.Address == v.Address && old.Endpoint == v.Endpoint && old.Port != v.Port &&
		l.Image == image && !old.Disabled
}

func (l lifecycle) replaceImage(v domain.Resource, image string) bool {
	return l.Good.ID == v.ID && l.Good.Kind == v.Kind && imageID.MatchString(l.Image) && imageID.MatchString(image) && l.Image != image
}

func (n *Agent) saveLaunch(id uuid.UUID, l lifecycle) error {
	err := n.SaveLifecycle(id, l)
	if err != nil {
		// Rebuild the retry timer from the last committed state.
		delete(n.timers, id)
	}

	return err
}

func (n *Agent) start(host engine, v domain.Resource, index map[uuid.UUID]domain.Resource, now time.Time) (domain.Status, error) {
	l, timer, e := n.launchState(v, now)
	if e != nil {
		return domain.Status{}, e
	}

	image := resourceImage(v)
	st := domain.Status{LastAttempt: l.Last, Problem: l.Reason}

	if v.Idle(index) {
		timer.stable = time.Time{}

		if _, err := host.ensure(v, index); err != nil {
			st.Problem = "stop failed"
			return st, nil
		}

		return domain.Status{}, nil
	}

	if l.waiting(timer, now) {
		return st, nil
	}

	if l.Fallback && awgSwitch(l.Good, v) {
		return n.restoreAWG(host, v, index, &l, timer, now)
	}

	fallback := l.Fallback
	if fallback {
		if l.Image != image {
			return st, nil
		}

		v = l.Good
	}

	old := l.Good
	edit := l.portEdit(v, image)

	var (
		live domain.Status
		err  error
	)

	preserved := false

	if edit || l.replaceImage(v, image) {
		preserved, err = prepareReplacement(host, v, old)
	}

	if err == nil {
		live, err = host.ensure(v, index)
	}

	if err == nil {
		if l.noteLaunch(timer, v, image, now) {
			if e = n.saveLaunch(v.ID, l); e != nil {
				return domain.Status{}, e
			}
		}

		if fallback {
			live.Problem = l.Reason
			live.Applied = v.Generation
		}

		live.ActualPort = v.Port
		live.LastAttempt = l.Last

		return live, nil
	}

	// The master sends the one-time profile only after the first snapshot report.
	// Waiting for it must not exhaust the engine retry budget.
	if errors.Is(err, errAwaitingExitProfile) {
		return domain.Status{Problem: "waiting for exit profile"}, nil
	}

	if awgSwitch(old, v) {
		// Commit the decision before cleanup. A restart or lost report must
		// never launch the failed candidate again for this generation.
		l.Fallback = true
		l.Last = now.Unix()

		if e = n.saveLaunch(v.ID, l); e != nil {
			return domain.Status{}, e
		}

		return n.restoreAWG(host, v, index, &l, timer, now)
	}

	l.recordFailure(timer, now, err)
	// Roll back only a port-only edit within the same engine build.
	if edit && !errors.Is(err, syscall.ENOMEM) {
		if preserved || host.remove(v) == nil {
			if restored, restoreErr := host.ensure(old, index); restoreErr == nil {
				l.Fallback = true
				l.Locked = false
				l.Next = 0
				timer.next = time.Time{}
				l.Attempts = 0
				timer.stable = now

				l.Reason = "previous configuration restored"
				if errors.Is(err, errBusyPort) {
					l.Reason = "port occupied, previous configuration retained"
				}

				st = restored
				st.Applied = old.Generation
				st.ActualPort = old.Port
			}
		}
	}

	st.Problem = l.Reason
	st.LastAttempt = l.Last

	return st, n.saveLaunch(v.ID, l)
}

func (l *lifecycle) recordFailure(timer *launchTimer, now time.Time, err error) {
	l.Last = now.Unix()
	timer.stable = time.Time{}
	l.Attempts++
	l.Reason = "engine unavailable"

	delays := []int64{5, 15, 60}
	switch {
	case errors.Is(err, syscall.ENOMEM) || errors.Is(err, domain.ErrInvalid):
		l.Locked = true
		l.Reason = "invalid configuration or insufficient memory"
	case errors.Is(err, errBusyPort):
		l.Locked = true
		l.Reason = errBusyPort.Error()
	case l.Attempts > len(delays):
		l.Locked = true
		l.Reason = "retries exhausted"
	default:
		timer.next = now.Add(time.Duration(delays[l.Attempts-1]) * time.Second)
		l.Next = timer.next.Unix()
	}
}

func (t *launchTimer) noteSuccess(l *lifecycle, now time.Time) {
	if t.stable.IsZero() {
		t.stable = now
	} else if now.Sub(t.stable) >= launchStabilityPeriod {
		l.Attempts = 0
	}
}

func prepareReplacement(host engine, v, old domain.Resource) (bool, error) {
	if err := host.preflight(v, old); err != nil {
		return true, err
	}

	return false, host.remove(old)
}

type launchTimer struct {
	generation int
	next       time.Time
	stable     time.Time
}

// Only undo an explicit engine-only change from a known working generation.
func awgSwitch(old, v domain.Resource) bool {
	if v.Disabled || v.AWGSwitch != v.Generation || !v.SupportsKernelAWG() || old.Generation < 1 || old.Generation+1 != v.Generation || old.KernelAWG == v.KernelAWG {
		return false
	}

	old.Generation, old.KernelAWG, old.AWGSwitch, old.AWGRolledBack = v.Generation, v.KernelAWG, v.AWGSwitch, v.AWGRolledBack

	return reflect.DeepEqual(old, v)
}

func (n *Agent) restoreAWG(host engine, v domain.Resource, index map[uuid.UUID]domain.Resource, l *lifecycle, timer *launchTimer, now time.Time) (domain.Status, error) {
	old := l.Good

	ready, err := n.GenerationReady(old.ID, old.Generation)
	if err != nil {
		return domain.Status{}, err
	}

	if !ready {
		if err = host.remove(v); err == nil {
			// AWG control commands select their backend from the local inventory.
			if e := n.StageListener(old); e != nil {
				return domain.Status{}, e
			}
		}
	}

	var st domain.Status
	if err == nil {
		st, err = host.ensure(old, index)
	}

	if err != nil {
		l.recordFailure(timer, now, err)
		l.Reason = domain.AWGRestoreFailed

		return domain.Status{Problem: l.Reason, LastAttempt: l.Last}, n.saveLaunch(v.ID, *l)
	}

	// A restored engine earns back its retry budget just like an ordinary
	// launch. Keep the failed candidate blocked for this generation.
	if l.Attempts > 0 && l.noteLaunch(timer, old, l.Image, now) {
		l.Reason = domain.AWGRollback
		if err := n.saveLaunch(v.ID, *l); err != nil {
			return domain.Status{}, err
		}
	}

	st.Problem = domain.AWGRollback
	st.Applied = old.Generation
	st.ActualPort = old.Port
	st.LastAttempt = l.Last

	return st, nil
}

func (l *lifecycle) noteLaunch(timer *launchTimer, v domain.Resource, image string, now time.Time) bool {
	if l.Good.Generation != v.Generation || timer.stable.IsZero() || l.Attempts > 0 && now.Sub(timer.stable) >= launchStabilityPeriod {
		timer.noteSuccess(l, now)

		l.Good = v

		l.Image = image
		if !l.Fallback {
			l.Reason = ""
		} else if l.Next != 0 {
			l.Reason = "previous configuration restored"
		}

		l.Next = 0
		timer.next = time.Time{}

		return true
	}

	return false
}
