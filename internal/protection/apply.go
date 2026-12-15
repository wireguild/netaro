package protection

import (
	"context"
	"fmt"
	"time"

	"github.com/wireguild/netaro/internal/nscmd"
)

// Execute runs a command and returns its output or an error.
type Execute func(context.Context, string, ...string) (string, error)

// Apply validates both namespaces before changing either. The host is committed last.
func Apply(ctx context.Context, execute Execute, n Network, next, previous Plan, now int64) error {
	tables, err := next.Compile(n, now)
	if err != nil {
		return err
	}

	old, err := previous.Compile(n, now)
	if err != nil {
		return err
	}

	for _, t := range tables {
		if err := run(ctx, execute, t, true); err != nil {
			return err
		}
	}

	if err := run(ctx, execute, tables[1], false); err != nil {
		return err
	}

	if err := run(ctx, execute, tables[0], false); err != nil {
		if rollback := run(context.WithoutCancel(ctx), execute, old[1], false); rollback != nil {
			return fmt.Errorf("%w; restore clients: %w", err, rollback)
		}

		return err
	}

	return nil
}

// Remove deletes the protection tables from the host and VPN network namespaces as
// applicable.
func Remove(ctx context.Context, execute Execute, n Network) error {
	for _, t := range []Table{{Name: HostTable}, {Name: ClientTable, PID: n.PID}} {
		t.Script = fmt.Sprintf("add table inet %s\ndelete table inet %s\n", t.Name, t.Name)
		if err := run(ctx, execute, t, false); err != nil {
			return err
		}
	}

	return nil
}

// Boot applies just the host chain. No client namespace exists at this point.
func Boot(ctx context.Context, execute Execute, port int, plan Plan) error {
	tables, err := plan.Compile(Network{Interface: "awg0", Port: port, PID: 1}, time.Now().Unix())
	if err != nil {
		return err
	}

	return run(ctx, execute, tables[0], false)
}

func run(ctx context.Context, execute Execute, t Table, check bool) error {
	args := []string{"nft", "-f", "-"}
	if check {
		args = []string{"nft", "-c", "-f", "-"}
	}

	if t.PID > 0 {
		args = nscmd.Enter(t.PID, nscmd.Network, args...)
	}

	job, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	if _, err := execute(job, t.Script, args...); err != nil {
		return fmt.Errorf("%s: %w", t.Name, err)
	}

	return nil
}
