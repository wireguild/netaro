package webfront

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/dockerapi"
)

func webAncestors(matches []webProcess) map[int]bool {
	ancestors := map[int]bool{}

	for _, row := range matches {
		pid := row.pid
		for i := 0; pid > 1 && i < 24; i++ {
			ancestors[pid] = true
			parent := 0

			for line := range strings.SplitSeq(datafile.ReadTrimmed(fmt.Sprintf("/proc/%d/status", pid)), "\n") {
				if value, ok := strings.CutPrefix(line, "PPid:"); ok {
					parent, _ = strconv.Atoi(strings.TrimSpace(value))
					break
				}
			}

			pid = parent
		}
	}

	return ancestors
}

func webMountDir(container data.Object, dir string) string {
	hostDir := ""
	size := 0

	for _, m := range data.Rows(container["Mounts"]) {
		dst := data.String(m["Destination"])

		src := data.String(m["Source"])
		if m["RW"] == true && len(dst) > size && ValidWebPath(src) && (dir == dst || strings.HasPrefix(dir, dst+"/")) {
			hostDir = src + strings.TrimPrefix(dir, dst)
			size = len(dst)
		}
	}

	return hostDir
}

func (p Manager) detectWebContainer(ctx context.Context, w *webFront, matches []webProcess) data.Object {
	var (
		container data.Object
		list      []data.Object
	)

	ancestors := webAncestors(matches)

	if err := dockerapi.Do(ctx, p.DockerSocket, http.MethodGet, "/containers/json", nil, &list); err == nil {
		for _, row := range list {
			privatePort := 0

			for _, port := range data.Rows(row["Ports"]) {
				if port["Type"] == "tcp" && int(data.Number(port["PublicPort"])) == int(data.Number(p.ACMEPort)) {
					privatePort = int(data.Number(port["PrivatePort"]))
					break
				}
			}

			if privatePort == 0 && len(ancestors) == 0 {
				continue
			}

			id := data.String(row["Id"])
			if id == "" || dockerapi.Do(ctx, p.DockerSocket, http.MethodGet, "/containers/"+id+"/json", nil, &container) != nil {
				continue
			}

			pid := int(data.Number(data.Map(container["State"])["Pid"]))
			if pid < 1 || privatePort == 0 && !ancestors[pid] {
				continue
			}

			w.pid, w.container, w.kind = pid, strings.TrimPrefix(data.String(container["Name"]), "/"), kindOther
			if privatePort != 0 {
				w.port = strconv.Itoa(privatePort)
			}

			break
		}
	}

	return container
}
