package system

import (
	"strings"
	"testing"
)

// What macOS's route(8) prints (it exits 0 either way).
func TestRouteFailure(t *testing.T) {
	for out, want := range map[string]string{
		"add net 10.50.0.0: gateway utun8\n": "",
		"route: writing to routing socket: File exists\nadd net 10.50.0.0: gateway utun8: File exists\n": "File exists",
		"route: writing to routing socket: not in table\ndelete net 10.50.0.0: not in table\n":           "not in table",
		"route: writing to routing socket: Network is unreachable\n":                                     "Network is unreachable",
	} {
		if got := RouteFailure(out); got != want {
			t.Errorf("RouteFailure(%q) = %q, want %q", strings.SplitN(out, "\n", 2)[0], got, want)
		}
	}
}

type printingRunner struct{ out string }

func (p printingRunner) Run(string, ...string) (string, error)              { return p.out, nil }
func (p printingRunner) RunInput(string, string, ...string) (string, error) { return p.out, nil }

// A refused add is an error even though route(8) exited 0, and a network that's taken is
// reported as such (the engine then routes around it).
func TestAddRouteSeesRefusal(t *testing.T) {
	taken := printingRunner{"route: writing to routing socket: File exists\nadd net 10.50.0.0: gateway utun8: File exists\n"}
	r := Route{Prefix: mustPrefix("10.50.0.0/16"), Interface: "utun8"}
	if err := AddRoute(taken, r); err != ErrRouteExists {
		t.Errorf("AddRoute on a taken network = %v, want ErrRouteExists", err)
	}
	if err := AddRoute(printingRunner{"add net 10.50.0.0: gateway utun8\n"}, r); err != nil {
		t.Errorf("AddRoute that worked = %v", err)
	}
	gone := printingRunner{"route: writing to routing socket: not in table\ndelete net 10.50.0.0: not in table\n"}
	if err := DeleteRoute(gone, r); err != nil {
		t.Errorf("DeleteRoute of a route that's gone = %v, want nil", err)
	}
}
