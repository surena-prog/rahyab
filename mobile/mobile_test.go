package mobile

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

type cb struct {
	mu     sync.Mutex
	events []string
}

func (c *cb) OnEvent(s string)        { c.mu.Lock(); c.events = append(c.events, s); c.mu.Unlock() }
func (c *cb) OnState(state, d string) {}
func (c *cb) Log(string)              {}

func TestCoreBasics(t *testing.T) {
	core, err := NewCore(t.TempDir(), "test", "x | X | h2 | split:pos=2 | test", nil, &cb{})
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Runnable []struct{ ID string } `json:"runnable"`
	}
	if err := json.Unmarshal([]byte(core.Strategies()), &st); err != nil || len(st.Runnable) < 10 {
		t.Fatal(err, len(st.Runnable))
	}
	found := false
	for _, s := range st.Runnable {
		found = found || s.ID == "custom-x"
	}
	if !found {
		t.Fatal("custom strategy missing")
	}
	if !strings.Contains(core.Status(), `"stopped"`) || core.Account() != "{}" {
		t.Fatal(core.Status(), core.Account())
	}
	if _, err := core.Addresses("masque"); err == nil {
		t.Fatal("addresses without account must fail")
	}
}
