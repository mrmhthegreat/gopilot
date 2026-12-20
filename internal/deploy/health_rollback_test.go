package deploy

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// scriptedAgent answers selected actions and records every symlink target.
type scriptedAgent struct {
	health  func() string
	restart func() error
	targets []string
}

func (a *scriptedAgent) SendCommand(_ int64, action string, params map[string]any) (string, error) {
	switch action {
	case "file.symlink":
		a.targets = append(a.targets, params["target"].(string))
	case "health.check":
		return a.health(), nil
	case "systemd.restart":
		if a.restart != nil {
			return "ok", a.restart()
		}
	}
	return "ok", nil
}

func (a *scriptedAgent) last() string { return a.targets[len(a.targets)-1] }

const healthy = `{"ok":true,"status":200}`

func healthProject(t *testing.T) (*Service, *scriptedAgent, int64) {
	t.Helper()
	s, _ := testService(t)
	agent := &scriptedAgent{health: func() string { return healthy }}
	s.agent = agent
	s.healthAttempts, s.healthInterval = 3, time.Millisecond
	p, err := s.Create(CreateRequest{
		ServerID: 1, Name: "web", DeployMode: ModeDirectGo, Runtime: RuntimeGo,
		SourceType: SourceGit, SourceURL: "https://github.com/user/repo.git", Port: 8080,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, agent, p.ID
}

func mustDeploy(t *testing.T, s *Service, id int64) {
	t.Helper()
	if _, err := s.Deploy(id, "user:1", ""); err != nil {
		t.Fatalf("deploy: %v", err)
	}
}

// The agent reports an unhealthy app as ok=false in a SUCCESSFUL reply.
func TestUnhealthyReplyRollsBack(t *testing.T) {
	for name, reply := range map[string]string{
		"http 500": `{"ok":false,"status":500}`,
		"refused":  `{"ok":false,"error":"connection refused"}`,
	} {
		t.Run(name, func(t *testing.T) {
			s, agent, id := healthProject(t)
			mustDeploy(t, s, id)
			good := agent.last()
			agent.health = func() string { return reply }
			dep, err := s.Deploy(id, "user:1", "")
			if err == nil || dep.Status != "failed" {
				t.Fatalf("an unhealthy release was accepted (status %q, err %v)", dep.Status, err)
			}
			if agent.last() != good {
				t.Errorf("current -> %s, want the previous release %s", agent.last(), good)
			}
		})
	}
}

func TestSlowStartAndMissingHealthRouteAreHealthy(t *testing.T) {
	s, agent, id := healthProject(t)
	calls := 0
	agent.health = func() string {
		calls++
		if calls < 3 {
			return `{"ok":false,"error":"connection refused"}`
		}
		return healthy
	}
	mustDeploy(t, s, id)
	agent.health = func() string { return `{"ok":false,"status":404}` }
	mustDeploy(t, s, id)
}

func TestFailedRestartRollsBack(t *testing.T) {
	s, agent, id := healthProject(t)
	mustDeploy(t, s, id)
	good := agent.last()
	failed := false
	agent.restart = func() error {
		if !failed {
			failed = true
			return errors.New("unit failed")
		}
		return nil
	}
	_, err := s.Deploy(id, "user:1", "")
	if err == nil || !strings.Contains(err.Error(), "rolled back to") {
		t.Fatalf("err = %v, want a reported rollback", err)
	}
	if agent.last() != good {
		t.Errorf("current -> %s, want %s", agent.last(), good)
	}
}

// Rolling back twice must keep going back, not return to the newest release.
func TestRollbackTwiceGoesFurtherBack(t *testing.T) {
	s, agent, id := healthProject(t)
	var releases []string
	for i := 0; i < 3; i++ {
		mustDeploy(t, s, id)
		releases = append(releases, agent.last())
	}
	for _, want := range []string{releases[1], releases[0]} {
		if _, err := s.Rollback(id, "user:1"); err != nil {
			t.Fatal(err)
		}
		if agent.last() != want {
			t.Fatalf("rolled back to %s, want %s", agent.last(), want)
		}
	}
	if _, err := s.Rollback(id, "user:1"); err == nil {
		t.Error("there is nothing older to roll back to")
	}
}
