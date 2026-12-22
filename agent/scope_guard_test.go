package agent

import (
	"context"
	"encoding/json"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/scope"
	"github.com/Autumn-27/norma/llm"
)

// oneCommandProvider asks for a single Bash command, then finishes. result holds
// what the agent was told about it.
type oneCommandProvider struct {
	command string
	calls   int
	result  string
}

func (p *oneCommandProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	if p.calls == 1 {
		input, _ := json.Marshal(map[string]string{"command": p.command})
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "cmd", Name: "Bash", Input: input}}}, "tool_use", llm.Usage{}, nil
	}
	if p.calls == 2 {
		raw, _ := json.Marshal(req.Messages)
		p.result = string(raw)
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
}

func (p *oneCommandProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	panic("non-streaming only")
}

// Every agent that can run commands for a task is held to the task's rules. The
// planner and the main agent have Bash too, and used to run it with no guard.
func TestTaskAgentsEnforceScope(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("scope guard", "goal", db.TaskCreateOptions{
		InterceptRules: []db.TaskInterceptRuleInput{{Enabled: true, Action: "allow", Kind: "fuzzy_domain", Pattern: "corp.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	store := d.Exploration(task.ExplorationID)
	gate := scope.New(d.Assets(), nil)
	defer gate.Close()
	atomic := func() bool { return true }
	noop := func(db.Activity) {}

	oldAugment, oldResolve := ToolAugment, ToolResolve
	ToolAugment, ToolResolve = nil, nil
	defer func() { ToolAugment, ToolResolve = oldAugment, oldResolve }()

	agents := map[string]func(ctx context.Context, p llm.Provider, dir string, g *guard.Guard) error{
		"worker": func(ctx context.Context, p llm.Provider, dir string, g *guard.Guard) error {
			w := NewWorker(p, "test", dir, nil, 100000, 4)
			w.SetNonStreaming(atomic)
			_, _, err := w.Execute(ctx, "w", task.ID, d.Assets(), store, &db.Node{ID: 1, Payload: []byte(`{}`)}, g.Hooks(), noop, nil, nil)
			return err
		},
		"planner": func(ctx context.Context, p llm.Provider, dir string, g *guard.Guard) error {
			pl := NewPlanner(p, "test", dir, nil, 100000, 4)
			pl.SetNonStreaming(atomic)
			pl.SetGuard(g)
			_, _, err := pl.Plan(ctx, task.ID, d.Assets(), store, "goal", nil, noop)
			return err
		},
		"mainagent": func(ctx context.Context, p llm.Provider, dir string, g *guard.Guard) error {
			m := NewMainAgent(p, "test", dir, nil, 100000, 4)
			m.SetNonStreaming(atomic)
			m.SetGuard(g)
			_, err := m.Chat(ctx, task.ID, 0, d.Assets(), store, "goal", "hi", noop, func() {}, func() {}, func([]string) {}, func([]string) {})
			return err
		},
		"chat": func(ctx context.Context, p llm.Provider, dir string, g *guard.Guard) error {
			c := NewChatAgent(p, "test", dir, nil, 100000)
			c.SetNonStreaming(atomic)
			c.SetGuard(g)
			_, err := c.Chat(scope.WithTasks(ctx, task.ID), "retester", "conv-1", "hi", 4, time.Minute, false, noop)
			return err
		},
	}
	for name, run := range agents {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, "ran")
			// nmap need not exist: the marker shows whether the shell ran at all.
			p := &oneCommandProvider{command: "touch " + marker + "; nmap evil.test"}
			if err := run(t.Context(), p, dir, guard.New().WithScope(gate)); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Fatal("范围外命令被执行了")
			}
			if !strings.Contains(p.result, "平台管控") || !strings.Contains(p.result, "evil.test") {
				t.Fatalf("agent 未收到拦截原因：%s", p.result)
			}

			p = &oneCommandProvider{command: "touch " + marker}
			if err := run(t.Context(), p, dir, guard.New().WithScope(gate)); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(marker); err != nil {
				t.Fatalf("正常命令未执行：%s", p.result)
			}
		})
	}
}
