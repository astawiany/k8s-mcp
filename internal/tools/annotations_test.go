package tools_test

import (
	"context"
	"testing"

	"github.com/astawiany/k8s-mcp/internal/kube"
	"github.com/astawiany/k8s-mcp/internal/server/servertest"
	"github.com/astawiany/k8s-mcp/internal/tools"
)

// Clients use these hints to decide what to approve automatically, so every
// tool must state them; only the two tools that never call a cluster are
// closed-world.
func TestEveryToolIsTitledAndAnnotatedReadOnly(t *testing.T) {
	cs := servertest.NewTestSession(t, kube.SingleFakeFactory(kube.NewFakeClient()), tools.RegisterAll)
	lt, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	local := map[string]bool{"list_contexts": true, "draft_issue": true}
	titles := map[string]string{}
	for _, tl := range lt.Tools {
		a := tl.Annotations
		if a == nil {
			t.Errorf("%s: no annotations", tl.Name)
			continue
		}
		if !a.ReadOnlyHint || !a.IdempotentHint || a.DestructiveHint == nil || *a.DestructiveHint {
			t.Errorf("%s: annotations %+v, want read-only, idempotent, not destructive", tl.Name, a)
		}
		if a.OpenWorldHint == nil || *a.OpenWorldHint == local[tl.Name] {
			t.Errorf("%s: openWorldHint wrong, want %v", tl.Name, !local[tl.Name])
		}
		if tl.Title == "" || a.Title != tl.Title {
			t.Errorf("%s: title %q, annotation title %q", tl.Name, tl.Title, a.Title)
		}
		if other, dup := titles[tl.Title]; dup {
			t.Errorf("%s and %s share the title %q", tl.Name, other, tl.Title)
		}
		titles[tl.Title] = tl.Name
	}
	if len(lt.Tools) != 11 {
		t.Errorf("got %d tools, want 11", len(lt.Tools))
	}
}
