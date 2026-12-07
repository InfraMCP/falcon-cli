// Copyright (c) 2026 CrowdStrike, Inc.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package aidr

import (
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/testutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
)

func TestNewAIDRCmd_Wiring(t *testing.T) {
	cmd := NewAIDRCmd(&factory.Factory{})
	testutil.AssertHasSubcommands(t, testutil.SubcommandNames(cmd), []string{
		"agents", "installations", "os-users", "sessions", "executions", "detections",
		"tools", "tool-usage", "skills", "skill-usage", "models", "mcp-servers", "prompts",
	})
}

// The AIDR API reference lists 33 operations. Each one has exactly one verb.
// A "list" verb that also fetches detail reuses the entities call of its "get" verb.
func TestAllOperationsCovered(t *testing.T) {
	n := 0
	for _, g := range groups() {
		for _, v := range g.verbs {
			n++
			if v.call == nil {
				t.Errorf("%s %s has no call", g.use, v.use)
			}
		}
	}
	if n != 33 {
		t.Errorf("verbs cover %d operations, want 33", n)
	}
}

func TestVerbsAreReadOnly(t *testing.T) {
	for _, g := range groups() {
		for _, v := range g.verbs {
			if strings.Contains(v.use, "create") || strings.Contains(v.use, "delete") || strings.Contains(v.use, "update") {
				t.Errorf("%s %s looks like a write", g.use, v.use)
			}
		}
	}
}

func TestRequiredFlags(t *testing.T) {
	cmd := NewAIDRCmd(&factory.Factory{})
	get := testutil.FindSub(testutil.FindSub(cmd, "sessions"), "get")
	if get == nil {
		t.Fatal("sessions get not found")
	}
	get.SetArgs([]string{})
	if err := get.ValidateRequiredFlags(); err == nil {
		t.Error("sessions get without --ids should fail")
	}
}

func TestStringResources(t *testing.T) {
	ids, ok := stringResources([]byte(`{"resources":["a","b"]}`))
	if !ok || len(ids) != 2 {
		t.Errorf("ids = %v ok = %v", ids, ok)
	}
	if _, ok := stringResources([]byte(`{"resources":[{"x":1}]}`)); ok {
		t.Error("objects must not count as IDs")
	}
	if ids, ok := stringResources([]byte(`{"resources":[]}`)); !ok || len(ids) != 0 {
		t.Errorf("empty resources: ids = %v ok = %v", ids, ok)
	}
}

func TestDynamicTable_PreferredFirstAndNonScalarSkipped(t *testing.T) {
	items := []map[string]any{{"b": "2", "a": "1", "nested": map[string]any{"x": 1}, "count": float64(3)}}
	def := dynamicTable(items, []string{"count"}, false)
	if got := strings.Join(def.Headers, ","); got != "COUNT,A,B" {
		t.Errorf("headers = %s, want COUNT,A,B", got)
	}
	testutil.AssertRow(t, def.RowFunc(items[0]), []string{"3", "1", "2"})
}
