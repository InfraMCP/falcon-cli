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
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/go-openapi/runtime"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// args holds every flag value an AIDR read can use. A verb registers only the
// flags it needs.
type args struct {
	limit, offset, depth                int64
	timeRange, product, hostname        string
	aid, sensorID, sessionID, agentID   string
	name, nameFilter, toolName          string
	username, objectSid, contextProcess string
	id                                  string
	ids                                 []string
}

// call runs one SDK operation and stores the raw response body in *body.
// Raw bodies keep every field the API returns, even ones the SDK model lacks.
type call func(c *client.CrowdStrikeAPISpecification, a *args, body *[]byte) error

// verb is one `falcon aidr <group> <verb>` command.
type verb struct {
	use      string
	short    string
	flags    []string // flag names to register (see addFlag)
	required []string // flags that must be set
	call     call
	// entities, when set, turns this query verb into "query, then fetch detail":
	// the query returns IDs and entities fetches the records for those IDs.
	entities call
	cols     []string // preferred table columns
}

type group struct {
	use     string
	aliases []string
	short   string
	verbs   []verb
}

func (g group) build(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{Use: g.use, Aliases: g.aliases, Short: g.short}
	for _, v := range g.verbs {
		cmd.AddCommand(v.build(f, g.use))
	}
	return cmd
}

func (v verb) build(f *factory.Factory, groupName string) *cobra.Command {
	a := &args{}
	l := &listFlags{}
	cmd := &cobra.Command{
		Use:   v.use,
		Short: v.short,
		Example: templates.Examples(fmt.Sprintf("falcon aidr %s %s\n            falcon aidr %s %s --output json",
			groupName, v.use, groupName, v.use)),
		RunE: func(_ *cobra.Command, _ []string) error {
			c, err := f.FalconClient()
			if err != nil {
				return err
			}
			var body []byte
			if err := v.call(c, a, &body); err != nil {
				return err
			}
			// A query that returns plain IDs gets a second call for the detail.
			// A query that already returns objects is printed as it is.
			if ids, ok := stringResources(body); v.entities != nil && ok {
				if len(ids) == 0 {
					return printRaw(f, l, nil, v.cols)
				}
				a.ids = ids
				body = nil
				if err := v.entities(c, a, &body); err != nil {
					return err
				}
			}
			return printRaw(f, l, body, v.cols)
		},
	}
	for _, name := range v.flags {
		addFlag(cmd, a, name)
	}
	for _, name := range v.required {
		_ = cmd.MarkFlagRequired(name)
	}
	l.add(cmd)
	return cmd
}

// addFlag registers one named flag on cmd, bound to a.
func addFlag(cmd *cobra.Command, a *args, name string) {
	fl := cmd.Flags()
	switch name {
	case "limit":
		fl.Int64Var(&a.limit, "limit", 50, "Maximum number of results (1-500)")
	case "offset":
		fl.Int64Var(&a.offset, "offset", 0, "Starting offset for results")
	case "time-range":
		fl.StringVar(&a.timeRange, "time-range", "", "Look-back window, e.g. 24h or 7d (not FQL; max 90d, or 7d for LogScale-backed commands)")
	case "product":
		fl.StringVar(&a.product, "product", "", "AI product name, e.g. CLAUDE_CODE or CURSOR")
	case "hostname":
		fl.StringVar(&a.hostname, "hostname", "", "Hostname of the device running the agent")
	case "aid":
		fl.StringVar(&a.aid, "aid", "", "Sensor ID (aid) of the host")
	case "sensor-id":
		fl.StringVar(&a.sensorID, "sensor-id", "", "Sensor ID (32-hex aid)")
	case "session-id":
		fl.StringVar(&a.sessionID, "session-id", "", "Filter by AgenticSessionId")
	case "agent-id":
		fl.StringVar(&a.agentID, "agent-id", "", "Agent host sensor ID (32-hex aid), not the agent Id")
	case "name":
		fl.StringVar(&a.name, "name", "", "Exact name to match")
	case "name-filter":
		fl.StringVar(&a.nameFilter, "name-filter", "", "Name pattern (wildcards allowed)")
	case "tool-name":
		fl.StringVar(&a.toolName, "tool-name", "", "Tool name, e.g. Bash, Read, Write, Edit")
	case "username":
		fl.StringVar(&a.username, "username", "", "OS username")
	case "object-sid":
		fl.StringVar(&a.objectSid, "object-sid", "", "OS user ObjectSid (AD security identifier)")
	case "context-process-id":
		fl.StringVar(&a.contextProcess, "context-process-id", "", "Narrow to one process invocation (ContextProcessId)")
	case "id":
		fl.StringVar(&a.id, "id", "", "Session ID (or process vertex ID where the command says so)")
	case "ids":
		cmdutil.AddIDsFlag(cmd, &a.ids, false)
	case "depth":
		fl.Int64Var(&a.depth, "depth", 2, "Process tree depth (1-3)")
	}
}

func i64(v int64) *int64 {
	if v == 0 {
		return nil
	}
	return &v
}

func str(s string) *string { return cmdutil.StringPtr(s) }

func apiErr(err error, op string) error { return cmdutil.HandleAPIError(err, op) }

var queryFlags = []string{"limit", "offset", "time-range"}

func with(base []string, extra ...string) []string {
	return append(append([]string{}, base...), extra...)
}

// groups lists every AIDR command. Each AIDR API operation maps to one verb.
func groups() []group {
	return append(groupsPeople(), groupsActivity()...)
}

// capture stores the raw 200 body in *b and hands the SDK an empty object, so
// the SDK's typed decoder cannot fail when its model drifts from the live API
// (for example, the detections model declares a string field the API sends as
// an array). Error statuses still go through the SDK's own error types.
func capture(b *[]byte) func(*runtime.ClientOperation) {
	return cmdutil.RewriteBody(func(raw []byte) ([]byte, error) {
		*b = append((*b)[:0], raw...)
		return []byte("{}"), nil
	})
}
