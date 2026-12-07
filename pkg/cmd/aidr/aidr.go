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

// Package aidr implements `falcon aidr`: read-only views of AI Detection and
// Response (AIDR) data, which CrowdStrike also calls Guardian. The data covers
// AI coding agents (Claude Code, Cursor and others) seen on your hosts.
package aidr

import (
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewAIDRCmd represents the aidr command group (AI Detection and Response).
func NewAIDRCmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "aidr",
		Aliases: []string{"guardian"},
		Short:   "AI Detection and Response (AIDR, formerly Guardian)",
		Long: templates.LongDesc(`Query CrowdStrike Falcon AIDR.

            AIDR shows the AI coding agents on your hosts: the agents, their
            sessions, the tools, skills, models and MCP servers they use, and
            the detections raised on them.

            All AIDR commands are read-only. They need the "Aidr Events: Read"
            API scope.

            Note: --time-range is not FQL. It is a look-back window such as 24h
            or 7d. Most commands allow up to 90d. The LogScale-backed commands
            (executions, prompts, tool-usage, skill-usage) allow up to 7d and
            default to 2h.`),
		Example: templates.Examples(`
            # Agents seen in the last 7 days
            falcon aidr agents list --time-range 7d

            # Agent counts by product
            falcon aidr agents aggregate

            # Sessions, then the detail of one session
            falcon aidr sessions list --limit 5
            falcon aidr sessions get --ids <session-id>

            # What did one session do?
            falcon aidr sessions process-tree --id <session-id>
            falcon aidr sessions network-events --id <session-id>

            # Detections raised on AI agents
            falcon aidr detections list --time-range 30d
        `),
	}

	for _, g := range groups() {
		cmd.AddCommand(g.build(f))
	}
	return cmd
}
