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
	"github.com/crowdstrike/gofalcon/falcon/client/aidr_events"
)

// groupsActivity covers tools, skills, models, MCP servers, prompts and their usage logs.
//
//nolint:dupl // one table row per API operation; the rows look alike by design
func groupsActivity() []group {
	return []group{
		{use: "tools", short: "Tools used by AI agents", verbs: []verb{
			{use: "list", short: "List tools (query, then fetch detail)", flags: with(queryFlags, "sensor-id"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewQueryToolsV1Params()
					p.Limit, p.Offset, p.TimeRange, p.SensorID = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.sensorID)
					_, err := c.AidrEvents.QueryToolsV1(p, capture(b))
					return apiErr(err, "QueryToolsV1")
				},
				entities: entitiesTools},
			{use: "get", short: "Get tools by ID", flags: []string{"ids"}, required: idsReq, call: entitiesTools},
			{use: "aggregate", short: "Count tool use by name", flags: with(queryFlags, "sensor-id"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewAggregateToolsV1Params()
					p.Limit, p.Offset, p.TimeRange, p.SensorID = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.sensorID)
					_, err := c.AidrEvents.AggregateToolsV1(p, capture(b))
					return apiErr(err, "AggregateToolsV1")
				},
				cols: []string{"Name", "count"}},
		}},
		{use: "tool-usage", short: "Tool invocations (LogScale, max 7d)", verbs: []verb{
			{use: "list", short: "List tool invocations (default window 2h)", flags: with(queryFlags, "tool-name", "session-id", "aid"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewQueryToolUsageV1Params()
					p.Limit, p.Offset, p.TimeRange, p.ToolName, p.SessionID, p.Aid = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.toolName), str(a.sessionID), str(a.aid)
					_, err := c.AidrEvents.QueryToolUsageV1(p, capture(b))
					return apiErr(err, "QueryToolUsageV1")
				}},
			{use: "aggregate", short: "Count tool invocations by name", flags: with(queryFlags, "session-id", "aid"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewAggregateToolUsageV1Params()
					p.Limit, p.Offset, p.TimeRange, p.SessionID, p.Aid = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.sessionID), str(a.aid)
					_, err := c.AidrEvents.AggregateToolUsageV1(p, capture(b))
					return apiErr(err, "AggregateToolUsageV1")
				}},
		}},
		{use: "skills", short: "Skills used by AI agents", verbs: []verb{
			{use: "list", short: "List skills (query, then fetch detail)", flags: with(queryFlags, "name-filter"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewQuerySkillsV1Params()
					p.Limit, p.Offset, p.TimeRange, p.NameFilter = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.nameFilter)
					_, err := c.AidrEvents.QuerySkillsV1(p, capture(b))
					return apiErr(err, "QuerySkillsV1")
				},
				entities: entitiesSkills},
			{use: "get", short: "Get skills by ID", flags: []string{"ids"}, required: idsReq, call: entitiesSkills},
			{use: "aggregate", short: "Count skills by name", flags: with(queryFlags, "name-filter"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewAggregateSkillsV1Params()
					p.Limit, p.Offset, p.TimeRange, p.NameFilter = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.nameFilter)
					_, err := c.AidrEvents.AggregateSkillsV1(p, capture(b))
					return apiErr(err, "AggregateSkillsV1")
				},
				cols: []string{"SkillName", "count"}},
		}},
		{use: "skill-usage", short: "Skill invocations (LogScale, max 7d)", verbs: []verb{
			{use: "list", short: "List skill invocations (default window 2h)", flags: with(queryFlags, "name", "session-id", "aid"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewQuerySkillUsageV1Params()
					p.Limit, p.Offset, p.TimeRange, p.Name, p.SessionID, p.Aid = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.name), str(a.sessionID), str(a.aid)
					_, err := c.AidrEvents.QuerySkillUsageV1(p, capture(b))
					return apiErr(err, "QuerySkillUsageV1")
				}},
			{use: "aggregate", short: "Count skill invocations by name", flags: with(queryFlags, "session-id", "aid"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewAggregateSkillUsageV1Params()
					p.Limit, p.Offset, p.TimeRange, p.SessionID, p.Aid = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.sessionID), str(a.aid)
					_, err := c.AidrEvents.AggregateSkillUsageV1(p, capture(b))
					return apiErr(err, "AggregateSkillUsageV1")
				},
				cols: []string{"AgenticSkill", "count"}},
		}},
		{use: "models", short: "AI models used by agents", verbs: []verb{
			{use: "list", short: "List model names (query, then fetch detail)", flags: queryFlags,
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewQueryModelNamesV1Params()
					p.Limit, p.Offset, p.TimeRange = i64(a.limit), i64(a.offset), str(a.timeRange)
					_, err := c.AidrEvents.QueryModelNamesV1(p, capture(b))
					return apiErr(err, "QueryModelNamesV1")
				},
				entities: entitiesModels},
			{use: "get", short: "Get model names by ID", flags: []string{"ids"}, required: idsReq, call: entitiesModels},
		}},
		{use: "mcp-servers", aliases: []string{"mcp"}, short: "MCP servers used by agents", verbs: []verb{
			{use: "list", short: "List MCP server names", flags: queryFlags,
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewQueryMcpServerNamesV1Params()
					p.Limit, p.Offset, p.TimeRange = i64(a.limit), i64(a.offset), str(a.timeRange)
					_, err := c.AidrEvents.QueryMcpServerNamesV1(p, capture(b))
					return apiErr(err, "QueryMcpServerNamesV1")
				}},
		}},
		{use: "prompts", short: "Prompts sent to AI agents (LogScale, max 7d)", verbs: []verb{
			{use: "list", short: "List prompts (default window 2h)", flags: with(queryFlags, "session-id", "aid"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewQueryPromptsV1Params()
					p.Limit, p.Offset, p.TimeRange, p.SessionID, p.Aid = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.sessionID), str(a.aid)
					_, err := c.AidrEvents.QueryPromptsV1(p, capture(b))
					return apiErr(err, "QueryPromptsV1")
				}},
		}},
	}
}

func entitiesTools(c *cl, a *args, b *[]byte) error {
	p := aidr_events.NewEntitiesToolsV1Params()
	p.Ids = a.ids
	_, err := c.AidrEvents.EntitiesToolsV1(p, capture(b))
	return apiErr(err, "EntitiesToolsV1")
}

func entitiesSkills(c *cl, a *args, b *[]byte) error {
	p := aidr_events.NewEntitiesSkillsV1Params()
	p.Ids = a.ids
	_, err := c.AidrEvents.EntitiesSkillsV1(p, capture(b))
	return apiErr(err, "EntitiesSkillsV1")
}

func entitiesModels(c *cl, a *args, b *[]byte) error {
	p := aidr_events.NewEntitiesModelNamesV1Params()
	p.Ids = a.ids
	_, err := c.AidrEvents.EntitiesModelNamesV1(p, capture(b))
	return apiErr(err, "EntitiesModelNamesV1")
}
