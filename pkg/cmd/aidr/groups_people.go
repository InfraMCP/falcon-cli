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
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/aidr_events"
)

type cl = client.CrowdStrikeAPISpecification

var idsReq = []string{"ids"}

// groupsPeople covers agents, installations, OS users, sessions, executions and detections.
//
//nolint:dupl // one table row per API operation; the rows look alike by design
func groupsPeople() []group {
	return []group{
		{use: "agents", short: "AI agents seen on your hosts", verbs: []verb{
			{use: "list", short: "List AI agents (query, then fetch detail)",
				flags: with(queryFlags, "product", "hostname"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewQueryAgentsV1Params()
					p.Limit, p.Offset, p.TimeRange, p.Product, p.Hostname = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.product), str(a.hostname)
					_, err := c.AidrEvents.QueryAgentsV1(p, capture(b))
					return apiErr(err, "QueryAgentsV1")
				},
				entities: entitiesAgents,
				cols:     []string{"Hostname", "AgentProductName", "LastSeen", "SensorId"}},
			{use: "get", short: "Get agents by ID", flags: []string{"ids"}, required: idsReq, call: entitiesAgents},
			{use: "aggregate", short: "Count agents by product", flags: queryFlags,
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewAggregateAgentsV1Params()
					p.Limit, p.Offset, p.TimeRange = i64(a.limit), i64(a.offset), str(a.timeRange)
					_, err := c.AidrEvents.AggregateAgentsV1(p, capture(b))
					return apiErr(err, "AggregateAgentsV1")
				},
				cols: []string{"AgentProductName", "count"}},
		}},
		{use: "installations", aliases: []string{"installs"}, short: "AI agent installations", verbs: []verb{
			{use: "list", short: "List agent installations (query, then fetch detail)",
				flags: with(queryFlags, "product", "hostname", "sensor-id"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewQueryAgentInstallationsV1Params()
					p.Limit, p.Offset, p.TimeRange, p.Product, p.Hostname, p.SensorID = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.product), str(a.hostname), str(a.sensorID)
					_, err := c.AidrEvents.QueryAgentInstallationsV1(p, capture(b))
					return apiErr(err, "QueryAgentInstallationsV1")
				},
				entities: entitiesInstallations},
			{use: "get", short: "Get installations by ID", flags: []string{"ids"}, required: idsReq, call: entitiesInstallations},
		}},
		{use: "os-users", short: "OS users who run AI agents", verbs: []verb{
			{use: "list", short: "List OS users of AI agents",
				flags: with(queryFlags, "aid", "username", "object-sid"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewQueryAgentOSUsersV1Params()
					p.Limit, p.Offset, p.TimeRange, p.Aid, p.Username, p.ObjectSid = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.aid), str(a.username), str(a.objectSid)
					_, err := c.AidrEvents.QueryAgentOSUsersV1(p, capture(b))
					return apiErr(err, "QueryAgentOSUsersV1")
				}},
			{use: "get", short: "Get one OS user (needs --aid and --username)", flags: []string{"aid", "username"}, required: []string{"aid", "username"},
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewEntitiesAgentOSUsersV1Params()
					p.Aid, p.Username = a.aid, a.username
					_, err := c.AidrEvents.EntitiesAgentOSUsersV1(p, capture(b))
					return apiErr(err, "EntitiesAgentOSUsersV1")
				}},
		}},
		{use: "sessions", short: "AI agent sessions and what they did", verbs: []verb{
			{use: "list", short: "List agent sessions (query, then fetch detail)",
				flags: with(queryFlags, "product"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewQueryAgentSessionsV1Params()
					p.Limit, p.Offset, p.TimeRange, p.Product = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.product)
					_, err := c.AidrEvents.QueryAgentSessionsV1(p, capture(b))
					return apiErr(err, "QueryAgentSessionsV1")
				},
				entities: entitiesSessions},
			{use: "get", short: "Get sessions by ID", flags: []string{"ids"}, required: idsReq, call: entitiesSessions},
			{use: "aggregate", short: "Count sessions by product", flags: with(queryFlags, "product"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewAggregateAgentSessionsV1Params()
					p.Limit, p.Offset, p.TimeRange, p.Product = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.product)
					_, err := c.AidrEvents.AggregateAgentSessionsV1(p, capture(b))
					return apiErr(err, "AggregateAgentSessionsV1")
				},
				cols: []string{"ProductName", "count"}},
			{use: "activity", short: "Activity graph of sessions", flags: []string{"ids"}, required: idsReq,
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewEntitiesSessionActivityV1Params()
					p.Ids = a.ids
					_, err := c.AidrEvents.EntitiesSessionActivityV1(p, capture(b))
					return apiErr(err, "EntitiesSessionActivityV1")
				}},
			{use: "process-tree", short: "Process tree spawned by one session", flags: []string{"id", "depth"}, required: []string{"id"},
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewEntitiesProcessTreeV1Params()
					p.ID, p.Depth = a.id, i64(a.depth)
					_, err := c.AidrEvents.EntitiesProcessTreeV1(p, capture(b))
					return apiErr(err, "EntitiesProcessTreeV1")
				}},
			{use: "file-events", short: "File writes made by one session", flags: []string{"id"}, required: []string{"id"},
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewEntitiesFileEventsV1Params()
					p.ID = a.id
					_, err := c.AidrEvents.EntitiesFileEventsV1(p, capture(b))
					return apiErr(err, "EntitiesFileEventsV1")
				}},
			{use: "network-events", short: "Outbound connections made by one session", flags: []string{"id"}, required: []string{"id"},
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewEntitiesNetworkEventsV1Params()
					p.ID = a.id
					_, err := c.AidrEvents.EntitiesNetworkEventsV1(p, capture(b))
					return apiErr(err, "EntitiesNetworkEventsV1")
				}},
			{use: "classified-file-access", short: "Classified file access by one process (--id is a pid:{aid}:{process_id} vertex ID)", flags: []string{"id"}, required: []string{"id"},
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewEntitiesClassifiedFileAccessV1Params()
					p.ID = a.id
					_, err := c.AidrEvents.EntitiesClassifiedFileAccessV1(p, capture(b))
					return apiErr(err, "EntitiesClassifiedFileAccessV1")
				}},
		}},
		{use: "executions", short: "AI agent executions (LogScale, max 7d)", verbs: []verb{
			{use: "list", short: "List executions (default window 2h)",
				flags: with(queryFlags, "session-id", "aid"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewQueryExecutionsV1Params()
					p.Limit, p.Offset, p.TimeRange, p.SessionID, p.Aid = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.sessionID), str(a.aid)
					_, err := c.AidrEvents.QueryExecutionsV1(p, capture(b))
					return apiErr(err, "QueryExecutionsV1")
				}},
			{use: "get", short: "Execution detail for one session", flags: []string{"id", "context-process-id"}, required: []string{"id"},
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewEntitiesExecutionsV1Params()
					p.ID, p.ContextProcessID = a.id, str(a.contextProcess)
					_, err := c.AidrEvents.EntitiesExecutionsV1(p, capture(b))
					return apiErr(err, "EntitiesExecutionsV1")
				}},
		}},
		{use: "detections", short: "Detections raised on AI agents", verbs: []verb{
			{use: "list", short: "List AIDR detections",
				flags: with(queryFlags, "agent-id", "product"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewQueryDetectionsV1Params()
					p.Limit, p.Offset, p.TimeRange, p.AgentID, p.Product = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.agentID), str(a.product)
					_, err := c.AidrEvents.QueryDetectionsV1(p, capture(b))
					return apiErr(err, "QueryDetectionsV1")
				}},
			{use: "aggregate", short: "Max detection score per agent and product",
				flags: with(queryFlags, "agent-id", "product"),
				call: func(c *cl, a *args, b *[]byte) error {
					p := aidr_events.NewAggregateDetectionsV1Params()
					p.Limit, p.Offset, p.TimeRange, p.AgentID, p.Product = i64(a.limit), i64(a.offset), str(a.timeRange), str(a.agentID), str(a.product)
					_, err := c.AidrEvents.AggregateDetectionsV1(p, capture(b))
					return apiErr(err, "AggregateDetectionsV1")
				},
				cols: []string{"AgentId", "AgenticProductTag", "maxDetectionScore"}},
		}},
	}
}

func entitiesAgents(c *cl, a *args, b *[]byte) error {
	p := aidr_events.NewEntitiesAgentsV1Params()
	p.Ids = a.ids
	_, err := c.AidrEvents.EntitiesAgentsV1(p, capture(b))
	return apiErr(err, "EntitiesAgentsV1")
}

func entitiesInstallations(c *cl, a *args, b *[]byte) error {
	p := aidr_events.NewEntitiesAgentInstallationsV1Params()
	p.Ids = a.ids
	_, err := c.AidrEvents.EntitiesAgentInstallationsV1(p, capture(b))
	return apiErr(err, "EntitiesAgentInstallationsV1")
}

func entitiesSessions(c *cl, a *args, b *[]byte) error {
	p := aidr_events.NewEntitiesAgentSessionsV1Params()
	p.Ids = a.ids
	_, err := c.AidrEvents.EntitiesAgentSessionsV1(p, capture(b))
	return apiErr(err, "EntitiesAgentSessionsV1")
}
