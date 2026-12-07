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

package aspm

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_security_assets"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// applicationFilter selects ASPM applications in the Cloud Security asset
// inventory. ASPM has no "list applications" route of its own.
const applicationFilter = "service:'ASPM'+resource_type_name:'Application'"

// entitiesChunk is how many asset IDs one detail request carries.
const entitiesChunk = 100

// application is one ASPM application with the fields most people need.
type application struct {
	Name            string   `json:"name"`
	GCRN            string   `json:"gcrn"`
	Account         string   `json:"account"`
	Region          string   `json:"region"`
	DeploymentType  string   `json:"deployment_type,omitempty"`
	Technologies    []string `json:"technologies,omitempty"`
	Vulnerabilities int64    `json:"vulnerabilities"`
	// BySeverity counts vulnerabilities by ExPRT rating. The API names this
	// field "reachableVulnerabilitiesExprtRating"; live data shows the
	// buckets add up to the total vulnerability count.
	BySeverity map[string]int64 `json:"vulnerabilities_by_severity,omitempty"`
}

var applicationTableDef = &output.TableDefinition{
	Headers: []string{"NAME", "GCRN", "ACCOUNT", "REGION", "DEPLOYMENT", "VULNS"},
	RowFunc: func(item any) []string {
		a, ok := item.(*application)
		if !ok {
			return nil
		}
		return []string{a.Name, a.GCRN, a.Account, a.Region, a.DeploymentType, strconv.FormatInt(a.Vulnerabilities, 10)}
	},
}

// configSummary is the part of an application's configuration this package reads.
type configSummary struct {
	Deployment struct {
		DeploymentType string `json:"deploymentType"`
	} `json:"deployment"`
	Technologies []string `json:"technologies"`
	Summary      struct {
		Vulnerabilities int64            `json:"vulnerabilities"`
		Reachable       map[string]int64 `json:"reachableVulnerabilitiesExprtRating"`
	} `json:"summary"`
}

// toApplication converts an asset into an application. The configuration is
// either a JSON string or an already-decoded object, so both are handled.
func toApplication(r *models.ResourcesCloudResource) *application {
	a := &application{Name: r.ResourceName, GCRN: r.Gcrn, Account: r.AccountID, Region: r.Region}
	if a.GCRN == "" {
		a.GCRN = r.ID // the asset ID is the gCRN that `aspm findings list --gcrn` accepts
	}
	var raw []byte
	switch c := r.Configuration.(type) {
	case string:
		raw = []byte(c)
	case nil:
	default:
		raw, _ = json.Marshal(c)
	}
	var cs configSummary
	if len(raw) > 0 && json.Unmarshal(raw, &cs) == nil {
		a.DeploymentType = cs.Deployment.DeploymentType
		a.Technologies = cs.Technologies
		a.Vulnerabilities = cs.Summary.Vulnerabilities
		a.BySeverity = cs.Summary.Reachable
	}
	return a
}

// fetchApplications runs one asset query page and fetches the detail for it.
// It makes 1 query call plus 1 detail call per 100 IDs.
func fetchApplications(f *factory.Factory, filter string, limit, offset int64) ([]*application, error) {
	c, err := f.FalconClient()
	if err != nil {
		return nil, err
	}
	qp := cloud_security_assets.NewCloudSecurityAssetsQueriesParams()
	qp.Filter = cmdutil.StringPtr(filter)
	qp.Limit = &limit
	qp.Offset = &offset
	qr, err := c.CloudSecurityAssets.CloudSecurityAssetsQueries(qp)
	if err != nil {
		return nil, cmdutil.HandleAPIError(err, "CloudSecurityAssetsQueries")
	}
	if qr.Payload == nil {
		return nil, nil
	}
	ids := qr.Payload.Resources
	apps := make([]*application, 0, len(ids))
	for start := 0; start < len(ids); start += entitiesChunk {
		end := min(start+entitiesChunk, len(ids))
		ep := cloud_security_assets.NewCloudSecurityAssetsEntitiesGetParams()
		ep.Ids = ids[start:end]
		er, err := c.CloudSecurityAssets.CloudSecurityAssetsEntitiesGet(ep)
		if err != nil {
			return nil, cmdutil.HandleAPIError(err, "CloudSecurityAssetsEntitiesGet")
		}
		if er.Payload == nil {
			continue
		}
		for _, r := range er.Payload.Resources {
			apps = append(apps, toApplication(r))
		}
	}
	return apps, nil
}

// joinFilter ANDs an optional user filter onto the application filter.
func joinFilter(extra string) string {
	if extra == "" {
		return applicationFilter
	}
	return applicationFilter + "+" + extra
}

// NewCmdApplications represents the aspm applications command group.
func NewCmdApplications(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "applications",
		Aliases: []string{"apps"},
		Short:   "ASPM applications",
		Long: templates.LongDesc(`List the applications ASPM knows about.

            ASPM has no list route of its own. These commands read the ASPM
            applications from the Cloud Security asset inventory, so they need
            the "Cloud Security API Assets: Read" scope.`),
	}
	cmd.AddCommand(newCmdApplicationsList(f))
	return cmd
}

func newCmdApplicationsList(f *factory.Factory) *cobra.Command {
	var (
		filter string
		limit  int64
		offset int64
		out    string
		table  cmdutil.TableFormattingOptions
		client cmdutil.ClientFilterOptions
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List ASPM applications with their gCRNs",
		Long: templates.LongDesc(`List ASPM applications. Each row has the application name and its gCRN.

            Use the gCRN with "falcon aspm findings list --gcrn <gcrn>".
            --filter is an extra FQL expression on the asset, added to the
            built-in filter for ASPM applications. VULNS is the vulnerability
            count ASPM reports for the application.`),
		Example: templates.Examples(`
            # The first 20 applications
            falcon aspm applications list --limit 20

            # Find one application by name
            falcon aspm applications list --filter "resource_name:*'*billing*'"

            # Then read its vulnerabilities
            falcon aspm findings list --type vulnerabilities --gcrn <gcrn>
        `),
		RunE: func(_ *cobra.Command, _ []string) error {
			apps, err := fetchApplications(f, joinFilter(filter), limit, offset)
			if err != nil {
				return err
			}
			if apps == nil {
				apps = []*application{}
			}
			apps = output.FilterAndSort(apps, applicationTableDef, client.ToFilterOptions())
			printer := output.NewPrinter(output.Format(out), applicationTableDef, table.ToOutputTableOptions())
			return printer.Print(f.IOStreams.Out, apps)
		},
	}
	cmdutil.AddFilterFlag(cmd, &filter)
	cmdutil.AddPaginationFlags(cmd, &limit, &offset, 100)
	cmdutil.AddOutputFlag(cmd, &out)
	cmdutil.AddTableFormattingFlags(cmd, &table)
	cmdutil.AddClientFilterFlags(cmd, &client)
	return cmd
}

// summaryRow is one line of the findings summary.
type summaryRow struct {
	Metric string `json:"metric"`
	Count  int64  `json:"count"`
}

var summaryTableDef = &output.TableDefinition{
	Headers: []string{"METRIC", "COUNT"},
	RowFunc: func(item any) []string {
		r, ok := item.(*summaryRow)
		if !ok {
			return nil
		}
		return []string{r.Metric, strconv.FormatInt(r.Count, 10)}
	},
}

// summarize adds up the vulnerability counts of apps. Severity keys are shown
// in a fixed order; keys the API adds later are still counted.
func summarize(apps []*application) []*summaryRow {
	var withVulns, total int64
	reachable := map[string]int64{}
	for _, a := range apps {
		total += a.Vulnerabilities
		if a.Vulnerabilities > 0 {
			withVulns++
		}
		for k, v := range a.BySeverity {
			reachable[strings.ToLower(k)] += v
		}
	}
	rows := []*summaryRow{
		{"applications", int64(len(apps))},
		{"applications with vulnerabilities", withVulns},
		{"vulnerabilities (all)", total},
	}
	order := []string{"critical", "high", "medium", "low", "unknown"}
	seen := map[string]bool{}
	for _, k := range order {
		rows = append(rows, &summaryRow{"severity " + k, reachable[k]})
		seen[k] = true
	}
	for k, v := range reachable {
		if !seen[k] {
			rows = append(rows, &summaryRow{"severity " + k, v})
		}
	}
	return rows
}

// NewCmdFindingsSummary counts vulnerabilities across all ASPM applications.
func NewCmdFindingsSummary(f *factory.Factory) *cobra.Command {
	var (
		maxApps int64
		out     string
		table   cmdutil.TableFormattingOptions
	)
	cmd := &cobra.Command{
		Use:   "summary",
		Short: "Vulnerability counts across all ASPM applications",
		Long: templates.LongDesc(`Add up the vulnerability counts ASPM reports for every application.

            The counts come from the summary ASPM keeps on each application, so
            the command does not fetch findings one application at a time. It
            reads applications in pages of 100 and stops at --max-apps
            (default 500), so it makes at most 2 calls per 100 applications.
            "vulnerabilities (all)" is the total. The "severity" rows split it by
            the ExPRT rating ASPM gives each vulnerability.`),
		Example: templates.Examples(`
            falcon aspm findings summary
            falcon aspm findings summary --output json
        `),
		RunE: func(_ *cobra.Command, _ []string) error {
			const page = 100
			var apps []*application
			truncated := false
			for offset := int64(0); ; offset += page {
				batch, err := fetchApplications(f, applicationFilter, page, offset)
				if err != nil {
					return err
				}
				apps = append(apps, batch...)
				if int64(len(batch)) < page {
					break
				}
				if int64(len(apps)) >= maxApps {
					truncated = true
					break
				}
			}
			rows := summarize(apps)
			printer := output.NewPrinter(output.Format(out), summaryTableDef, table.ToOutputTableOptions())
			if err := printer.Print(f.IOStreams.Out, rows); err != nil {
				return err
			}
			if truncated {
				fmt.Fprintf(f.IOStreams.ErrOut, "note: stopped at %d applications (--max-apps); the totals are partial\n", len(apps))
			}
			return nil
		},
	}
	cmd.Flags().Int64Var(&maxApps, "max-apps", 500, "Stop after this many applications (bounds the number of API calls)")
	cmdutil.AddOutputFlag(cmd, &out)
	cmdutil.AddTableFormattingFlags(cmd, &table)
	return cmd
}
