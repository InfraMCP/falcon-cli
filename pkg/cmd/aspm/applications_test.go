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
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/testutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

const testConfig = `{"deployment":{"deploymentType":"AWS Lambda Function"},"technologies":["Python"],` +
	`"summary":{"vulnerabilities":5,"reachableVulnerabilitiesExprtRating":{"critical":1,"high":1,"medium":1,"low":2,"unknown":0}}}`

func TestToApplication_StringConfigAndGCRNFallback(t *testing.T) {
	a := toApplication(&models.ResourcesCloudResource{
		ID: "cid|aspm|123|r|ASPM::Application|abc", ResourceName: "svc", AccountID: "123", Region: "r",
		Configuration: testConfig,
	})
	if a.GCRN != "cid|aspm|123|r|ASPM::Application|abc" || a.Name != "svc" {
		t.Errorf("name/gcrn = %q / %q", a.Name, a.GCRN)
	}
	if a.Vulnerabilities != 5 || a.DeploymentType != "AWS Lambda Function" || a.BySeverity["low"] != 2 {
		t.Errorf("config not parsed: %+v", a)
	}
}

func TestToApplication_ObjectConfigAndNoConfig(t *testing.T) {
	cfg := map[string]any{"summary": map[string]any{"vulnerabilities": float64(3)}}
	if a := toApplication(&models.ResourcesCloudResource{Gcrn: "g", Configuration: cfg}); a.GCRN != "g" || a.Vulnerabilities != 3 {
		t.Errorf("object config: %+v", a)
	}
	if a := toApplication(&models.ResourcesCloudResource{ID: "x"}); a.Vulnerabilities != 0 {
		t.Errorf("no config: %+v", a)
	}
}

func TestSummarize(t *testing.T) {
	apps := []*application{
		{Vulnerabilities: 5, BySeverity: map[string]int64{"critical": 1, "low": 4}},
		{Vulnerabilities: 0},
		{Vulnerabilities: 2, BySeverity: map[string]int64{"High": 2}},
	}
	got := map[string]int64{}
	for _, r := range summarize(apps) {
		got[r.Metric] = r.Count
	}
	want := map[string]int64{
		"applications": 3, "applications with vulnerabilities": 2, "vulnerabilities (all)": 7,
		"severity critical": 1, "severity high": 2, "severity low": 4, "severity medium": 0,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %d, want %d", k, got[k], v)
		}
	}
}

func TestJoinFilter(t *testing.T) {
	if joinFilter("") != applicationFilter {
		t.Error("empty extra filter must return the base filter")
	}
	if got := joinFilter("region:'x'"); got != applicationFilter+"+region:'x'" {
		t.Errorf("got %q", got)
	}
}

func TestApplicationsWiring(t *testing.T) {
	cmd := NewCmdApplications(&factory.Factory{})
	testutil.AssertHasSubcommands(t, testutil.SubcommandNames(cmd), []string{"list"})
	testutil.AssertHasSubcommands(t, testutil.SubcommandNames(NewCmdFindings(&factory.Factory{})), []string{"list", "summary"})
}
