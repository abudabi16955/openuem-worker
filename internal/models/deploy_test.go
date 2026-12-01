package models

import (
	"context"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/open-uem/ent/enttest"
	"github.com/open-uem/nats"
)

func TestSanitizeTextRemovesNULAndInvalidUTF8(t *testing.T) {
	input := "line1\x00line2\xffline3"
	got := sanitizeText(input)
	if strings.ContainsRune(got, '\x00') {
		t.Fatalf("sanitizeText left a NUL byte: %q", got)
	}
	if got != "line1line2\uFFFDline3" {
		t.Fatalf("sanitizeText = %q", got)
	}
}

func TestSaveDeployInfoSanitizesWindowsInstallerOutput(t *testing.T) {
	ctx := context.Background()
	client := enttest.Open(t, "sqlite3", "file:deploy-utf8?mode=memory&cache=shared&_fk=1")
	defer client.Close()
	model := &Model{Client: client}

	if _, err := client.Agent.Create().SetID("agent-utf8").SetHostname("win-utf8").SetOs("windows").Save(ctx); err != nil {
		t.Fatalf("create agent: %v", err)
	}

	// msiexec output can arrive as UTF-16 with embedded NUL bytes; PostgreSQL
	// rejects such a value with SQLSTATE 22021 and drops the deployment result.
	action := &nats.DeployAction{
		AgentId:     "agent-utf8",
		PackageId:   "pkg-utf8",
		PackageName: "7-Zip\x00 (x64)",
		Action:      "install",
		When:        time.Now(),
		Failed:      true,
		Info:        "msiexec failed\x00\x00 code 1620\xff\n",
	}
	if err := model.SaveDeployInfo(action); err != nil {
		t.Fatalf("SaveDeployInfo: %v", err)
	}

	deployment, err := client.Deployment.Query().Only(ctx)
	if err != nil {
		t.Fatalf("query deployment: %v", err)
	}
	if strings.ContainsRune(deployment.MoreInfo, '\x00') || strings.ContainsRune(deployment.MoreInfo, '\xff') {
		t.Fatalf("deployment more_info still contains bytes PostgreSQL rejects: %q", deployment.MoreInfo)
	}
	if deployment.MoreInfo != "msiexec failed code 1620\uFFFD\n" {
		t.Fatalf("deployment more_info = %q", deployment.MoreInfo)
	}
	if deployment.Name != "7-Zip (x64)" {
		t.Fatalf("deployment name = %q", deployment.Name)
	}
	if !deployment.Failed {
		t.Fatalf("deployment must keep the failed flag")
	}
}
