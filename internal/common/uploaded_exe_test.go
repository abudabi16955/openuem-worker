package common

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/open-uem/ent"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/open-uem/ent/task"
	"github.com/open-uem/nats"
)

func TestUploadedEXEProfileUsesExactTaskVersion(t *testing.T) {
	id := uuid.New()
	pkg := &ent.SelfServicePackage{
		ID: id, Enabled: true, PackageType: selfservicepackage.PackageTypeExe,
		SourceType: selfservicepackage.SourceTypeUpload, FilePath: "/console/installer.exe",
		ChecksumSha256: strings.Repeat("AB", 32), SilentArgs: "/quiet",
		ExecutionContext: selfservicepackage.ExecutionContextSystem,
	}
	exe := ent.Task{
		ID: 19, Version: 4, Type: task.TypeExeInstall, AgentType: task.AgentTypeWindows,
		ExeSize: 1024, ExeDetectionName: "Example", ExeDetectionVersion: "1.2", Timeout: 45, Order: 3,
		Edges: ent.TaskEdges{SelfServicePackage: pkg},
	}
	profile := &ent.Profile{Edges: ent.ProfileEdges{Tasks: []*ent.Task{&exe}}}
	invalid := []func(*ent.Task, *ent.SelfServicePackage){
		func(t *ent.Task, _ *ent.SelfServicePackage) { t.Disabled = true },
		func(t *ent.Task, _ *ent.SelfServicePackage) { t.Type = task.TypeWingetInstall },
		func(t *ent.Task, _ *ent.SelfServicePackage) { t.Type = task.TypeMsiInstall },
		func(t *ent.Task, _ *ent.SelfServicePackage) { t.Edges.SelfServicePackage = nil },
		func(t *ent.Task, _ *ent.SelfServicePackage) { t.ExeSize = 0 },
		func(t *ent.Task, _ *ent.SelfServicePackage) { t.ExeDetectionVersion = "" },
		func(_ *ent.Task, p *ent.SelfServicePackage) { p.PackageType = selfservicepackage.PackageTypeMsi },
		func(_ *ent.Task, p *ent.SelfServicePackage) { p.ChecksumSha256 = strings.Repeat("z", 64) },
		func(_ *ent.Task, p *ent.SelfServicePackage) { p.SourceType = selfservicepackage.SourceTypeHTTPS },
		func(_ *ent.Task, p *ent.SelfServicePackage) { p.Enabled = false },
	}
	for i, invalidate := range invalid {
		copyTask, copyPkg := exe, *pkg
		copyTask.ID += i + 1
		copyTask.Edges.SelfServicePackage = &copyPkg
		invalidate(&copyTask, &copyPkg)
		profile.Edges.Tasks = append(profile.Edges.Tasks, &copyTask)
	}
	want := nats.UploadedEXEPackage{
		PackageID: id.String(), SHA256: strings.Repeat("ab", 32), Size: 1024, SilentArgs: "/quiet",
		ExecContext: "system", Timeout: 45, Order: 3,
		Detection: nats.EXERegistryIdentity{DisplayName: "Example", DisplayVersion: "1.2"},
	}
	got := generateUploadedEXEDescriptors(profile)
	if len(got) != 1 || got[fmt.Sprintf("task_%d_%d", exe.ID, exe.Version)] != want {
		t.Fatalf("unexpected descriptors: %+v", got)
	}
	profile.Edges.Tasks = []*ent.Task{&exe}
	winget, err := (&Worker{}).GenerateWinGetConfig(profile)
	if err != nil || (winget != nil && len(winget.Properties.Resources) != 0) {
		t.Fatalf("EXE reached the WinGet dispatcher: %+v, %v", winget, err)
	}
}
