package common

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	ent "github.com/open-uem/ent"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/open-uem/ent/task"
)

func TestGenerateUploadedMSIDescriptorsMapsExactResourceAndExcludesOtherSources(t *testing.T) {
	file := filepath.Join(t.TempDir(), "package.msi")
	if err := os.WriteFile(file, []byte("msi-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	uploaded := &ent.SelfServicePackage{ID: uuid.New(), PackageType: selfservicepackage.PackageTypeMsi, SourceType: selfservicepackage.SourceTypeUpload, FilePath: file, ChecksumSha256: strings.Repeat("a", 64)}
	httpsPackage := &ent.SelfServicePackage{ID: uuid.New(), PackageType: selfservicepackage.PackageTypeMsi, SourceType: selfservicepackage.SourceTypeHTTPS, SourceURL: "https://example.test/a.msi"}
	wingetPackage := &ent.SelfServicePackage{ID: uuid.New(), PackageType: selfservicepackage.PackageTypeWinget, SourceType: selfservicepackage.SourceTypeHTTPS}
	profile := &ent.Profile{Edges: ent.ProfileEdges{Tasks: []*ent.Task{
		{ID: 42, Version: 3, Type: task.TypeMsiInstall, Edges: ent.TaskEdges{SelfServicePackage: uploaded}},
		{ID: 43, Version: 1, Type: task.TypeMsiInstall, Edges: ent.TaskEdges{SelfServicePackage: httpsPackage}},
		{ID: 44, Version: 1, Type: task.TypeWingetInstall, Edges: ent.TaskEdges{SelfServicePackage: wingetPackage}},
	}}}
	descriptors, err := GenerateUploadedMSIDescriptors(profile)
	if err != nil {
		t.Fatal(err)
	}
	if len(descriptors) != 1 {
		t.Fatalf("expected one descriptor, got %#v", descriptors)
	}
	descriptor, ok := descriptors["task_42_3"]
	if !ok || descriptor.PackageID != uploaded.ID.String() || descriptor.Size != int64(len("msi-data")) {
		t.Fatalf("wrong descriptor: %#v", descriptors)
	}
}
