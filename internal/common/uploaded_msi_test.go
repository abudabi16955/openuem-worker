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

func TestGenerateUploadedMSIDescriptorsToleratesMissingLocalFile(t *testing.T) {
	uploaded := &ent.SelfServicePackage{ID: uuid.New(), PackageType: selfservicepackage.PackageTypeMsi, SourceType: selfservicepackage.SourceTypeUpload, FilePath: filepath.Join(t.TempDir(), "not-in-worker.msi"), ChecksumSha256: strings.Repeat("b", 64)}
	profile := &ent.Profile{Edges: ent.ProfileEdges{Tasks: []*ent.Task{
		{ID: 7, Version: 2, Type: task.TypeMsiInstall, Edges: ent.TaskEdges{SelfServicePackage: uploaded}},
	}}}

	descriptors, err := GenerateUploadedMSIDescriptors(profile)
	if err != nil {
		t.Fatalf("missing local file must not fail descriptor generation: %v", err)
	}
	descriptor, ok := descriptors["task_7_2"]
	if !ok {
		t.Fatalf("expected descriptor for task_7_2, got %#v", descriptors)
	}
	if descriptor.Size != 0 {
		t.Fatalf("expected unknown size 0, got %d", descriptor.Size)
	}
}

func TestGenerateUploadedMSIDescriptorsSkipsBadTaskWithoutDroppingProfile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "package.msi")
	if err := os.WriteFile(file, []byte("msi-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	good := &ent.SelfServicePackage{ID: uuid.New(), PackageType: selfservicepackage.PackageTypeMsi, SourceType: selfservicepackage.SourceTypeUpload, FilePath: file, ChecksumSha256: strings.Repeat("c", 64)}
	bad := &ent.SelfServicePackage{ID: uuid.New(), PackageType: selfservicepackage.PackageTypeMsi, SourceType: selfservicepackage.SourceTypeUpload, FilePath: file, ChecksumSha256: "tooshort"}
	profile := &ent.Profile{Edges: ent.ProfileEdges{Tasks: []*ent.Task{
		{ID: 1, Version: 1, Type: task.TypeMsiInstall, Edges: ent.TaskEdges{SelfServicePackage: bad}},
		{ID: 2, Version: 1, Type: task.TypeMsiInstall, Edges: ent.TaskEdges{SelfServicePackage: good}},
	}}}

	descriptors, err := GenerateUploadedMSIDescriptors(profile)
	if err != nil {
		t.Fatalf("one invalid task must not fail the whole profile: %v", err)
	}
	if _, ok := descriptors["task_1_1"]; ok {
		t.Fatalf("invalid task must be skipped, got %#v", descriptors)
	}
	if _, ok := descriptors["task_2_1"]; !ok {
		t.Fatalf("valid task must still be described, got %#v", descriptors)
	}
}
