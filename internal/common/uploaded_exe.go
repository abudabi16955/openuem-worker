package common

import (
	"encoding/hex"
	"fmt"
	"log"
	"strings"

	"github.com/google/uuid"
	"github.com/open-uem/ent"
	"github.com/open-uem/ent/selfservicepackage"
	"github.com/open-uem/ent/task"
	"github.com/open-uem/nats"
)

func generateUploadedEXEDescriptors(profile *ent.Profile) map[string]nats.UploadedEXEPackage {
	descriptors := make(map[string]nats.UploadedEXEPackage)
	for _, t := range profile.Edges.Tasks {
		if t.Disabled || t.Type != task.TypeExeInstall || t.AgentType != task.AgentTypeWindows {
			continue
		}
		pkg := t.Edges.SelfServicePackage
		if pkg == nil || !pkg.Enabled || pkg.PackageType != selfservicepackage.PackageTypeExe || pkg.SourceType != selfservicepackage.SourceTypeUpload {
			continue
		}
		hash, err := hex.DecodeString(pkg.ChecksumSha256)
		name := strings.TrimSpace(t.ExeDetectionName)
		version := strings.TrimSpace(t.ExeDetectionVersion)
		if err != nil || len(hash) != 32 || pkg.ID == uuid.Nil || pkg.FilePath == "" ||
			t.ExeSize <= 0 || name == "" || version == "" || t.ID <= 0 || t.Version <= 0 ||
			t.Timeout < 0 || t.Timeout > 86400 ||
			(pkg.ExecutionContext != selfservicepackage.ExecutionContextSystem && pkg.ExecutionContext != selfservicepackage.ExecutionContextUser) {
			log.Printf("[WARN]: skipping uploaded EXE package %s for task %d: invalid installation metadata", pkg.ID, t.ID)
			continue
		}
		descriptors[fmt.Sprintf("task_%d_%d", t.ID, t.Version)] = nats.UploadedEXEPackage{
			PackageID: pkg.ID.String(), SHA256: hex.EncodeToString(hash), Size: t.ExeSize,
			SilentArgs: pkg.SilentArgs, ExecContext: pkg.ExecutionContext.String(), Timeout: t.Timeout, Order: t.Order,
			Detection: nats.EXERegistryIdentity{DisplayName: name, DisplayVersion: version},
		}
	}
	return descriptors
}
