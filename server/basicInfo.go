package server

import (
	"runtime"

	pkg_flags "github.com/emaniperez7/codex-tools/cmd/flags"
	"github.com/emaniperez7/codex-tools/update"
)

var flags = pkg_flags.GlobalConfig

// Identity metadata travels once over each established management connection.
// No hardware discovery, external IP lookup or periodic metadata task runs.
func deviceBasicInfo() map[string]interface{} {
	return map[string]interface{}{"os": runtime.GOOS, "arch": runtime.GOARCH, "version": update.CurrentVersion}
}
