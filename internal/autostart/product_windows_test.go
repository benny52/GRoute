//go:build windows

package autostart

import (
	"strings"
	"testing"
)

func TestGRouteCheckNames(t *testing.T) {
	oldStart, oldCheck, oldTaskName := startTask, checkTask, TaskName
	t.Cleanup(func() { startTask, checkTask, TaskName = oldStart, oldCheck, oldTaskName })
	UseGRouteNames()
	if checkTask.taskName("S-1-test") == oldCheck.taskName("S-1-test") || taskName("S-1-test") == oldStart.taskName("S-1-test") || TaskName == oldTaskName {
		t.Fatal("GRoute must leave HyRoute tasks alone, including the legacy task")
	}
	xml := taskXML(checkTask, `C:\Program Files\GRoute\GRoute.exe`, "S-1-test")
	if !strings.Contains(xml, CheckFlag) || strings.Contains(xml, "HyRoute") {
		t.Fatal("GRoute check does not start its own executable and namespace")
	}
}
