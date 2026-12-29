//go:build !windows

package update

import "os"

func isReparse(fi os.FileInfo) bool { return fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 }

func grouteMutexName() string { return "GRouteUpdater" }

// PinFile does nothing outside Windows: HyRoute is installed into a folder
// only root may write (macOS) and never starts its own file again from
// elsewhere.
func PinFile(string) (func(), error) { return func() {}, nil }
