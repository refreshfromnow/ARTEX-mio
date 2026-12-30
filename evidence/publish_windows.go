//go:build windows

package evidence

import "golang.org/x/sys/windows"

// publishSyncedFile atomically moves a synced temporary file into its final
// content-addressed destination with write-through semantics on Windows,
// avoiding directory os.File.Sync() failures unsupported on Windows handles.
func publishSyncedFile(src, dst string) error {
	from, err := windows.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
