//go:build windows

package provider

func New(dataDir string) OSProvider {
	return NewMock(dataDir)
}
