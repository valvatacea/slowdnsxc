//go:build !go1.24

package xq

type releasedBuffer struct{}

func rememberReleased(*releasedBuffer, []byte) {}
func (*releasedBuffer) take(int) []byte        { return nil }
