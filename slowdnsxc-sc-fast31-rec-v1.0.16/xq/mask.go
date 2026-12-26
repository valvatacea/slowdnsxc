package xq

import "encoding/binary"

func splitMix64Next(state *uint64) uint64 {
	*state += 0x9e3779b97f4a7c15
	z := *state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// Mask applies symmetric SplitMix64 XOR stream masking to p in place.
func Mask(seed byte, p []byte) {
	state := uint64(seed)
	for len(p) >= 8 {
		k := splitMix64Next(&state)
		v := binary.LittleEndian.Uint64(p[:8]) ^ k
		binary.LittleEndian.PutUint64(p[:8], v)
		p = p[8:]
	}
	if len(p) > 0 {
		k := splitMix64Next(&state)
		for i := 0; i < len(p); i++ {
			p[i] ^= byte(k >> (8 * i))
		}
	}
}

// Unmask reverses Mask (identical XOR operation).
func Unmask(seed byte, p []byte) {
	Mask(seed, p)
}
