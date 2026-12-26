package xq

import "encoding/binary"

const (
	FlagAck      byte = 0x01 // +2B ack field
	FlagData     byte = 0x02 // +3B data seq/len field
	FlagMore     byte = 0x04 // hint: sender has more buffered data
	FlagReset    byte = 0x08 // reset/teardown session
	FlagExt      byte = 0x10 // +2B extended uint16 field (big-endian)
	FlagReserved byte = 0xe0 // upper 3 bits must be 0
)

// Packet represents a compact xq transport frame.
type Packet struct {
	Flags byte
	Ext   uint16
	Base  uint16 // 2-byte session/frame base field
	Seq   uint32 // 24-bit sequence when FlagData is set
	Ack   uint16 // cumulative ack when FlagAck is set
	Data  []byte
}

// HeaderLen returns the serialized header length in bytes for flags.
func HeaderLen(flags byte) int {
	n := 3 // flags (1B) + Base (2B)
	if flags&FlagExt != 0 {
		n += 2
	}
	if flags&FlagData != 0 {
		n += 3
	}
	if flags&FlagAck != 0 {
		n += 2
	}
	return n
}

// SetMore sets or clears FlagMore on a serialized packet buffer.
func SetMore(raw []byte, more bool) {
	if len(raw) == 0 {
		return
	}
	if more {
		raw[0] |= FlagMore
	} else {
		raw[0] &^= FlagMore
	}
}

// ResetPacket builds a minimal reset frame.
func ResetPacket(dst []byte, base uint16) []byte {
	return append(dst, FlagReset, byte(base>>8), byte(base))
}

// Parse decodes a compact xq packet header and payload slice.
func Parse(raw []byte) (Packet, bool) {
	if len(raw) == 0 {
		return Packet{}, false
	}
	flags := raw[0]
	if flags&FlagReserved != 0 {
		return Packet{}, false
	}
	hdrLen := HeaderLen(flags)
	if len(raw) < hdrLen {
		return Packet{}, false
	}
	p := Packet{Flags: flags}
	off := 1
	if flags&FlagExt != 0 {
		p.Ext = binary.BigEndian.Uint16(raw[off : off+2])
		off += 2
	}
	p.Base = binary.BigEndian.Uint16(raw[off : off+2])
	off += 2
	if flags&FlagData != 0 {
		p.Seq = uint32(raw[off])<<16 | uint32(raw[off+1])<<8 | uint32(raw[off+2])
		off += 3
	}
	if flags&FlagAck != 0 {
		p.Ack = binary.BigEndian.Uint16(raw[off : off+2])
		off += 2
	}
	if off < len(raw) {
		p.Data = raw[off:]
	}
	return p, true
}

// AppendTo serializes p into dst and returns the extended slice.
func (p *Packet) AppendTo(dst []byte) []byte {
	flags := p.Flags &^ FlagReserved
	if len(p.Data) > 0 {
		flags |= FlagData
	}
	dst = append(dst, flags)
	if flags&FlagExt != 0 {
		dst = append(dst, byte(p.Ext>>8), byte(p.Ext))
	}
	dst = append(dst, byte(p.Base>>8), byte(p.Base))
	if flags&FlagData != 0 {
		dst = append(dst, byte(p.Seq>>16), byte(p.Seq>>8), byte(p.Seq))
	}
	if flags&FlagAck != 0 {
		dst = append(dst, byte(p.Ack>>8), byte(p.Ack))
	}
	return append(dst, p.Data...)
}
