package xq

import "time"

type Config struct {
	Window int
}

func (c Config) norm() Config {
	if c.Window <= 0 {
		c.Window = 64
	}
	return c
}

func (c Config) Fresh() Config {
	return c.norm()
}

type Endpoint struct {
	Config   Config
	Sender   *Sender
	Receiver *Receiver
}

func NewEndpoint(cfg Config) *Endpoint {
	cfg = cfg.norm()
	return &Endpoint{
		Config:   cfg,
		Sender:   newSender(cfg),
		Receiver: newReceiver(),
	}
}

func (e *Endpoint) HandlePacket(pkt Packet, now time.Time) {
	if pkt.Flags&FlagAck != 0 {
		e.Sender.OnAck(pkt.Ack, nil, now)
	}
	if len(pkt.Data) > 0 {
		e.Receiver.OnChunk(pkt.Seq, pkt.Data)
	}
}

func (e *Endpoint) Build(dst []byte, base uint16, maxLen int, includeAck bool, now time.Time) ([]byte, bool) {
	var pkt Packet
	pkt.Base = base
	hdr := HeaderLen(FlagData | FlagAck)
	if !includeAck {
		hdr = HeaderLen(FlagData)
	}
	avail := maxLen - hdr
	if avail > 0 {
		if seq, data, ok := e.Sender.nextWithLimit(avail, now); ok {
			pkt.Flags |= FlagData
			pkt.Seq = seq
			pkt.Data = data
		}
	}
	if includeAck {
		pkt.Flags |= FlagAck
		pkt.Ack = e.Receiver.Ack()
	}
	if pkt.Flags == 0 {
		return dst, false
	}
	return pkt.AppendTo(dst), true
}
