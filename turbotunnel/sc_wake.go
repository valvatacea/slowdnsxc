package turbotunnel

import "sync/atomic"

// DataWake (SC sc-fast24) receives one signal after WriteTo queued a packet for any
// client, so dnstt-server's sendLoop can answer a parked query as soon as data for
// that client exists instead of polling. Off (no signal, no cost) until enabled.
var DataWake = make(chan struct{}, 1)

var dataWakeOn atomic.Bool

// EnableDataWake turns the signal on; called once when query parking is enabled.
func EnableDataWake() { dataWakeOn.Store(true) }

func signalDataWake() {
	if dataWakeOn.Load() {
		select {
		case DataWake <- struct{}{}:
		default:
		}
	}
}
