# Catatan Integrasi `sc_alias.go` & Paket `xq`

Setelah diperiksa, arsip `dnstt-v1.20260501.0.zip` yang kamu unggah **sudah memuat** hampir seluruh modul `sc_*.go` (`dns/sc_records.go`, `turbotunnel/sc_lazy.go`, `turbotunnel/sc_wake.go`, `dnstt-server/sc_aaaa.go`, `sc_batch_*`, `sc_cpu.go`, `sc_dupq.go`, `sc_fastparse.go`, `sc_guard.go`, `sc_hc.go`, `sc_kcp.go`, `sc_mixed.go`, `sc_more.go`, `sc_multiwire.go`, `sc_park.go`, `sc_queue.go`, `sc_route.go`, `sc_seal.go`, `sc_sessions.go`, `sc_size.go`, `sc_wire.go`, beserta file test `slowdns_*_test.go`).

## File Baru yang Ditambahkan
1. **`dnstt-server/sc_alias.go`** + **`dnstt-server/sc_alias_test.go`**
   - Flag `-domain-alias` dan `-xray-domain-alias` (maks 8 per jalur, *longest-suffix-match* case-insensitive via `scNameHasSuffix` / `scNameEqualFold` / `scHCOverlaps`).
2. **`xq/`** (implementasi bersih & idiomatis, kompatibel `go 1.21+` dengan build tag untuk Go 1.24 `weak`):
   - `xq/mask.go` — XOR stream masking SplitMix64.
   - `xq/packet.go` — Header biner ringkas (`HeaderLen`, `Parse`, `AppendTo`, `ResetPacket`, `SetMore`).
   - `xq/queue.go` — `byteQueue` dinamis (`grow`, `write`, `read`).
   - `xq/released_go124.go` (`//go:build go1.24`) & `xq/released_other.go` (`//go:build !go1.24`).
   - `xq/receiver.go` — Reassembly in-order/out-of-order.
   - `xq/sender.go` — Antrean kirim, tracking ACK, RTO, dan `tailProbe`.
   - `xq/endpoint.go` — `Config`, `NewEndpoint`, `HandlePacket`, `Build`.
   - `xq/xq_test.go` — Unit test dasar (`TestMaskRoundTrip`, `TestPacketRoundTrip`, `TestEndpointTransfer`).
3. **`dnstt-server/sc_xq.go`**
   - Loader konfigurasi `SLOWDNS_XQ`, `SC_XQ_DEBUG`, `SC_XQ_WINDOW`, `SC_XQ_PARK_MS`, `SC_XQ_PARK_MAX`, `SC_XQ_STALL_S`, `SC_XQ_DATA_ACK`, `SC_XQ_MORE_MIN` dan helper `scXqNewEndpoint()`.

## Yang Tidak Diubah
- Seluruh file `noise/` (`noise/sc_applock.go`, `noise/sc_applock_key.go`) dibiarkan utuh apa adanya tanpa mengekstrak kunci apa pun dari binary.
- `dnstt-server/main.go` belum diubah otomatis agar patch tetap minimal; untuk mengaktifkan flag baru cukup panggil `scAliasFlags()`, `scAliasSetup(domain)`, dan `scXqStart()` di `main.go` (sejajar dengan `scRouteFlags()` dan `scHCFlags()`).

## Verifikasi di Mesin Kamu
Compiler Go tidak terpasang di VM ini, jadi jalankan di lokal:
```bash
go test ./xq ./dnstt-server -run 'Test(MaskRoundTrip|PacketRoundTrip|EndpointTransfer|SCAliasMatchLongestSuffix)'
go build ./dnstt-server
```

## Pembaruan v2 (`dnstt-v1.20260501.0-with-alias-xq-v2.zip`)
- `xq/receiver.go`: implementasi encoding rentang **SACK** (`AppendSack`) hingga 4 rentang out-of-order.
- `xq/sender.go`: implementasi **SRTT/RTTVAR/RTO adaptif** (RFC 6298), parsing **SACK** di `OnAck`, dan penandaan loss gaya **RACK** (`markMissing`).
- `xq/xq_test.go`: ditambah test `TestEndpointTransferAndSACK` dan `TestReceiverSackOutOfOrder`.
- `dnstt-server/main.go`: sudah disambungkan minimal ke `scXqStart()`, `scAliasFlags()`, dan `scAliasSetup(domain)`. `SLOWDNS_XQ` tetap default **OFF (`false`)**, sehingga jalur KCP tidak berubah.
