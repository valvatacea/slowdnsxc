package main

import (
	"flag"
	"fmt"
	"log"
)

// Antrean jawaban (sc-fast14). recvLoop menaruh tiap query valid di kanal
// record, lalu sendLoop (satu goroutine) menjawabnya berurutan. Upstream
// memakai kapasitas tetap 100: query yang datang saat antrean penuh dibuang
// (dihitung sejak sc-fast13), resolver mengulang, dan klien kehilangan paket.
// Di id2 (2 vCPU, ~4.000 query/detik) itu 700-3.700 query per menit.
//
// Isi antrean hanya query (beberapa ratus byte per entri), jadi batasnya
// latensi, bukan RAM: saat sendLoop tertinggal, query di ujung antrean
// menunggu panjang antrean dibagi laju jawab. Installer mengisi -record-queue
// per tier VPS; tanpa flag = scRecordQueueDefault.
const (
	scRecordQueueDefault = 512
	scRecordQueueMin     = 100
	scRecordQueueMax     = 8192
)

var scRecordQueueFlag int

func scQueueFlags() {
	flag.IntVar(&scRecordQueueFlag, "record-queue", 0,
		fmt.Sprintf("capacity of the DNS answer queue (%d..%d, 0 = %d)",
			scRecordQueueMin, scRecordQueueMax, scRecordQueueDefault))
}

// scClampRecordQueue: 0/negatif = bawaan, di luar batas = dijepit ke batas.
func scClampRecordQueue(n int) int {
	switch {
	case n <= 0:
		return scRecordQueueDefault
	case n < scRecordQueueMin:
		return scRecordQueueMin
	case n > scRecordQueueMax:
		return scRecordQueueMax
	}
	return n
}

// scRecordQueueCap dipanggil sekali di run().
func scRecordQueueCap() int {
	n := scClampRecordQueue(scRecordQueueFlag)
	if scRecordQueueFlag > 0 && n != scRecordQueueFlag {
		log.Printf("-record-queue %d di luar %d..%d; memakai %d",
			scRecordQueueFlag, scRecordQueueMin, scRecordQueueMax, n)
	}
	log.Printf("antrean jawaban: kapasitas %d query", n)
	return n
}
