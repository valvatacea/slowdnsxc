package noise

// Injected at build time. The 1FTunnel native lib bakes the app private key (XOR-obfuscated) and
// the public key; the AutoSC prebuilt server bakes only the public key. Empty here: a source build
// has no app key, so the app lock is unavailable and the handshake matches upstream (Noise_NK).
var scAppLockPrivXor = []byte{}
var scAppLockPrivPad = []byte{1}
var scAppLockPub = []byte{
    0x84, 0x83, 0x22, 0xc4, 0x9d, 0x9b, 0xf2, 0x20,
    0x5c, 0x4a, 0x30, 0x18, 0x89, 0xfb, 0xa6, 0xac,
    0x54, 0x78, 0x95, 0x62, 0x37, 0xa1, 0xc7, 0xa5,
    0x12, 0xfb, 0x90, 0x6a, 0x8d, 0x83, 0x4b, 0x0a,
}  // app pubkey milik 1FTunnel dalam format byte (848322c49d9bf2205c4a301889fba6ac5478956237a1c7a512)[25 byte], (fb906a8d834b0a)[7 byte]
