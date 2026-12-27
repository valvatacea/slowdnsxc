package noise

// Injected at build time. The 1FTunnel native lib bakes the app private key (XOR-obfuscated) and
// the public key; the AutoSC prebuilt server bakes only the public key(s). Empty here: a source
// build has no app key, so the app lock is unavailable and the handshake matches upstream (Noise_NK).
var scAppLockPrivXor = []byte{}
var scAppLockPrivPad = []byte{1}
var scAppLockPub = []byte{}
var scAppLockExtraPubs = [][]byte{}
