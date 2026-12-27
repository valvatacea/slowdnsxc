package noise

import (
	"crypto/sha256"
	"encoding/hex"
	"sync/atomic"

	"github.com/flynn/noise"
)

// App lock (1FTunnel), asymmetric. See patch_noise.py.
//
// The 1FTunnel app holds a static Curve25519 private key; every server binary holds only the
// matching public key. The client authenticates with Noise_KK: both static keys are pre-shared
// (neither is sent on the wire), ss = DH(appPriv, serverPub) is mixed into the first message, and
// the server's AEAD tag verifies only when the client really holds the app private key. A client
// without it is rejected at the first handshake message. Sharing a server binary leaks only the
// public key, which cannot impersonate the app. The keys live in sc_applock_key.go, injected at
// build time: the native lib bakes the private key (XOR-obfuscated) and the public key; the
// prebuilt server bakes only the public key; a source build bakes neither, so the lock is
// unavailable and the handshake matches upstream (Noise_NK).

var scAppLockClientOn atomic.Bool
var scAppLockStrict atomic.Bool

var (
	scHsPrimaryOK atomic.Uint64
	scHsExtraOK   atomic.Uint64
	scHsNKOK      atomic.Uint64
	scHsRejected  atomic.Uint64
)

// AppLockHandshakeStats returns and resets per-mode handshake counters.
func AppLockHandshakeStats() (primary, extra, nk, rejected uint64) {
	return scHsPrimaryOK.Swap(0), scHsExtraOK.Swap(0), scHsNKOK.Swap(0), scHsRejected.Swap(0)
}

// scAppPrivkey returns the app static private key, or nil when none is baked (server/source build).
func scAppPrivkey() []byte {
	if len(scAppLockPrivXor) == 0 || len(scAppLockPrivPad) == 0 {
		return nil
	}
	k := make([]byte, len(scAppLockPrivXor))
	for i := range k {
		k[i] = scAppLockPrivXor[i] ^ scAppLockPrivPad[i%len(scAppLockPrivPad)]
	}
	return k
}

// scAppPubkey returns the primary app static public key (baked into both the client and the server).
func scAppPubkey() []byte { return scAppLockPub }

// scAppPubkeys returns all valid baked app static public keys (primary plus any extras).
func scAppPubkeys() [][]byte {
	var out [][]byte
	if len(scAppLockPub) == KeyLen {
		out = append(out, scAppLockPub)
	}
	for _, pub := range scAppLockExtraPubs {
		if len(pub) == KeyLen {
			out = append(out, pub)
		}
	}
	return out
}

// SetClientAppLock makes the client authenticate as the 1FTunnel app (Noise_KK). No effect
// without a baked app private key (source build).
func SetClientAppLock(on bool) { scAppLockClientOn.Store(on && len(scAppPrivkey()) == KeyLen) }

// SetServerAppLockStrict makes the server reject the anonymous NK handshake, so only the
// 1FTunnel app (verified by the app static key) is accepted. Ignored when no app key is baked.
func SetServerAppLockStrict(on bool) { scAppLockStrict.Store(on && len(scAppPubkeys()) > 0) }

// AppLockAvailable reports whether this binary can verify at least one app key (public key baked in).
func AppLockAvailable() bool { return len(scAppPubkeys()) > 0 }

// AppLockID returns the lowercase hex SHA-256 digest of the primary app static
// public key, or ("", false) when no key is baked.
func AppLockID() (string, bool) {
	pub := scAppPubkey()
	if len(pub) != KeyLen {
		return "", false
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:]), true
}

// scClientStaticKeypair returns the app static keypair for the client handshake, and true when
// the client lock is on and a keypair is baked.
func scClientStaticKeypair() (noise.DHKey, bool) {
	if !scAppLockClientOn.Load() {
		return noise.DHKey{}, false
	}
	priv := scAppPrivkey()
	pub := scAppPubkey()
	if len(priv) != KeyLen || len(pub) != KeyLen {
		return noise.DHKey{}, false
	}
	return noise.DHKey{Private: priv, Public: pub}, true
}

// scServerMode is one handshake the server tries against the first client message.
type scServerMode struct {
	pattern    noise.HandshakePattern
	appLock    bool
	peerStatic []byte
}

// scServerModes lists the modes the server accepts, app lock (Noise_KK) keys first. The anonymous
// NK handshake is included unless strict mode is on, so earlier clients keep working during a
// rollout. When no app public key is baked, only NK is possible.
func scServerModes() []scServerMode {
	var out []scServerMode
	for _, pub := range scAppPubkeys() {
		out = append(out, scServerMode{noise.HandshakeKK, true, pub})
	}
	if !scAppLockStrict.Load() {
		out = append(out, scServerMode{noise.HandshakeNK, false, nil})
	}
	if len(out) == 0 {
		out = append(out, scServerMode{noise.HandshakeNK, false, nil})
	}
	return out
}
