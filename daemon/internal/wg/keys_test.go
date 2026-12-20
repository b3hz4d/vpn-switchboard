package wg

import (
	"crypto/rand"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/device"
)

type randReader struct{}

func (randReader) Read(p []byte) (int, error) { return rand.Read(p) }

func publicKey(k device.NoisePrivateKey) [32]byte {
	var pub [32]byte
	out, _ := curve25519.X25519(k[:], curve25519.Basepoint)
	copy(pub[:], out)
	return pub
}
