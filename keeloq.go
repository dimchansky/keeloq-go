package keeloq

import "math/bits"

// Notation follows the published description of KeeLoq (Bogdanov 2007;
// Indesteege et al. 2008): the state is the 32-bit register y_31 ... y_0 and
// the key is k_63 ... k_0, where bit i is the bit of the integer with value
// 2^i (bit 0 is the least significant bit).

const (
	// nlfTruthTable is the KeeLoq non-linear function NLF(a, b, c, d, e), a
	// balanced Boolean function of five bits, stored as a truth table: its
	// value is bit (16a + 8b + 4c + 2d + e) of this constant. It is the only
	// non-linear part of the cipher.
	nlfTruthTable = uint32(0x3A5C742E)

	// rounds is the number of rounds. The key schedule simply rotates the
	// key, so round i uses key bit i mod 64. Since 528 = 8*64 + 16, bits
	// 0..15 are used nine times and the others eight times.
	rounds = 528
)

// Key is a 64-bit (8-byte) KeeLoq key. Encryption round i uses bit
// i mod 64 of the key, bit i being the bit with value 2^i. Every value,
// including zero, is a valid key.
type Key uint64

// Block is a 32-bit (4-byte) KeeLoq plaintext or ciphertext block. Every
// value, including zero, is a valid block.
type Block uint32

// Encrypt returns the encryption of the plaintext block under key.
//
// It is deterministic, does not allocate and does not modify key.
func (key Key) Encrypt(block Block) Block {
	y, k := uint32(block), uint64(key)
	for i := 0; i < rounds; i++ {
		// Round i computes
		//   t = k_{i mod 64} ^ y_0 ^ y_16 ^ NLF(y_31, y_26, y_20, y_9, y_1)
		// and shifts the state right, inserting t as the new y_31.
		//
		// NLF input: y_31, y_26, y_20, y_9, y_1 moved to bits 4..0.
		nlfIndex := (y>>1)&1 | (y>>8)&2 | (y>>18)&4 | (y>>23)&8 | (y>>27)&16

		// Only bit 0 of feedback is t; the bits above it are garbage that
		// the shift by 31 below discards, so no mask is needed. The NLF
		// term is written last: the gc compiler keeps the left-to-right
		// grouping of the XORs (observed with Go 1.19.13 and 1.27.3), and
		// this order measured faster on Apple M1 than with the NLF term
		// first (presumably because the NLF lookup is the longest chain,
		// but that is not established). The key register is rotated right
		// every round, so k_{i mod 64} is always its bit 0.
		feedback := (y >> 16) ^ y ^ uint32(k) ^ (nlfTruthTable >> nlfIndex)

		y = feedback<<31 | y>>1
		k = bits.RotateLeft64(k, -1)
	}
	return Block(y)
}

// Decrypt returns the decryption of the ciphertext block under key, the
// inverse of Encrypt: key.Decrypt(key.Encrypt(b)) == b for every b.
//
// It is deterministic, does not allocate and does not modify key.
func (key Key) Decrypt(block Block) Block {
	y, k := uint32(block), uint64(key)
	for i := 0; i < rounds; i++ {
		// Decryption undoes encryption rounds 527, 526, ..., 0. Let y be the
		// state before an encryption round and y' the state after it. Every
		// bit has moved one position down (y'_j = y_{j+1}) and the inserted
		// bit is y'_31 = t, so the old y_0, which was shifted out, is
		//   y_0 = t ^ k_j ^ y_16 ^ NLF(y_31, y_26, y_20, y_9, y_1)
		//       = y'_31 ^ y'_15 ^ k_j ^ NLF(y'_30, y'_25, y'_19, y'_8, y'_0)
		// with j = (527 - i) mod 64. Below, y holds y'; the state is shifted
		// left to put the recovered bit back at the bottom.
		//
		// NLF input: y_30, y_25, y_19, y_8, y_0 moved to bits 4..0.
		nlfIndex := y&1 | (y>>7)&2 | (y>>17)&4 | (y>>22)&8 | (y>>26)&16

		// The last encryption round used k_{527 mod 64} = k_15, so the key
		// register is read at bit 15 and rotated left every round, which
		// visits k_15, k_14, ..., k_0, k_63, ... as required. The result is
		// ORed into bit 0, so here the mask is needed. The NLF term is XORed
		// last, as in Encrypt; this order measured faster (see Encrypt).
		feedback := ((y >> 31) ^ (y >> 15) ^ uint32(k>>15) ^ (nlfTruthTable >> nlfIndex)) & 1

		y = y<<1 | feedback
		k = bits.RotateLeft64(k, 1)
	}
	return Block(y)
}
