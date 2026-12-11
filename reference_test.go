package keeloq_test

// This file contains a deliberately slow, independent reference model of the
// KeeLoq block cipher. It exists only to check the production implementation
// and is compiled only into tests.
//
// It is written from the published mathematical description, not from the
// production code. The places below were checked against the documents:
//
//   - R. R. Enderlein, "KeeLoq", EPFL semester project, 2010, Section 1,
//     eqs. (1.7)-(1.9): round function, NLF truth table 0x3A5C742E with input
//     a (MSB) ... e (LSB), and its algebraic normal form;
//     http://www.e7n.ch/data/e10.pdf.
//   - S. Indesteege, N. Keller, O. Dunkelman, E. Biham, B. Preneel,
//     "A Practical Attack on KeeLoq", EUROCRYPT 2008, LNCS 4965, Section 2,
//     eqs. (1)-(3): encryption round, NLF, decryption round.
//   - N. T. Courtois, G. V. Bard, D. Wagner, "Algebraic and Slide Attacks on
//     KeeLoq", FSE 2008 (IACR ePrint 2007/062), Section 2: the NLF as the
//     i-th bit of 0x3A5C742E with i = 16a+8b+4c+2d+e, and the same ANF.
//
// In that description the 32-bit state is y_31 ... y_0 and the 64-bit key is
// k_63 ... k_0 (index 0 is the least significant bit of the integer). Round i
// (i = 0 .. 527) of encryption computes
//
//	t = k_{i mod 64} XOR y_0 XOR y_16 XOR NLF(y_31, y_26, y_20, y_9, y_1)
//
// and shifts the state one position towards y_0, inserting t as the new y_31.
//
// To reduce the chance that the reference and the production code share a
// mistake, the reference differs from the production code in every
// representational choice:
//
//   - state and key are arrays of individual bits, not machine words;
//   - integer <-> bit conversion uses division and multiplication by two, not
//     shifts and masks;
//   - the key is never rotated: round i reads key bit i mod 64 directly;
//   - the NLF is evaluated from its algebraic normal form, not from the
//     32-bit truth table (TestReferenceNLFMatchesTruthTable checks that the
//     two published forms agree);
//   - decryption is obtained by solving the encryption round equation for the
//     bit that was shifted out, running the rounds backwards (i = 527 .. 0),
//     instead of using a separate set of "decryption taps".
//
// Nothing in this file refers to identifiers of package keeloq.

const refRounds = 528

// refNLF is the KeeLoq non-linear function in algebraic normal form, with
// inputs a = y_31, b = y_26, c = y_20, d = y_9, e = y_1 (Enderlein eq. 1.9;
// Courtois, Bard, Wagner, Section 2). All arguments and the result are 0 or 1.
func refNLF(a, b, c, d, e uint8) uint8 {
	return d ^ e ^
		(a & c) ^ (a & e) ^ (b & c) ^ (b & e) ^ (c & d) ^ (d & e) ^
		(a & d & e) ^ (a & c & e) ^ (a & b & d) ^ (a & b & c)
}

// refKeyBits returns the bits of key, element j being k_j.
func refKeyBits(key uint64) [64]uint8 {
	var k [64]uint8
	for j := 0; j < 64; j++ {
		k[j] = uint8(key % 2)
		key /= 2
	}
	return k
}

// refStateBits returns the bits of block, element j being y_j.
func refStateBits(block uint32) [32]uint8 {
	var y [32]uint8
	for j := 0; j < 32; j++ {
		y[j] = uint8(block % 2)
		block /= 2
	}
	return y
}

// refStateValue is the inverse of refStateBits.
func refStateValue(y [32]uint8) uint32 {
	var v uint32
	for j := 31; j >= 0; j-- {
		v = v*2 + uint32(y[j])
	}
	return v
}

// refEncrypt encrypts plaintext with key by applying the round equation
// literally 528 times.
func refEncrypt(key uint64, plaintext uint32) uint32 {
	return refEncryptRounds(key, plaintext, refRounds)
}

// refDecrypt inverts refEncrypt.
func refDecrypt(key uint64, ciphertext uint32) uint32 {
	return refDecryptRounds(key, ciphertext, refRounds)
}

// refEncryptRounds applies the first rounds rounds of encryption. Reduced
// round counts are used only to check the reference against published
// reduced-round values.
func refEncryptRounds(key uint64, plaintext uint32, rounds int) uint32 {
	k := refKeyBits(key)
	y := refStateBits(plaintext)
	for i := 0; i < rounds; i++ {
		t := k[i%64] ^ y[0] ^ y[16] ^ refNLF(y[31], y[26], y[20], y[9], y[1])
		var next [32]uint8
		for j := 0; j < 31; j++ {
			next[j] = y[j+1]
		}
		next[31] = t
		y = next
	}
	return refStateValue(y)
}

// refDecryptRounds inverts refEncryptRounds round by round. If z is the state after
// encryption round i and y the state before it, then z_j = y_{j+1} for
// j < 31, so y_1 .. y_31 are known immediately, and y_0 is the only unknown
// in z_31 = k_i XOR y_0 XOR y_16 XOR NLF(y_31, y_26, y_20, y_9, y_1).
func refDecryptRounds(key uint64, ciphertext uint32, rounds int) uint32 {
	k := refKeyBits(key)
	z := refStateBits(ciphertext)
	for i := rounds - 1; i >= 0; i-- {
		var y [32]uint8
		for j := 1; j < 32; j++ {
			y[j] = z[j-1]
		}
		y[0] = z[31] ^ k[i%64] ^ y[16] ^ refNLF(y[31], y[26], y[20], y[9], y[1])
		z = y
	}
	return refStateValue(z)
}
