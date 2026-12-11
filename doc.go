// Package keeloq implements the obsolete KeeLoq block cipher: a 32-bit block
// cipher with a 64-bit key and 528 rounds, used in remote keyless entry systems
// and garage door openers.
//
// # Security
//
// KeeLoq is obsolete and must not be used to protect new systems. Its key
// and block are far too small by current standards, and practical attacks
// are published: key recovery from about 2^16 known plaintexts and about
// 2^44.5 KeeLoq encryptions by a slide and meet-in-the-middle attack
// (Indesteege et al., EUROCRYPT 2008), algebraic and slide attacks from
// about 2^16 known plaintexts (Courtois, Bard, Wagner, FSE 2008), and
// complete breaks of deployed systems by power analysis (Eisenbarth et al.,
// CRYPTO 2008). This package exists to interoperate with existing devices
// and for research and education.
//
// The cipher alone provides neither authentication nor integrity, and this
// package implements no protocol built on top of it (code hopping, key
// derivation or "learning" schemes, counters). Keys are ordinary integer
// values; the package does not protect them in memory and cannot erase
// copies made by the Go runtime. No claim is made that the code runs in
// constant time.
//
// # Usage
//
// A [Key] encrypts and decrypts a [Block]:
//
//	key := keeloq.Key(0x5CEC6701B79FD949)
//	c := key.Encrypt(0xF741E2DB) // 0xE44F4CDF
//	p := key.Decrypt(c)          // 0xF741E2DB
//
// Every value of Key and Block, including zero, is valid, so the methods have
// no error results. They are deterministic, do not allocate, keep no state
// between calls and do not modify the key (it is passed by value), so they are
// safe to call concurrently from multiple goroutines.
//
// # Bit numbering and byte order
//
// Bit i of a Key or Block is the bit with value 2^i of the integer (bit 0 is
// the least significant bit). In the notation of the papers below the state
// is y_31 ... y_0 and the key k_63 ... k_0. Encryption round i uses key bit
// k_{i mod 64}. The
// package defines no byte representation: devices and documents differ in how
// they store keys and blocks, so callers convert between bytes and integers
// themselves, for example with encoding/binary in the byte order their data
// uses.
//
// # References
//
//   - Microchip, AN642, Code Hopping Decoder using a PIC16C56.
//   - A. Bogdanov, Attacks on the KeeLoq Block Cipher and Authentication
//     Systems, RFIDSec 2007.
//   - S. Indesteege, N. Keller, O. Dunkelman, E. Biham, B. Preneel, A Practical
//     Attack on KeeLoq, EUROCRYPT 2008.
//   - N. T. Courtois, G. V. Bard, D. Wagner, Algebraic and Slide Attacks on
//     KeeLoq, FSE 2008.
//   - T. Eisenbarth et al., On the Power of Power Analysis in the Real World: A
//     Complete Break of the KeeLoq Code Hopping Scheme, CRYPTO 2008.
//   - R. R. Enderlein, KeeLoq, EPFL semester project, 2010 (source of three of
//     the test vectors; the README lists all vectors and their sources).
package keeloq
