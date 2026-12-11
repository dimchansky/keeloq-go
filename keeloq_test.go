package keeloq_test

import (
	"fmt"
	"testing"

	"github.com/dimchansky/keeloq-go"
)

// knownAnswer is a single test vector; Source names where it was published.
type knownAnswer struct {
	Key    uint64
	Plain  uint32
	Cipher uint32
	Source string
}

// Vector sources. Nothing here was computed with this package. Provenance was
// researched in December 2026.
const (
	// srcEnderlein: R. R. Enderlein, "KeeLoq", EPFL/LASEC semester project,
	// January 2010, Section 5.2.2, p. 40, http://www.e7n.ch/data/e10.pdf
	// (checked in that PDF; SHA-256 of the file retrieved on 2026-12-11:
	// 735f87ac883a68d31c49557f07042db45481223dd28cc11207a4c38a7bb40ec8).
	// Printed there: k = 0x5cec6701b79fd949, E_k(0xf741e2db) = 0xe44f4cdf
	// (eq. 5.4).
	srcEnderlein = "Enderlein 2010, sec. 5.2.2"
	// srcEnderleinDerived: E_k(0x0CA69B92) = 0xA6AC0EA2 for the same key is
	// not printed as such. It follows from the printed slid pair (eqs.
	// 5.2-5.3: P[j] = f_k(P[i]), C[j] = f_{k>>>16}(C[i])) and E_k(P[i]) = C[i],
	// because E_k(f_k(x)) = f_{k>>>16}(E_k(x)) for the 528-round cipher. It is
	// listed explicitly in the "Test Vectors" table of
	// github.com/hadipourh/KeeLoq (README, 2019), which cites Enderlein.
	srcEnderleinDerived = "derived from Enderlein 2010, eqs. 5.2-5.4; hadipourh/KeeLoq README"
	// srcEnderleinRelated: same section, eq. (5.4): E_k'(0xf741e2db) =
	// 0xbbb828bc for the key k' = 0x5cef6603971dd949 that a SAT solver
	// returned instead of k. k' satisfies the same two 64-round relations as
	// k (TestReferenceReducedRounds) but is a different key
	// (k XOR k' = 0x0003010220820000) with a different ciphertext.
	srcEnderleinRelated = "Enderlein 2010, sec. 5.2.2, eq. (5.4)"
	// srcLeekoq: github.com/socram8888/leekoq, tests.py, commented "Test
	// vectors from a EG301 chip" (hardware-derived, third-party
	// transcription, 2019). Both 32-bit halves of the key are equal, so
	// this vector cannot detect a key rotation of the wrong width.
	srcLeekoq = "leekoq tests.py (EG301 chip)"
	// srcLi0ard: github.com/li0ard/keeloq, tests/index.test.ts, test
	// "KeeloqImpl / Simple learning" (hop_raw 0x21eb000a -> hop 0xf16c47a6).
	// Produced by that third-party implementation: a cross-check, not an
	// authoritative vector.
	srcLi0ard = "li0ard/keeloq tests (third-party implementation)"
	// srcOpenProfalux: github.com/Isno-Open/OpenProfalux, sim/test_keeloq.c
	// (keeloq_decrypt(0x12345678, 0xabcdef0123456789) == 0x7CC862BE).
	// That file states that it validates its implementation against
	// li0ard/keeloq, so srcLi0ard and srcOpenProfalux are one implementation
	// lineage, not two independent ones. A cross-check only.
	srcOpenProfalux = "OpenProfalux sim/test_keeloq.c (li0ard lineage)"
)

var knownAnswers = []knownAnswer{
	{Key: 0x5CEC6701B79FD949, Plain: 0xF741E2DB, Cipher: 0xE44F4CDF, Source: srcEnderlein},
	{Key: 0x5CEC6701B79FD949, Plain: 0x0CA69B92, Cipher: 0xA6AC0EA2, Source: srcEnderleinDerived},
	{Key: 0x5CEF6603971DD949, Plain: 0xF741E2DB, Cipher: 0xBBB828BC, Source: srcEnderleinRelated},
	{Key: 0xBEEFDEADBEEFDEAD, Plain: 0x2000C022, Cipher: 0x054C90C2, Source: srcLeekoq},
	{Key: 0x0123456789ABCDEF, Plain: 0x21EB000A, Cipher: 0xF16C47A6, Source: srcLi0ard},
	{Key: 0xABCDEF0123456789, Plain: 0x7CC862BE, Cipher: 0x12345678, Source: srcOpenProfalux},
}

// TestReferenceReducedRounds checks the reference model against published
// 64-round relations. Enderlein 2010, sec. 5.2.2, eqs. (5.2)-(5.3), p. 40,
// gives a slid pair for key k = 0x5CEC6701B79FD949: the first 64 rounds map
// P[i] = 0xF741E2DB to P[j] = 0x0CA69B92, and 64 rounds that start at key bit
// 16 (k rotated right by 16, because 528 mod 64 = 16) map C[i] = 0xE44F4CDF
// to C[j] = 0xA6AC0EA2. The related key k' = 0x5CEF6603971DD949 satisfies
// both relations too. This anchors the round function and key schedule of
// the reference independently of the round count.
func TestReferenceReducedRounds(t *testing.T) {
	const pi, pj, ci, cj = 0xF741E2DB, 0x0CA69B92, 0xE44F4CDF, 0xA6AC0EA2
	rotr16 := func(k uint64) uint64 { return k>>16 | k<<48 }
	for _, c := range []struct {
		key    uint64
		source string
	}{{0x5CEC6701B79FD949, srcEnderlein}, {0x5CEF6603971DD949, srcEnderleinRelated}} {
		k := c.key
		if got := refEncryptRounds(k, pi, 64); got != pj {
			t.Errorf("refEncryptRounds(key=0x%016X, 0x%08X, 64) = 0x%08X, want 0x%08X [%s]",
				k, uint32(pi), got, uint32(pj), c.source)
		}
		if got := refDecryptRounds(k, pj, 64); got != pi {
			t.Errorf("refDecryptRounds(key=0x%016X, 0x%08X, 64) = 0x%08X, want 0x%08X [%s]",
				k, uint32(pj), got, uint32(pi), c.source)
		}
		if got := refEncryptRounds(rotr16(k), ci, 64); got != cj {
			t.Errorf("refEncryptRounds(key=0x%016X rotated right by 16, 0x%08X, 64) = 0x%08X, want 0x%08X [%s]",
				k, uint32(ci), got, uint32(cj), c.source)
		}
	}
}

func TestEncryptKnownAnswers(t *testing.T) {
	for _, v := range knownAnswers {
		if got := uint32(keeloq.Key(v.Key).Encrypt(keeloq.Block(v.Plain))); got != v.Cipher {
			t.Errorf("Encrypt(key=0x%016X, plaintext=0x%08X) = 0x%08X, want 0x%08X [%s]",
				v.Key, v.Plain, got, v.Cipher, v.Source)
		}
	}
}

func TestDecryptKnownAnswers(t *testing.T) {
	for _, v := range knownAnswers {
		if got := uint32(keeloq.Key(v.Key).Decrypt(keeloq.Block(v.Cipher))); got != v.Plain {
			t.Errorf("Decrypt(key=0x%016X, ciphertext=0x%08X) = 0x%08X, want 0x%08X [%s]",
				v.Key, v.Cipher, got, v.Plain, v.Source)
		}
	}
}

// TestReferenceKnownAnswers validates the reference model itself against the
// known answers, so that the differential tests below compare against
// something that is anchored to published data.
func TestReferenceKnownAnswers(t *testing.T) {
	for _, v := range knownAnswers {
		if got := refEncrypt(v.Key, v.Plain); got != v.Cipher {
			t.Errorf("refEncrypt(key=0x%016X, plaintext=0x%08X) = 0x%08X, want 0x%08X [%s]",
				v.Key, v.Plain, got, v.Cipher, v.Source)
		}
		if got := refDecrypt(v.Key, v.Cipher); got != v.Plain {
			t.Errorf("refDecrypt(key=0x%016X, ciphertext=0x%08X) = 0x%08X, want 0x%08X [%s]",
				v.Key, v.Cipher, got, v.Plain, v.Source)
		}
	}
}

// TestReferenceNLFMatchesTruthTable checks that the algebraic normal form used
// by the reference equals the published truth table 0x3A5C742E, where bit
// number (16*a + 8*b + 4*c + 2*d + e) of the table is NLF(a, b, c, d, e).
func TestReferenceNLFMatchesTruthTable(t *testing.T) {
	const publishedTable = 0x3A5C742E
	for x := 0; x < 32; x++ {
		a, b, c, d, e := uint8(x>>4&1), uint8(x>>3&1), uint8(x>>2&1), uint8(x>>1&1), uint8(x&1)
		want := uint8(uint32(publishedTable) >> uint(x) & 1)
		if got := refNLF(a, b, c, d, e); got != want {
			t.Errorf("refNLF(%d, %d, %d, %d, %d) = %d, want %d (bit %d of 0x%08X)",
				a, b, c, d, e, got, want, x, publishedTable)
		}
	}
}

// splitMix64 is a tiny deterministic generator (Steele, Lea, Flood, 2014).
// It is used instead of math/rand so that the generated inputs do not depend
// on the Go version.
type splitMix64 uint64

func (s *splitMix64) next() uint64 {
	*s += 0x9E3779B97F4A7C15
	z := uint64(*s)
	z = (z ^ z>>30) * 0xBF58476D1CE4E5B9
	z = (z ^ z>>27) * 0x94D049BB133111EB
	return z ^ z>>31
}

// pair is one differential test input. Name describes how it was generated so
// that a failure can be traced back without re-running the generator.
type pair struct {
	Name  string
	Key   uint64
	Block uint32
}

const randomPairs = 4096

// randomTestPairs returns randomPairs reproducible pseudo-random pairs.
func randomTestPairs() []pair {
	const seed = 0x4B45454C4F512D47 // "KEELOQ-G"
	rng := splitMix64(seed)
	pairs := make([]pair, 0, randomPairs)
	for i := 0; i < randomPairs; i++ {
		key := rng.next()
		block := uint32(rng.next() >> 32)
		pairs = append(pairs, pair{Name: fmt.Sprintf("random[seed=0x%016X,i=%d]", uint64(seed), i), Key: key, Block: block})
	}
	return pairs
}

type pattern64 struct {
	Name  string
	Value uint64
}

type pattern32 struct {
	Name  string
	Value uint32
}

// boundaryKeys returns key patterns that stress the key schedule. Round i
// uses key bit i mod 64, so 528 rounds use bits 0..15 nine times and bits
// 16..63 eight times; decryption starts with bit 15. Single-bit keys and
// single-cleared-bit keys therefore exercise the use of every key bit
// position in isolation; a wrong bit order or rotation direction changes the
// result for most of them.
func boundaryKeys() []pattern64 {
	keys := []pattern64{
		{"zero", 0},
		{"ones", ^uint64(0)},
		{"alternating-0101", 0x5555555555555555},
		{"alternating-1010", 0xAAAAAAAAAAAAAAAA},
		{"lsb+msb", 1<<63 | 1},
		{"low-half", 0x00000000FFFFFFFF},
		{"high-half", 0xFFFFFFFF00000000},
		{"bits-0-15", 0x000000000000FFFF},  // used nine times in 528 rounds
		{"bits-16-63", 0xFFFFFFFFFFFF0000}, // used eight times
		{"nibbles", 0x0123456789ABCDEF},
		{"nibbles-reversed", 0xFEDCBA9876543210},
		// Periodic keys: a key schedule bug that preserves the period (for
		// example a rotation of the wrong width) is invisible to them, so they
		// are paired with the aperiodic patterns above and below.
		{"period-16", 0x1234123412341234},
		{"period-32", 0x89ABCDEF89ABCDEF},
	}
	for i := 0; i < 64; i++ {
		keys = append(keys,
			pattern64{fmt.Sprintf("set-bit-%d", i), 1 << uint(i)},
			pattern64{fmt.Sprintf("cleared-bit-%d", i), ^(uint64(1) << uint(i))})
	}
	return keys
}

// boundaryBlocks returns block patterns. Besides the generic patterns, it
// contains blocks with exactly the bits that feed the round function: the
// encryption NLF taps y_31, y_26, y_20, y_9, y_1 and linear taps y_16, y_0,
// and the corresponding decryption taps y_30, y_25, y_19, y_8, y_0 and
// y_31, y_15.
func boundaryBlocks() []pattern32 {
	blocks := []pattern32{
		{"zero", 0},
		{"ones", ^uint32(0)},
		{"alternating-0101", 0x55555555},
		{"alternating-1010", 0xAAAAAAAA},
		{"lsb+msb", 1<<31 | 1},
		{"low-half", 0x0000FFFF},
		{"high-half", 0xFFFF0000},
		{"encrypt-nlf-taps", 1<<31 | 1<<26 | 1<<20 | 1<<9 | 1<<1},
		{"encrypt-linear-taps", 1<<16 | 1<<0},
		{"decrypt-nlf-taps", 1<<30 | 1<<25 | 1<<19 | 1<<8 | 1<<0},
		{"decrypt-linear-taps", 1<<31 | 1<<15},
		{"nibbles", 0x89ABCDEF},
	}
	for i := 0; i < 32; i++ {
		blocks = append(blocks,
			pattern32{fmt.Sprintf("set-bit-%d", i), 1 << uint(i)},
			pattern32{fmt.Sprintf("cleared-bit-%d", i), ^(uint32(1) << uint(i))})
	}
	return blocks
}

// boundaryTestPairs combines every boundary key with a few fixed blocks and
// every boundary block with a few fixed keys. Each pattern is thus checked in
// both roles against several partners without building the full Cartesian
// product, which would add cost but no new kind of input: the random pairs
// already cover arbitrary combinations.
func boundaryTestPairs() []pair {
	partnerBlocks := []pattern32{
		{"zero", 0}, {"ones", ^uint32(0)}, {"alternating-0101", 0x55555555}, {"kat-plain", 0xF741E2DB},
	}
	partnerKeys := []pattern64{
		{"zero", 0}, {"ones", ^uint64(0)}, {"alternating-0101", 0x5555555555555555}, {"kat-key", 0x5CEC6701B79FD949},
	}
	var pairs []pair
	for _, k := range boundaryKeys() {
		for _, b := range partnerBlocks {
			pairs = append(pairs, pair{Name: "key:" + k.Name + "/block:" + b.Name, Key: k.Value, Block: b.Value})
		}
	}
	for _, b := range boundaryBlocks() {
		for _, k := range partnerKeys {
			pairs = append(pairs, pair{Name: "key:" + k.Name + "/block:" + b.Name, Key: k.Value, Block: b.Value})
		}
	}
	return pairs
}

// keyRotationPairs uses all 64 rotations of one key with a fixed block. Rotated
// keys only differ in which key bit is used in which round, so these pairs
// target errors in the order in which key bits are consumed.
func keyRotationPairs() []pair {
	const key, block = 0x5CEC6701B79FD949, 0x0CA69B92
	pairs := make([]pair, 0, 64)
	for r := 0; r < 64; r++ {
		rotated := uint64(key)>>uint(r) | uint64(key)<<uint(64-r)
		pairs = append(pairs, pair{Name: fmt.Sprintf("key-rotated-right-%d", r), Key: rotated, Block: block})
	}
	return pairs
}

// testPairFamilies groups the differential inputs. Each family is a separate
// subtest, so a failure report names the kind of input that exposed it.
var testPairFamilies = []struct {
	Name  string
	Pairs func() []pair
}{
	{"boundary", boundaryTestPairs},
	{"key-rotations", keyRotationPairs},
	{"random", randomTestPairs},
}

func allTestPairs() []pair {
	var pairs []pair
	for _, f := range testPairFamilies {
		pairs = append(pairs, f.Pairs()...)
	}
	return pairs
}

// maxReported limits the failures reported per subtest, so that a systematic
// defect does not print thousands of lines; the total is still reported.
const maxReported = 10

// failureLog reports up to maxReported failures and counts the rest.
type failureLog struct {
	t *testing.T
	n int
}

func (l *failureLog) errorf(format string, args ...interface{}) {
	l.t.Helper()
	l.n++
	if l.n <= maxReported {
		l.t.Errorf(format, args...)
	}
}

func (l *failureLog) summary() {
	l.t.Helper()
	if l.n > maxReported {
		l.t.Errorf("... %d failures in total (only the first %d shown)", l.n, maxReported)
	}
}

// TestEncryptMatchesReference is the differential test for encryption: the
// block of each pair is used as plaintext.
func TestEncryptMatchesReference(t *testing.T) {
	for _, f := range testPairFamilies {
		t.Run(f.Name, func(t *testing.T) {
			log := failureLog{t: t}
			for _, p := range f.Pairs() {
				want := refEncrypt(p.Key, p.Block)
				if got := uint32(keeloq.Key(p.Key).Encrypt(keeloq.Block(p.Block))); got != want {
					log.errorf("%s: Encrypt(key=0x%016X, plaintext=0x%08X) = 0x%08X, reference 0x%08X",
						p.Name, p.Key, p.Block, got, want)
				}
			}
			log.summary()
		})
	}
}

// TestDecryptMatchesReference is the differential test for decryption: the
// block of each pair is used as ciphertext, so decryption is checked on its
// own inputs rather than only on outputs of Encrypt.
func TestDecryptMatchesReference(t *testing.T) {
	for _, f := range testPairFamilies {
		t.Run(f.Name, func(t *testing.T) {
			log := failureLog{t: t}
			for _, p := range f.Pairs() {
				want := refDecrypt(p.Key, p.Block)
				if got := uint32(keeloq.Key(p.Key).Decrypt(keeloq.Block(p.Block))); got != want {
					log.errorf("%s: Decrypt(key=0x%016X, ciphertext=0x%08X) = 0x%08X, reference 0x%08X",
						p.Name, p.Key, p.Block, got, want)
				}
			}
			log.summary()
		})
	}
}

// TestRoundTrip checks that Decrypt inverts Encrypt and Encrypt inverts
// Decrypt for every test pair (KeeLoq is a permutation of 32-bit blocks for
// every key).
func TestRoundTrip(t *testing.T) {
	log := failureLog{t: t}
	for _, p := range allTestPairs() {
		if got := uint32(keeloq.Key(p.Key).Decrypt(keeloq.Key(p.Key).Encrypt(keeloq.Block(p.Block)))); got != p.Block {
			log.errorf("%s: Decrypt(Encrypt(0x%08X)) = 0x%08X with key 0x%016X", p.Name, p.Block, got, p.Key)
		}
		if got := uint32(keeloq.Key(p.Key).Encrypt(keeloq.Key(p.Key).Decrypt(keeloq.Block(p.Block)))); got != p.Block {
			log.errorf("%s: Encrypt(Decrypt(0x%08X)) = 0x%08X with key 0x%016X", p.Name, p.Block, got, p.Key)
		}
	}
	log.summary()
}

// TestReferenceRoundTripAllRoundCounts checks that the reference decryption
// inverts the reference encryption for every round count from 0 to 528, so
// that the inversion is correct round by round and not only for the full
// cipher.
func TestReferenceRoundTripAllRoundCounts(t *testing.T) {
	const key, block = 0x5CEC6701B79FD949, 0xF741E2DB
	for rounds := 0; rounds <= 528; rounds++ {
		c := refEncryptRounds(key, block, rounds)
		if got := refDecryptRounds(key, c, rounds); got != block {
			t.Errorf("rounds=%d: refDecryptRounds(key=0x%016X, refEncryptRounds(0x%08X)=0x%08X) = 0x%08X",
				rounds, uint64(key), uint32(block), c, got)
		}
	}
}

// TestReferenceRoundTrip checks that the reference decryption inverts the
// reference encryption, independently of the production code.
func TestReferenceRoundTrip(t *testing.T) {
	for _, p := range boundaryTestPairs() {
		if got := refDecrypt(p.Key, refEncrypt(p.Key, p.Block)); got != p.Block {
			t.Errorf("%s: refDecrypt(refEncrypt(0x%08X)) = 0x%08X with key 0x%016X", p.Name, p.Block, got, p.Key)
		}
	}
}

// TestNoAllocations checks that Encrypt and Decrypt never allocate.
func TestNoAllocations(t *testing.T) {
	key, block := keeloq.Key(0x5CEC6701B79FD949), keeloq.Block(0xF741E2DB)
	if n := testing.AllocsPerRun(100, func() { block = key.Encrypt(block) }); n != 0 {
		t.Errorf("Encrypt allocates %v times per call, want 0", n)
	}
	if n := testing.AllocsPerRun(100, func() { block = key.Decrypt(block) }); n != 0 {
		t.Errorf("Decrypt allocates %v times per call, want 0", n)
	}
}

// addFuzzSeeds adds known answers and boundary patterns as (key, block)
// seeds. They overlap with the differential inputs on purpose: under plain
// `go test` they add little, but they are the starting corpus from which
// fuzzing mutates. For each known answer both the plaintext and the ciphertext are
// added, so that the seeds are meaningful for both directions.
func addFuzzSeeds(f *testing.F) {
	for _, v := range knownAnswers {
		f.Add(v.Key, v.Plain)
		f.Add(v.Key, v.Cipher)
	}
	for _, p := range boundaryTestPairs() {
		f.Add(p.Key, p.Block)
	}
	for _, p := range keyRotationPairs() {
		f.Add(p.Key, p.Block)
	}
}

// FuzzRoundTrip checks that encryption and decryption are mutually inverse in
// both directions and deterministic: repeating an operation on the same Key
// variable after other operations gives the same result. (The key cannot be
// modified by the methods, which have value receivers; the final comparison
// is only a cheap guard.)
func FuzzRoundTrip(f *testing.F) {
	addFuzzSeeds(f)
	f.Fuzz(func(t *testing.T, k uint64, b uint32) {
		key, block := keeloq.Key(k), keeloq.Block(b)

		c := key.Encrypt(block)
		if p := key.Decrypt(c); p != block {
			t.Fatalf("Decrypt(key=0x%016X, Encrypt(0x%08X)=0x%08X) = 0x%08X", k, b, c, p)
		}
		p := key.Decrypt(block)
		if c := key.Encrypt(p); c != block {
			t.Fatalf("Encrypt(key=0x%016X, Decrypt(0x%08X)=0x%08X) = 0x%08X", k, b, p, c)
		}
		if c2 := key.Encrypt(block); c2 != c {
			t.Fatalf("Encrypt(key=0x%016X, plaintext=0x%08X) not deterministic: 0x%08X then 0x%08X", k, b, c, c2)
		}
		if p2 := key.Decrypt(block); p2 != p {
			t.Fatalf("Decrypt(key=0x%016X, ciphertext=0x%08X) not deterministic: 0x%08X then 0x%08X", k, b, p, p2)
		}
		if uint64(key) != k {
			t.Fatalf("key changed from 0x%016X to 0x%016X", k, uint64(key))
		}
	})
}

// FuzzEncryptReference compares encryption with the reference model.
func FuzzEncryptReference(f *testing.F) {
	addFuzzSeeds(f)
	f.Fuzz(func(t *testing.T, key uint64, plaintext uint32) {
		want := refEncrypt(key, plaintext)
		if got := uint32(keeloq.Key(key).Encrypt(keeloq.Block(plaintext))); got != want {
			t.Fatalf("Encrypt(key=0x%016X, plaintext=0x%08X) = 0x%08X, reference 0x%08X", key, plaintext, got, want)
		}
	})
}

// FuzzDecryptReference compares decryption with the reference model.
func FuzzDecryptReference(f *testing.F) {
	addFuzzSeeds(f)
	f.Fuzz(func(t *testing.T, key uint64, ciphertext uint32) {
		want := refDecrypt(key, ciphertext)
		if got := uint32(keeloq.Key(key).Decrypt(keeloq.Block(ciphertext))); got != want {
			t.Fatalf("Decrypt(key=0x%016X, ciphertext=0x%08X) = 0x%08X, reference 0x%08X", key, ciphertext, got, want)
		}
	})
}
