package keeloq_test

import (
	"testing"

	"github.com/dimchansky/keeloq-go"
)

// Benchmark methodology:
//
//   - latency: a chain of dependent calls, the output block of one call being
//     the input of the next, with a fixed key. It measures the time of one call
//     when nothing can overlap with it.
//   - throughput (independent inputs): independent calls over 256 precomputed
//     (key, block) pairs, indexed by i&255, results XOR-folded into an
//     accumulator. Inputs vary in both key and block. Because a call is a long
//     serial chain of 528 rounds, little overlap between consecutive calls is
//     possible, so this variant is expected to be close to latency; it mainly
//     checks that the cost does not depend on the input values. (With gc
//     1.19-1.27 the methods are not inlined: inlining cost 87 and 89 against
//     a budget of 80, reported by -gcflags=-m=2. This is a compiler
//     observation, not something the benchmarks rely on.)
//
// Inputs are generated before the timer is reset and are not compile-time
// constants; results are stored in package-level sinks after the loop, so the
// calls cannot be removed or hoisted by the compiler. The loop uses b.N (not
// b.Loop, which needs Go 1.24) so that the same code runs on Go 1.19.

const benchPairs = 256 // power of two: the index is i & (benchPairs-1)

var (
	benchKey   = keeloq.Key(0x5CEC6701B79FD949)
	benchBlock = keeloq.Block(0xF741E2DB)
	blockSink  keeloq.Block
)

type benchInput struct {
	keys   [benchPairs]keeloq.Key
	blocks [benchPairs]keeloq.Block
}

func newBenchInput() *benchInput {
	rng := splitMix64(0x42454E43484B4559) // "BENCHKEY"
	in := new(benchInput)
	for i := range in.keys {
		in.keys[i] = keeloq.Key(rng.next())
		in.blocks[i] = keeloq.Block(rng.next() >> 32)
	}
	return in
}

func BenchmarkEncrypt(b *testing.B) {
	b.Run("latency", func(b *testing.B) {
		key, block := benchKey, benchBlock
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			block = key.Encrypt(block)
		}
		blockSink = block
	})
	b.Run("throughput", func(b *testing.B) {
		in := newBenchInput()
		var acc keeloq.Block
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			j := i & (benchPairs - 1)
			acc ^= in.keys[j].Encrypt(in.blocks[j])
		}
		blockSink = acc
	})
}

func BenchmarkDecrypt(b *testing.B) {
	b.Run("latency", func(b *testing.B) {
		key, block := benchKey, benchBlock
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			block = key.Decrypt(block)
		}
		blockSink = block
	})
	b.Run("throughput", func(b *testing.B) {
		in := newBenchInput()
		var acc keeloq.Block
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			j := i & (benchPairs - 1)
			acc ^= in.keys[j].Decrypt(in.blocks[j])
		}
		blockSink = acc
	})
}
