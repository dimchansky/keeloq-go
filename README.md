# keeloq-go

[![CI](https://github.com/dimchansky/keeloq-go/actions/workflows/ci.yml/badge.svg)](https://github.com/dimchansky/keeloq-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/dimchansky/keeloq-go.svg)](https://pkg.go.dev/github.com/dimchansky/keeloq-go)

A minimal, dependency-free Go implementation of the KeeLoq block cipher
(64-bit key, 32-bit block, 528 rounds).

> **Security warning.** KeeLoq is an obsolete cipher with practical published
> attacks: key recovery from about 2^16 known plaintexts and about 2^44.5
> encryptions (slide and meet-in-the-middle attack, Indesteege et al. 2008)
> and complete breaks of deployed systems by power analysis (Eisenbarth et
> al. 2008). Its 64-bit key and 32-bit block are far too small by
> current standards. Use this package only to interoperate with existing
> KeeLoq devices, for research or for education. **Do not use KeeLoq to
> protect new systems.**

## Installation

```sh
go get github.com/dimchansky/keeloq-go
```

The package name is `keeloq`. Go 1.19 or newer is required. There are no
dependencies outside the standard library.

## Usage

```go
package main

import (
	"fmt"

	"github.com/dimchansky/keeloq-go"
)

func main() {
	key := keeloq.Key(0x5CEC6701B79FD949)

	ciphertext := key.Encrypt(0xF741E2DB)
	fmt.Printf("%08X\n", ciphertext) // E44F4CDF

	plaintext := key.Decrypt(ciphertext)
	fmt.Printf("%08X\n", plaintext) // F741E2DB
}
```

`Key` and `Block` are plain integer types. Every value, including zero, is a
valid key or block; the methods never fail, never allocate, have no internal
state and are safe for concurrent use.

The package works on integers only. It does not define how keys or blocks are
stored as bytes; KeeLoq devices and tools differ in byte order, so convert at
the boundary of your program with `encoding/binary` in the order your data
uses (see the "bytes" example in the package documentation).

KeeLoq provides neither authentication nor integrity, and the package does not
implement any protocol built on top of the cipher (code hopping, learning
schemes, counters, serial numbers). Keys are ordinary values: the package makes
no attempt to protect or erase them in memory.

## The algorithm

The state is a 32-bit non-linear feedback shift register `y31 ... y0`; the key
register holds `k63 ... k0` (bit 0 is the least significant bit of the
integer). Encryption round `i` (`i = 0 ... 527`) computes

```
t = k[i mod 64] XOR y0 XOR y16 XOR NLF(y31, y26, y20, y9, y1)
```

shifts the state right by one and stores `t` in `y31`. `NLF` is a fixed
5-input Boolean function, given by the truth table `0x3A5C742E`: `NLF(a, b, c,
d, e)` is bit number `16a + 8b + 4c + 2d + e` of that constant.

![KeeLoq encryption: 32-bit NLFSR with taps 31, 26, 20, 9, 1 into the NLF, linear taps 16 and 0, key register rotated right](images/KeeLoq-Encryption.png)

Decryption runs the rounds backwards: it recovers the bit that each
encryption round shifted out, using the taps moved by one position
(`y30, y25, y19, y8, y0` into the NLF, `y31` and `y15` linearly) and key bits
in reverse order, starting with `k15` (used by the last encryption round,
`527 mod 64 = 15`) and rotating the key register left.

![KeeLoq decryption: 32-bit NLFSR with taps 30, 25, 19, 8, 0 into the NLF, linear taps 31 and 15, key bit 15, key register rotated left](images/KeeLoq-Decryption.png)

The diagrams are adapted versions (NLF inputs relabelled a-e, other label
changes) of the public-domain diagrams by Ruptor on Wikimedia Commons
([encryption](https://commons.wikimedia.org/wiki/File:%D0%9A%D0%BE%D0%B4%D0%B8%D1%80%D0%BE%D0%B2%D0%BA%D0%B0.png),
[decryption](https://commons.wikimedia.org/wiki/File:%D0%94%D0%B5%D0%BA%D0%BE%D0%B4%D0%B8%D1%80%D0%BE%D0%B2%D0%BA%D0%B0.png)),
which the Wikipedia article uses; in the encryption diagram the key bit used
is k0, in the decryption diagram k15, matching the code.

## Test vectors

All vectors are checked by the tests, against both the package and an
independent reference model. None of them was produced by this package.

| Key | Plaintext | Ciphertext | Source |
|---|---|---|---|
| `0x5CEC6701B79FD949` | `0xF741E2DB` | `0xE44F4CDF` | Enderlein 2010, sec. 5.2.2 |
| `0x5CEC6701B79FD949` | `0x0CA69B92` | `0xA6AC0EA2` | derived from Enderlein 2010, eqs. (5.2)-(5.4) |
| `0x5CEF6603971DD949` | `0xF741E2DB` | `0xBBB828BC` | Enderlein 2010, sec. 5.2.2, eq. (5.4) |
| `0xBEEFDEADBEEFDEAD` | `0x2000C022` | `0x054C90C2` | [leekoq](https://github.com/socram8888/leekoq) `tests.py` ("from a EG301 chip") |
| `0x0123456789ABCDEF` | `0x21EB000A` | `0xF16C47A6` | [li0ard/keeloq](https://github.com/li0ard/keeloq) tests (cross-check) |
| `0xABCDEF0123456789` | `0x7CC862BE` | `0x12345678` | [OpenProfalux](https://github.com/Isno-Open/OpenProfalux) `sim/test_keeloq.c` (cross-check) |

The second vector is not printed in Enderlein's report but follows from the
slid pair and the first vector printed there (it is listed explicitly by
[hadipourh/KeeLoq](https://github.com/hadipourh/KeeLoq)). The two vectors
marked "cross-check" were produced by third-party implementations of one
lineage (OpenProfalux validates against li0ard/keeloq) and are not
authoritative.

## Testing

```sh
go test ./...                       # known answers, differential, boundary, round trip, fuzz seeds
go test -race ./...
go test -run='^$' -fuzz='^FuzzRoundTrip$' -fuzztime=1m
go test -run='^$' -fuzz='^FuzzEncryptReference$' -fuzztime=1m
go test -run='^$' -fuzz='^FuzzDecryptReference$' -fuzztime=1m
go test -run='^$' -bench=. -benchmem -count=10 -benchtime=1s -cpu=1
```

The tests compare the package with a deliberately slow reference model
(`reference_test.go`) written directly from the published description: the
state and key are bit arrays, the key schedule is indexed rather than
rotated, the NLF is evaluated from its algebraic normal form, and decryption
is derived by solving the round equation. The plain `go test` run checks
several thousand inputs against it, including boundary patterns (all zeros,
all ones, single set and cleared bits in every position, tap positions,
rotated and periodic keys).

## References

- Wikipedia, [KeeLoq](https://en.wikipedia.org/wiki/KeeLoq).
- Microchip, AN642, *Code Hopping Decoder using a PIC16C56* (algorithm and NLF
  table; the document leaked in 2006).
- A. Bogdanov, *Attacks on the KeeLoq Block Cipher and Authentication
  Systems*, RFIDSec 2007.
- S. Indesteege, N. Keller, O. Dunkelman, E. Biham, B. Preneel,
  *A Practical Attack on KeeLoq*, EUROCRYPT 2008, LNCS 4965.
- N. T. Courtois, G. V. Bard, D. Wagner, *Algebraic and Slide Attacks on
  KeeLoq*, FSE 2008, LNCS 5086 ([IACR ePrint 2007/062](https://eprint.iacr.org/2007/062)).
- T. Eisenbarth, T. Kasper, A. Moradi, C. Paar, M. Salmasizadeh,
  M. T. M. Shalmani, *On the Power of Power Analysis in the Real World: A
  Complete Break of the KeeLoq Code Hopping Scheme*, CRYPTO 2008, LNCS 5157.
- R. R. Enderlein, *KeeLoq*, EPFL semester project (supervised by
  S. Vaudenay and P. Sepehrdad), 2010, [e7n.ch/data/e10.pdf](http://www.e7n.ch/data/e10.pdf).

## License

See [LICENSE](LICENSE).
