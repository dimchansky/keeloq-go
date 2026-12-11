package keeloq_test

import (
	"encoding/binary"
	"fmt"

	"github.com/dimchansky/keeloq-go"
)

func ExampleKey_Encrypt() {
	key := keeloq.Key(0x5CEC6701B79FD949)
	ciphertext := key.Encrypt(0xF741E2DB)
	fmt.Printf("%08X\n", ciphertext)
	// Output: E44F4CDF
}

func ExampleKey_Decrypt() {
	key := keeloq.Key(0x5CEC6701B79FD949)
	plaintext := key.Decrypt(0xE44F4CDF)
	fmt.Printf("%08X\n", plaintext)
	// Output: F741E2DB
}

// Decrypt inverts Encrypt for every key and block, including zero values.
func Example_roundTrip() {
	key := keeloq.Key(0x0123456789ABCDEF)
	for _, block := range []keeloq.Block{0, 0x21EB000A, 0xFFFFFFFF} {
		fmt.Println(key.Decrypt(key.Encrypt(block)) == block)
	}
	// Output:
	// true
	// true
	// true
}

// The package works on integers and defines no byte order. This example shows
// a caller that stores keys and blocks as little-endian bytes; data from a
// device or tool that uses big-endian order would use binary.BigEndian
// instead.
func Example_bytes() {
	keyBytes := []byte{0x49, 0xD9, 0x9F, 0xB7, 0x01, 0x67, 0xEC, 0x5C}
	blockBytes := []byte{0xDB, 0xE2, 0x41, 0xF7}

	key := keeloq.Key(binary.LittleEndian.Uint64(keyBytes))
	block := keeloq.Block(binary.LittleEndian.Uint32(blockBytes))

	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, uint32(key.Encrypt(block)))
	fmt.Printf("% X\n", out)
	// Output: DF 4C 4F E4
}
