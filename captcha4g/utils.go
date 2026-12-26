// Copyright 2015 Eryx <evorui at gmail dot com>, All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package captcha4g

import (
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
)

func _rand_uint64() uint64 {
	var b [8]byte
	_, _ = crand.Read(b[:])
	return binary.LittleEndian.Uint64(b[:])
}

func _rand_intn(n int) int {
	if n <= 1 {
		return 0
	}
	un := uint64(n)
	limit := math.MaxUint64 - (math.MaxUint64 % un)
	for {
		v := _rand_uint64()
		if v < limit {
			return int(v % un)
		}
	}
}

func _rand_float(from, to float64) float64 {
	f := float64(_rand_uint64()>>11) / (1 << 53)
	return (to-from)*f + from
}

func _token_word_key(token string) []byte {
	return append(_token_key_filter(token), 'k')
}

func _token_image_key(token string) []byte {
	return append(_token_key_filter(token), 'i')
}

func _token_key_filter(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	dst := make([]byte, hex.EncodedLen(len(sum))+1)
	hex.Encode(dst, sum[:])
	return dst[:hex.EncodedLen(len(sum))]
}
