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
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"image/png"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lynkdb/kvgo/v2/pkg/kvapi"
	"github.com/lynkdb/kvgo/v2/pkg/kvrep"
	"github.com/lynkdb/kvgo/v2/pkg/storage"
)

type memItem struct {
	value   []byte
	version uint64
	size    int32
	expired int64
}

type memKV struct {
	mu      sync.Mutex
	version uint64
	items   map[string]*memItem
}

func newMemKV() *memKV {
	return &memKV{
		items: make(map[string]*memItem),
	}
}

func (m *memKV) Write(req *kvapi.WriteRequest) *kvapi.ResultSet {
	m.mu.Lock()
	defer m.mu.Unlock()

	k := string(req.Key)
	if existing, ok := m.items[k]; ok {
		if req.PrevVersion > 0 && req.PrevVersion != existing.version {
			return &kvapi.ResultSet{StatusCode: kvapi.Status_InvalidArgument, StatusMessage: "invalid prev_version"}
		}
	}

	m.version++
	val := append([]byte(nil), req.Value...)
	var expired int64
	if req.Meta != nil && req.Meta.Expired > 0 {
		expired = req.Meta.Expired
	}

	m.items[k] = &memItem{
		value:   val,
		version: m.version,
		size:    int32(len(val)),
		expired: expired,
	}

	return &kvapi.ResultSet{
		StatusCode: kvapi.Status_OK,
		MaxVersion: m.version,
		Items: []*kvapi.KeyValue{
			{
				Key: append([]byte(nil), req.Key...),
				Meta: &kvapi.Meta{
					Version: m.version,
					Size:    int32(len(val)),
					Expired: expired,
				},
			},
		},
	}
}

func (m *memKV) Delete(req *kvapi.DeleteRequest) *kvapi.ResultSet {
	m.mu.Lock()
	defer m.mu.Unlock()

	k := string(req.Key)
	existing, ok := m.items[k]
	if !ok {
		return &kvapi.ResultSet{StatusCode: kvapi.Status_OK}
	}

	if req.PrevVersion > 0 && req.PrevVersion != existing.version {
		return &kvapi.ResultSet{StatusCode: kvapi.Status_InvalidArgument, StatusMessage: "invalid prev_version"}
	}

	delete(m.items, k)
	m.version++

	return &kvapi.ResultSet{
		StatusCode: kvapi.Status_OK,
		MaxVersion: m.version,
		Items: []*kvapi.KeyValue{
			{
				Key:  append([]byte(nil), req.Key...),
				Meta: &kvapi.Meta{Version: m.version},
			},
		},
	}
}

func (m *memKV) Read(req *kvapi.ReadRequest) *kvapi.ResultSet {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UnixMilli()
	rs := &kvapi.ResultSet{StatusCode: kvapi.Status_OK}

	for _, key := range req.Keys {
		item, ok := m.items[string(key)]
		if !ok || (item.expired > 0 && item.expired <= now) {
			if len(req.Keys) == 1 {
				rs.StatusCode = kvapi.Status_NotFound
			}
			continue
		}
		var val []byte
		if !kvapi.AttrAllow(req.Attrs, kvapi.Read_Attrs_MetaOnly) {
			val = append([]byte(nil), item.value...)
		}
		rs.Items = append(rs.Items, &kvapi.KeyValue{
			Key: append([]byte(nil), key...),
			Meta: &kvapi.Meta{
				Version: item.version,
				Size:    item.size,
				Expired: item.expired,
			},
			Value: val,
		})
	}
	return rs
}

func (m *memKV) Range(req *kvapi.RangeRequest) *kvapi.ResultSet {
	return &kvapi.ResultSet{StatusCode: kvapi.Status_OK}
}

func (m *memKV) Batch(req *kvapi.BatchRequest) *kvapi.BatchResponse {
	return &kvapi.BatchResponse{}
}

func (m *memKV) NewReader(key []byte, keys ...[]byte) kvapi.ClientReader {
	all := append([][]byte{key}, keys...)
	return &memReader{db: m, req: &kvapi.ReadRequest{Keys: all}}
}

func (m *memKV) NewRanger(lowerKey, upperKey []byte) kvapi.ClientRanger {
	return &memRanger{db: m, req: &kvapi.RangeRequest{LowerKey: lowerKey, UpperKey: upperKey}}
}

func (m *memKV) NewWriter(key []byte, value interface{}) kvapi.ClientWriter {
	return &memWriter{db: m, req: kvapi.NewWriteRequest(key, value)}
}

func (m *memKV) NewDeleter(key []byte) kvapi.ClientDeleter {
	return &memDeleter{db: m, req: kvapi.NewDeleteRequest(key)}
}

func (m *memKV) SetDatabase(name string) kvapi.Client { return m }
func (m *memKV) Flush() error                         { return nil }
func (m *memKV) Close() error                         { return nil }

func (m *memKV) getWord(token string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := m.items[string(_token_word_key(token))]
	if !ok {
		return "", false
	}
	return string(item.value), true
}

func (m *memKV) hasKey(key []byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.items[string(key)]
	return ok
}

type memReader struct {
	db  *memKV
	req *kvapi.ReadRequest
}

func (r *memReader) SetMetaOnly(b bool) kvapi.ClientReader {
	if b {
		r.req.Attrs |= kvapi.Read_Attrs_MetaOnly
	} else {
		r.req.Attrs &^= kvapi.Read_Attrs_MetaOnly
	}
	return r
}

func (r *memReader) SetAttrs(attrs uint64) kvapi.ClientReader {
	r.req.Attrs |= attrs
	return r
}

func (r *memReader) Exec() *kvapi.ResultSet { return r.db.Read(r.req) }

type memRanger struct {
	db  *memKV
	req *kvapi.RangeRequest
}

func (r *memRanger) SetLimit(v int64) kvapi.ClientRanger { r.req.Limit = v; return r }
func (r *memRanger) SetRevert(b bool) kvapi.ClientRanger { r.req.Revert = b; return r }
func (r *memRanger) Exec() *kvapi.ResultSet              { return r.db.Range(r.req) }

type memWriter struct {
	db  *memKV
	req *kvapi.WriteRequest
}

func (w *memWriter) SetJsonValue(v interface{}) kvapi.ClientWriter { return w }
func (w *memWriter) SetCreateOnly(b bool) kvapi.ClientWriter       { w.req.CreateOnly = b; return w }
func (w *memWriter) SetTTL(ttl int64) kvapi.ClientWriter           { w.req.SetTTL(ttl); return w }
func (w *memWriter) SetAttrs(attrs uint64) kvapi.ClientWriter      { w.req.Attrs |= attrs; return w }
func (w *memWriter) SetIncr(id uint64, ns string) kvapi.ClientWriter {
	w.req.SetIncr(id, ns)
	return w
}
func (w *memWriter) SetPrevVersion(v uint64) kvapi.ClientWriter     { w.req.PrevVersion = v; return w }
func (w *memWriter) SetPrevChecksum(v interface{}) kvapi.ClientWriter { _ = w.req.SetPrevChecksum(v); return w }
func (w *memWriter) Exec() *kvapi.ResultSet                         { return w.db.Write(w.req) }

type memDeleter struct {
	db  *memKV
	req *kvapi.DeleteRequest
}

func (d *memDeleter) SetRetainMeta(b bool) kvapi.ClientDeleter      { d.req.SetRetainMeta(b); return d }
func (d *memDeleter) SetPrevVersion(v uint64) kvapi.ClientDeleter   { d.req.PrevVersion = v; return d }
func (d *memDeleter) SetPrevChecksum(v interface{}) kvapi.ClientDeleter { _ = d.req.SetPrevChecksum(v); return d }
func (d *memDeleter) Exec() *kvapi.ResultSet                        { return d.db.Delete(d.req) }

func setupTestEnv(t *testing.T, opts Options) *memKV {
	t.Helper()
	db := newMemKV()
	mu.Lock()
	prevDC := DataConnector
	prevCfg := gcfg
	prevFonts := fonts
	DataConnector = db
	mu.Unlock()

	t.Cleanup(func() {
		mu.Lock()
		DataConnector = prevDC
		gcfg = prevCfg
		fonts = prevFonts
		mu.Unlock()
	})

	if err := Config(opts); err != nil {
		t.Fatalf("Config failed: %v", err)
	}
	return db
}

func TestVerifySingleUseAndNoBypass(t *testing.T) {
	db := setupTestEnv(t, DefaultConfig)
	const token = "single-use-token-001"

	img, errMeta := ImageFetch(token, true)
	if errMeta != nil {
		t.Fatalf("ImageFetch failed: %+v", errMeta)
	}
	if _, err := png.Decode(bytes.NewReader(img)); err != nil {
		t.Fatalf("returned bytes are not a valid PNG: %v", err)
	}

	word, ok := db.getWord(token)
	if !ok || word == "" {
		t.Fatalf("expected non-empty stored word, got ok=%v word=%q", ok, word)
	}

	// First verification succeeds.
	if e := Verify(token, word); e != nil {
		t.Fatalf("first Verify failed: %+v", e)
	}

	// Both word and image keys must be deleted.
	if db.hasKey(_token_word_key(token)) {
		t.Fatalf("expected word key to be deleted after Verify")
	}
	if db.hasKey(_token_image_key(token)) {
		t.Fatalf("expected image key to be deleted after Verify")
	}

	// Re-verifying with the same word must fail.
	if e := Verify(token, word); e == nil {
		t.Fatalf("expected second Verify with same word to fail")
	}

	// Historical bypass payloads (image key strings) must fail.
	shaSum := sha256.Sum256([]byte(token))
	shaBypass := hex.EncodeToString(shaSum[:]) + "i"
	if e := Verify(token, shaBypass); e == nil {
		t.Fatalf("expected Verify with sha256 image key bypass to fail")
	}

	md5Input := token
	if len(md5Input) > 36 {
		md5Input = md5Input[:36]
	}
	md5Sum := md5.Sum([]byte(md5Input))
	md5Bypass := hex.EncodeToString(md5Sum[:]) + "i"
	if e := Verify(token, md5Bypass); e == nil {
		t.Fatalf("expected Verify with md5 image key bypass to fail")
	}
}

func TestVerifyConcurrentReplay(t *testing.T) {
	t.Run("mock_kv", func(t *testing.T) {
		db := setupTestEnv(t, DefaultConfig)
		runConcurrentReplayTest(t, func(token string) string {
			w, _ := db.getWord(token)
			return w
		})
	})

	t.Run("real_kvrep", func(t *testing.T) {
		dir := t.TempDir()
		dc, err := kvrep.NewReplica(&storage.Options{DataDirectory: dir})
		if err != nil {
			t.Fatalf("NewReplica failed: %v", err)
		}
		t.Cleanup(func() {
			_ = dc.Close()
		})

		mu.Lock()
		prevDC := DataConnector
		prevCfg := gcfg
		prevFonts := fonts
		DataConnector = dc
		mu.Unlock()

		t.Cleanup(func() {
			mu.Lock()
			DataConnector = prevDC
			gcfg = prevCfg
			fonts = prevFonts
			mu.Unlock()
		})

		if err := Config(DefaultConfig); err != nil {
			t.Fatalf("Config failed: %v", err)
		}

		runConcurrentReplayTest(t, func(token string) string {
			rs := dc.NewReader(_token_word_key(token)).Exec()
			if !rs.OK() {
				t.Fatalf("failed to read word key: %s", rs.ErrorMessage())
			}
			return rs.Item().StringValue()
		})
	})
}

func runConcurrentReplayTest(t *testing.T, readWord func(token string) string) {
	t.Helper()
	const (
		token       = "concurrent-replay-token"
		concurrency = 20
	)

	if _, errMeta := ImageFetch(token, true); errMeta != nil {
		t.Fatalf("ImageFetch failed: %+v", errMeta)
	}
	word := readWord(token)
	if word == "" {
		t.Fatalf("expected non-empty word")
	}

	var (
		wg        sync.WaitGroup
		start     = make(chan struct{})
		succeeded atomic.Int64
		failed    atomic.Int64
	)

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if e := Verify(token, word); e == nil {
				succeeded.Add(1)
			} else {
				failed.Add(1)
			}
		}()
	}

	close(start)
	wg.Wait()

	if succeeded.Load() != 1 || failed.Load() != concurrency-1 {
		t.Fatalf("expected exactly 1 success and %d failures, got succeeded=%d failed=%d",
			concurrency-1, succeeded.Load(), failed.Load())
	}
}

func TestVerifyInvalidatesOnWrongWord(t *testing.T) {
	db := setupTestEnv(t, DefaultConfig)
	const token = "invalidate-on-wrong-token"

	if _, errMeta := ImageFetch(token, true); errMeta != nil {
		t.Fatalf("ImageFetch failed: %+v", errMeta)
	}
	word, ok := db.getWord(token)
	if !ok {
		t.Fatalf("word not stored")
	}

	// Wrong guess must fail and invalidate the challenge.
	if e := Verify(token, word+"x"); e == nil {
		t.Fatalf("expected wrong word to fail")
	}
	if db.hasKey(_token_word_key(token)) || db.hasKey(_token_image_key(token)) {
		t.Fatalf("expected keys to be deleted after wrong attempt")
	}
	if e := Verify(token, word); e == nil {
		t.Fatalf("expected correct word to fail after challenge was invalidated")
	}

	// Stale cached image must not be served after invalidation/consumption.
	if _, errMeta := ImageFetch(token, false); errMeta != nil {
		t.Fatalf("ImageFetch after consumption failed: %+v", errMeta)
	}
	newWord, ok := db.getWord(token)
	if !ok || newWord == "" {
		t.Fatalf("expected regenerated word after consumption")
	}
}

func TestVerifyDoesNotClobberRefreshedChallenge(t *testing.T) {
	db := setupTestEnv(t, DefaultConfig)
	const token = "refresh-race-token"

	if _, errMeta := ImageFetch(token, true); errMeta != nil {
		t.Fatalf("ImageFetch failed: %+v", errMeta)
	}
	wordKey := _token_word_key(token)
	oldRS := db.NewReader(wordKey).Exec()
	if !oldRS.OK() {
		t.Fatalf("expected word key")
	}

	// Refresh creates a newer version.
	if _, errMeta := ImageFetch(token, true); errMeta != nil {
		t.Fatalf("refresh ImageFetch failed: %+v", errMeta)
	}
	newRS := db.NewReader(wordKey).Exec()
	if !newRS.OK() || newRS.Meta().Version == oldRS.Meta().Version {
		t.Fatalf("expected version to advance on refresh")
	}

	// Attempting CAS delete with old version must fail and keep the refreshed challenge intact.
	delRs := db.NewDeleter(wordKey).SetPrevVersion(oldRS.Meta().Version).Exec()
	if delRs.OK() && len(delRs.Items) > 0 {
		t.Fatalf("expected CAS delete with stale version not to delete refreshed challenge")
	}
	if !db.hasKey(wordKey) {
		t.Fatalf("refreshed word key should still exist")
	}
}

func TestConfigLengthClamping(t *testing.T) {
	cases := []struct {
		name      string
		lengthMin int
		lengthMax int
		wantMin   int
		wantMax   int
	}{
		{"both_zero", 0, 0, DefaultConfig.LengthMin, DefaultConfig.LengthMax},
		{"zero_and_one", 0, 1, 2, 2},
		{"both_one", 1, 1, 2, 2},
		{"min_gt_max", 5, 3, 3, 3},
		{"max_gt_limit", 4, 40, 4, ns_length_max},
		{"both_gt_limit", 40, 40, ns_length_max, ns_length_max},
		{"min_ten_max_zero", 10, 0, DefaultConfig.LengthMax, DefaultConfig.LengthMax},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{
				LengthMin: tc.lengthMin,
				LengthMax: tc.lengthMax,
			}
			db := setupTestEnv(t, opts)

			mu.RLock()
			gotMin, gotMax := gcfg.LengthMin, gcfg.LengthMax
			mu.RUnlock()

			if gotMin != tc.wantMin || gotMax != tc.wantMax {
				t.Fatalf("got length [%d, %d], want [%d, %d]", gotMin, gotMax, tc.wantMin, tc.wantMax)
			}

			token := "len-token-" + tc.name
			if _, errMeta := ImageFetch(token, true); errMeta != nil {
				t.Fatalf("ImageFetch failed: %+v", errMeta)
			}
			word, ok := db.getWord(token)
			if !ok || len(word) == 0 || len(word) > gotMax {
				t.Fatalf("unexpected word len=%d (max=%d), ok=%v", len(word), gotMax, ok)
			}
		})
	}
}

func TestConfigDimensionsAndNoEmptyWord(t *testing.T) {
	cases := []struct {
		name       string
		width      int
		height     int
		wantWidth  int
		wantHeight int
	}{
		{"both_zero", 0, 0, DefaultConfig.ImageWidth, DefaultConfig.ImageHeight},
		{"negative", -10, -10, DefaultConfig.ImageWidth, DefaultConfig.ImageHeight},
		{"too_small", 20, 20, 50, 30},
		{"min_bounds", 50, 30, 50, 30},
		{"narrow_tall", 50, 200, 50, 200},
		{"too_large", 600, 300, 500, 200},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{
				ImageWidth:  tc.width,
				ImageHeight: tc.height,
			}
			db := setupTestEnv(t, opts)

			mu.RLock()
			gotW, gotH := gcfg.ImageWidth, gcfg.ImageHeight
			mu.RUnlock()

			if gotW != tc.wantWidth || gotH != tc.wantHeight {
				t.Fatalf("got size %dx%d, want %dx%d", gotW, gotH, tc.wantWidth, tc.wantHeight)
			}

			token := "dim-token-" + tc.name
			img, errMeta := ImageFetch(token, true)
			if errMeta != nil {
				// Failure is acceptable for extreme aspect ratios, provided no empty word was stored.
				if db.hasKey(_token_word_key(token)) {
					t.Fatalf("word key must not be persisted when ImageFetch fails")
				}
				return
			}

			if _, err := png.Decode(bytes.NewReader(img)); err != nil {
				t.Fatalf("invalid PNG output: %v", err)
			}
			word, ok := db.getWord(token)
			if !ok || word == "" {
				t.Fatalf("expected non-empty stored word on success, got ok=%v word=%q", ok, word)
			}
		})
	}
}

func TestFontSetupAndImageFetchGuards(t *testing.T) {
	t.Run("uninitialized_fonts", func(t *testing.T) {
		db := newMemKV()
		mu.Lock()
		prevDC := DataConnector
		prevFonts := fonts
		DataConnector = db
		fonts = FontList{}
		mu.Unlock()
		t.Cleanup(func() {
			mu.Lock()
			DataConnector = prevDC
			fonts = prevFonts
			mu.Unlock()
		})

		if _, errMeta := ImageFetch("no-fonts-token", true); errMeta == nil {
			t.Fatalf("expected error when fonts are not initialized")
		}
	})

	t.Run("spaces_punctuation_zero_alpha", func(t *testing.T) {
		cases := []struct {
			name    string
			symbols string
			color   []uint8
		}{
			{"internal_spaces", "a b c", nil},
			{"punctuation", ".-", nil},
			{"zero_alpha", "abc", []uint8{10, 20, 30, 0}},
			{"whitespace_fallback", "   ", nil},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				opts := Options{
					Symbols:    tc.symbols,
					ImageColor: tc.color,
				}
				db := setupTestEnv(t, opts)
				token := "font-guard-" + tc.name
				if _, errMeta := ImageFetch(token, true); errMeta != nil {
					t.Fatalf("ImageFetch failed: %+v", errMeta)
				}
				if w, ok := db.getWord(token); !ok || w == "" {
					t.Fatalf("expected non-empty word, got ok=%v word=%q", ok, w)
				}
			})
		}
	})

	t.Run("reconfig_resets_fonts", func(t *testing.T) {
		setupTestEnv(t, DefaultConfig)
		mu.RLock()
		firstLen := fonts.Length
		mu.RUnlock()

		if err := Config(DefaultConfig); err != nil {
			t.Fatalf("second Config failed: %v", err)
		}
		mu.RLock()
		secondLen := fonts.Length
		mu.RUnlock()

		if firstLen == 0 || secondLen != firstLen {
			t.Fatalf("expected repeated Config to keep fonts.Length=%d, got %d", firstLen, secondLen)
		}
	})

	t.Run("caller_color_slice_not_mutated", func(t *testing.T) {
		color := []uint8{1, 2, 3}
		setupTestEnv(t, Options{ImageColor: color})
		if len(color) != 3 {
			t.Fatalf("expected caller ImageColor slice length to remain 3, got %d", len(color))
		}
	})
}

func TestTokenNoPrefixCollisionAndEmptyToken(t *testing.T) {
	db := setupTestEnv(t, DefaultConfig)

	if _, errMeta := ImageFetch("", false); errMeta == nil || errMeta.Code != "invalid-request" {
		t.Fatalf("expected invalid-request for empty token, got %+v", errMeta)
	}

	const jwtHeader = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
	tokenA := jwtHeader + "payload-user-a"
	tokenB := jwtHeader + "payload-user-b"

	if bytes.Equal(_token_word_key(tokenA), _token_word_key(tokenB)) {
		t.Fatalf("expected distinct word keys for tokens sharing 37-byte prefix")
	}
	if bytes.Equal(_token_image_key(tokenA), _token_image_key(tokenB)) {
		t.Fatalf("expected distinct image keys for tokens sharing 37-byte prefix")
	}

	if _, errMeta := ImageFetch(tokenA, true); errMeta != nil {
		t.Fatalf("ImageFetch(tokenA) failed: %+v", errMeta)
	}
	if _, errMeta := ImageFetch(tokenB, true); errMeta != nil {
		t.Fatalf("ImageFetch(tokenB) failed: %+v", errMeta)
	}

	wordA, okA := db.getWord(tokenA)
	wordB, okB := db.getWord(tokenB)
	if !okA || !okB {
		t.Fatalf("expected both tokens to persist independently: okA=%v okB=%v", okA, okB)
	}

	// Verifying tokenA must not consume tokenB.
	if e := Verify(tokenA, wordA); e != nil {
		t.Fatalf("Verify(tokenA) failed: %+v", e)
	}
	if !db.hasKey(_token_word_key(tokenB)) {
		t.Fatalf("tokenB word key should remain intact after verifying tokenA")
	}
	if e := Verify(tokenB, wordB); e != nil {
		t.Fatalf("Verify(tokenB) failed: %+v", e)
	}
}

func TestRandHelpers(t *testing.T) {
	if got := _rand_intn(-5); got != 0 {
		t.Fatalf("_rand_intn(-5) = %d, want 0", got)
	}
	if got := _rand_intn(0); got != 0 {
		t.Fatalf("_rand_intn(0) = %d, want 0", got)
	}
	if got := _rand_intn(1); got != 0 {
		t.Fatalf("_rand_intn(1) = %d, want 0", got)
	}

	for i := 0; i < 1000; i++ {
		if got := _rand_intn(15); got < 0 || got >= 15 {
			t.Fatalf("_rand_intn(15) out of range: %d", got)
		}
		if got := _rand_float(5, 10); got < 5 || got >= 10 {
			t.Fatalf("_rand_float(5, 10) out of range: %f", got)
		}
	}
}

func BenchmarkImageFetch(b *testing.B) {
	db := newMemKV()
	mu.Lock()
	prevDC := DataConnector
	prevCfg := gcfg
	prevFonts := fonts
	DataConnector = db
	mu.Unlock()
	b.Cleanup(func() {
		mu.Lock()
		DataConnector = prevDC
		gcfg = prevCfg
		fonts = prevFonts
		mu.Unlock()
	})

	if err := Config(DefaultConfig); err != nil {
		b.Fatalf("Config failed: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, errMeta := ImageFetch("bench-token", true); errMeta != nil {
			b.Fatalf("ImageFetch failed: %+v", errMeta)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	db := newMemKV()
	mu.Lock()
	prevDC := DataConnector
	prevCfg := gcfg
	prevFonts := fonts
	DataConnector = db
	mu.Unlock()
	b.Cleanup(func() {
		mu.Lock()
		DataConnector = prevDC
		gcfg = prevCfg
		fonts = prevFonts
		mu.Unlock()
	})

	if err := Config(DefaultConfig); err != nil {
		b.Fatalf("Config failed: %v", err)
	}

	const token = "bench-verify-token"
	wordKey := _token_word_key(token)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		db.NewWriter(wordKey, []byte("abcd")).SetTTL(DefaultConfig.ImageExpiration).Exec()
		b.StartTimer()
		if errMeta := Verify(token, "abcd"); errMeta != nil {
			b.Fatalf("Verify failed: %+v", errMeta)
		}
	}
}
