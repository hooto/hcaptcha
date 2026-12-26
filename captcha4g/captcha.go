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
	"crypto/subtle"
	"image"
	"image/draw"
	"image/png"
	"math"
)

func Verify(token, word string) *ErrorMeta {
	if token == "" || word == "" {
		return &ErrorMeta{"invalid-request", ""}
	}

	mu.RLock()
	dc := DataConnector
	mu.RUnlock()

	if dc == nil {
		return &ErrorMeta{"hcaptcha-not-reachable", ""}
	}

	wordKey := _token_word_key(token)
	imageKey := _token_image_key(token)

	rs := dc.NewReader(wordKey).Exec()
	if !rs.OK() {
		return &ErrorMeta{"incorrect-hcaptcha-word", ""}
	}

	var prevVer uint64
	if m := rs.Meta(); m != nil {
		prevVer = m.Version
	}

	// Atomically consume the challenge on any attempt (match or mismatch)
	// to prevent concurrent replay and online brute-forcing. SetPrevVersion
	// avoids deleting a challenge that was concurrently refreshed.
	deleter := dc.NewDeleter(wordKey)
	if prevVer > 0 {
		deleter.SetPrevVersion(prevVer)
	}
	delRs := deleter.Exec()
	consumed := delRs.OK() && len(delRs.Items) > 0
	if consumed {
		dc.NewDeleter(imageKey).Exec()
	}

	matched := subtle.ConstantTimeCompare([]byte(rs.Item().StringValue()), []byte(word)) == 1
	if !matched || !consumed {
		return &ErrorMeta{"incorrect-hcaptcha-word", ""}
	}

	return nil
}

func ImageFetch(token string, reload bool) ([]byte, *ErrorMeta) {
	if token == "" {
		return []byte{}, &ErrorMeta{"invalid-request", ""}
	}

	mu.RLock()
	dc := DataConnector
	cfg := gcfg
	fl := fonts
	mu.RUnlock()

	if dc == nil {
		return []byte{}, &ErrorMeta{"hcaptcha-not-reachable", ""}
	}

	if fl.Length == 0 || len(fl.Items) == 0 {
		return []byte{}, &ErrorMeta{ErrCodeServerError, "fonts not initialized"}
	}

	wordKey := _token_word_key(token)
	imageKey := _token_image_key(token)

	if !reload {
		if wrs := dc.NewReader(wordKey).SetMetaOnly(true).Exec(); wrs.OK() {
			if rs := dc.NewReader(imageKey).Exec(); rs.OK() {
				return rs.Item().Value, nil
			}
		}
	}

	vylen := cfg.LengthMin + _rand_intn(cfg.LengthMax-cfg.LengthMin+1)

	capstr := image.NewRGBA(image.Rect(0, 0, cfg.ImageWidth, cfg.ImageHeight))

	prev_min_x, prev_min_y, prev_max_x, prev_max_y := 0, 0, 0, 0

	vyword := ""

	for i := 0; i < vylen; i++ {
		font := fl.Items[_rand_intn(fl.Length)]

		yshift := 0
		if maxShift := int(float64(font.Height) * (1 - (2 * cfg.fluctuation_amplitude))); maxShift > 1 {
			yshift = _rand_intn(maxShift)
		}

		start := cfg.font_size - int(float64(font.Height)*(1-cfg.fluctuation_amplitude))

		var r image.Rectangle

		if i == 0 {
			prev_min_x, prev_min_y = cfg.font_padding, start+yshift
			prev_max_x, prev_max_y = prev_min_x+font.Width, prev_min_y+font.Height

			r = image.Rect(prev_min_x, prev_min_y, prev_max_x, prev_max_y)
		} else {
			x, y := prev_max_x, start+yshift

			for sx := 1; sx < font.Width; sx++ {
				for sy := 1; sy < font.Height; sy++ {
					if _, _, _, a := font.Image.At(sx, sy).RGBA(); a < 5 {
						continue
					}

					target_x, target_y := prev_max_x-sx, start+yshift+sy

					if _, _, _, al := capstr.At(target_x, target_y).RGBA(); al < 5 {
						continue
					}

					x = target_x
					break
				}

				if x != prev_max_x {
					break
				}
			}

			prev_max_x = x + font.Width

			r = image.Rect(x, y, prev_max_x, y+font.Height)
		}

		if prev_max_x > (cfg.ImageWidth - 10) {
			break
		}

		vyword += font.Symbol
		draw.Draw(capstr, r, font.Image, image.Pt(0, 0), draw.Over)
	}

	if vyword == "" {
		return []byte{}, &ErrorMeta{ErrCodeServerError, "captcha image width too small"}
	}

	capwave := image.NewRGBA(image.Rect(0, 0, cfg.ImageWidth, cfg.ImageHeight))

	amplude := _rand_float(5, 10)
	period := _rand_float(100, 200)

	dx := 2.5 * math.Pi / period

	for x := 0; x < cfg.ImageWidth; x++ {
		for y := 0; y < cfg.ImageHeight; y++ {
			sx := x + int(amplude*math.Sin(float64(y)*dx))
			sy := y + int(amplude*math.Cos(float64(x)*dx))

			if sx < 0 || sy < 0 || sx >= cfg.ImageWidth-1 || sy >= cfg.ImageHeight-1 {
				continue
			}

			if capstr.RGBAAt(sx, sy).A < 1 {
				continue
			}

			capwave.Set(x, y, capstr.At(sx, sy))
		}
	}

	buf := new(bytes.Buffer)

	if err := png.Encode(buf, capwave); err != nil {
		return []byte{}, &ErrorMeta{ErrCodeServerError, err.Error()}
	}

	if rs := dc.NewWriter(wordKey, []byte(vyword)).
		SetTTL(cfg.ImageExpiration).Exec(); !rs.OK() {
		return []byte{}, &ErrorMeta{"ServerError " + rs.ErrorMessage(), ""}
	}

	if rs := dc.NewWriter(imageKey, buf.Bytes()).
		SetTTL(cfg.ImageExpiration).Exec(); !rs.OK() {
		dc.NewDeleter(wordKey).Exec()
		return []byte{}, &ErrorMeta{"ServerError " + rs.ErrorMessage(), ""}
	}

	return buf.Bytes(), nil
}
