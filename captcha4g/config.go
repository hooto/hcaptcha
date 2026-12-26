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
	"errors"
	"image"
	"image/color"
	"image/draw"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/golang/freetype"
	"github.com/golang/freetype/truetype"
	"github.com/lynkdb/kvgo/v2/pkg/kvapi"
	"github.com/lynkdb/kvgo/v2/pkg/kvrep"
	"github.com/lynkdb/kvgo/v2/pkg/storage"
)

const (
	ns_length_max = 30
)

type Options struct {
	//
	FontPath string `json:"font_path,omitempty" toml:"font_path,omitempty"`
	DataDir  string `json:"data_dir,omitempty" toml:"data_dir,omitempty"`

	// Standard width and height of a CAPTCHA image.
	ImageWidth  int `json:"image_width,omitempty" toml:"image_width,omitempty"`
	ImageHeight int `json:"image_height,omitempty" toml:"image_height,omitempty"`

	// RGB red, green, blue values for the color of a CAPTCHA image.
	ImageColor []uint8 `json:"image_color,omitempty" toml:"image_color,omitempty"`

	// Expiration time (in milliseconds) of CAPTCHAs used by store.
	ImageExpiration int64 `json:"image_expiration,omitempty" toml:"image_expiration,omitempty"`

	// Symbols used to draw CAPTCHA
	//
	// Example:
	//   symbols 0123456789
	// Example:
	//   symbols 34578acdekpsvxy
	//   (!) alphabet without similar symbols (0=o, 1=l, 2=z, 6=b, 9=g, ...)
	Symbols string `json:"symbols,omitempty" toml:"symbols,omitempty"`

	// Default number of symbols in CAPTCHA solution.
	LengthMin int `json:"length_min,omitempty" toml:"length_min,omitempty"`
	LengthMax int `json:"length_max,omitempty" toml:"length_max,omitempty"`

	//
	ServerPort uint16 `json:"server_port,omitempty" toml:"server_port,omitempty"`

	//  symbol's vertical fluctuation amplitude
	fluctuation_amplitude float64

	//
	font_size    int
	font_height  int
	font_padding int
}

var (
	mu            sync.RWMutex
	prefix        string
	defSymbols    = "34578acdekpsvxy"
	gcfg          Options
	DefaultConfig = Options{
		ImageWidth:            160,
		ImageHeight:           80,
		ImageExpiration:       86400000,
		ImageColor:            []uint8{51, 102, 204},
		Symbols:               defSymbols,
		LengthMin:             4,
		LengthMax:             6,
		ServerPort:            9527,
		fluctuation_amplitude: 0.2,
	}
	fonts         = FontList{}
	DataConnector kvapi.Client
)

func Config(cfg Options) error {
	p, err := filepath.Abs(filepath.Dir(os.Args[0]))
	if err != nil {
		p = "/opt/hcaptcha"
	}

	p = filepath.Clean(p)
	if _, err := os.Stat(p + "/var/fonts"); err != nil {
		p = "./"
	}

	if cfg.ImageWidth <= 0 {
		cfg.ImageWidth = DefaultConfig.ImageWidth
	} else if cfg.ImageWidth < 50 {
		cfg.ImageWidth = 50
	}
	if cfg.ImageWidth > 500 {
		cfg.ImageWidth = 500
	}

	if cfg.ImageHeight <= 0 {
		cfg.ImageHeight = DefaultConfig.ImageHeight
	} else if cfg.ImageHeight < 30 {
		cfg.ImageHeight = 30
	}
	if cfg.ImageHeight > 200 {
		cfg.ImageHeight = 200
	}

	cfg.Symbols = strings.TrimSpace(cfg.Symbols)
	if cfg.Symbols == "" {
		cfg.Symbols = defSymbols
	}

	if cfg.LengthMax <= 0 {
		cfg.LengthMax = DefaultConfig.LengthMax
	} else if cfg.LengthMax < 2 {
		cfg.LengthMax = 2
	}
	if cfg.LengthMax > ns_length_max {
		cfg.LengthMax = ns_length_max
	}

	if cfg.LengthMin <= 0 {
		cfg.LengthMin = DefaultConfig.LengthMin
	} else if cfg.LengthMin < 2 {
		cfg.LengthMin = 2
	}
	if cfg.LengthMin > cfg.LengthMax {
		cfg.LengthMin = cfg.LengthMax
	}

	if len(cfg.ImageColor) == 0 {
		cfg.ImageColor = append([]uint8(nil), DefaultConfig.ImageColor...)
	} else {
		cfg.ImageColor = append([]uint8(nil), cfg.ImageColor...)
	}
	for len(cfg.ImageColor) < 4 {
		cfg.ImageColor = append(cfg.ImageColor, 255)
	}
	if cfg.ImageColor[3] == 0 {
		cfg.ImageColor[3] = 255
	}

	if cfg.ImageExpiration < 600000 {
		cfg.ImageExpiration = 600000
	}

	cfg.fluctuation_amplitude = 0.2
	cfg.font_size = cfg.ImageHeight / 2
	cfg.font_height = (cfg.ImageHeight * 3) / 4
	cfg.font_padding = cfg.ImageHeight / 4
	if cfg.font_padding > cfg.ImageWidth/8 {
		cfg.font_padding = cfg.ImageWidth / 8
	}

	fl, err := font_setup(cfg)
	if err != nil {
		return err
	}

	mu.Lock()
	defer mu.Unlock()

	if DataConnector == nil {
		if cfg.DataDir == "" {
			cfg.DataDir = p + "/var/db"
		}

		if _, err := os.Stat(cfg.DataDir); err != nil {
			return err
		}

		opts := &storage.Options{
			DataDirectory: cfg.DataDir,
		}

		dc, err := kvrep.NewReplica(opts)
		if err != nil {
			return err
		}
		DataConnector = dc
	}

	prefix = p
	gcfg = cfg
	fonts = fl

	return nil
}

func font_setup(cfg Options) (FontList, error) {
	var (
		font *truetype.Font
		err  error
	)

	if cfg.FontPath != "" {
		if data, readErr := os.ReadFile(cfg.FontPath); readErr == nil {
			font, err = freetype.ParseFont(data)
		}
	}

	if err != nil || font == nil {
		font, err = freetype.ParseFont(font_default)
		if err != nil {
			return FontList{}, err
		}
	}

	fl := FontList{}

	for _, v := range cfg.Symbols {
		imagefont := image.NewRGBA(image.Rect(0, 0, cfg.font_height, cfg.font_height))
		draw.Draw(imagefont, imagefont.Bounds(), image.Transparent, image.Point{}, draw.Src)

		c := freetype.NewContext()
		c.SetDst(imagefont)
		c.SetClip(imagefont.Bounds())
		c.SetSrc(image.NewUniform(color.RGBA{
			cfg.ImageColor[0],
			cfg.ImageColor[1],
			cfg.ImageColor[2],
			cfg.ImageColor[3],
		}))
		c.SetFont(font)
		c.SetFontSize(float64(cfg.font_size))

		if _, err := c.DrawString(string(v), freetype.Pt(0, cfg.font_size)); err != nil {
			continue
		}

		minX, minY := cfg.font_height, cfg.font_height
		maxX, maxY := -1, -1

		for ix := 0; ix < cfg.font_height; ix++ {
			for iy := 0; iy < cfg.font_height; iy++ {
				if _, _, _, a := imagefont.At(ix, iy).RGBA(); a > 10 {
					if ix < minX {
						minX = ix
					}
					if iy < minY {
						minY = iy
					}
					if ix > maxX {
						maxX = ix
					}
					if iy > maxY {
						maxY = iy
					}
				}
			}
		}

		if maxX < minX || maxY < minY {
			continue
		}

		w := maxX - minX + 1
		h := maxY - minY + 1

		imagefontdump := image.NewRGBA(image.Rect(0, 0, w, h))
		draw.Draw(imagefontdump, imagefontdump.Bounds(), imagefont, image.Pt(minX, minY), draw.Over)

		fl.Items = append(fl.Items, &FontEntry{
			Symbol: string(v),
			Width:  w,
			Height: h,
			Image:  imagefontdump,
		})

		fl.Length++

		if h > fl.MaxHeight {
			fl.MaxHeight = h
		}
	}

	if fl.Length == 0 {
		return FontList{}, errors.New("no renderable symbols in font")
	}

	return fl, nil
}
