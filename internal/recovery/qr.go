package recovery

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"strings"
)

// Pure-Go ISO/IEC 18004 QR Code encoder (Byte mode, Error Correction Level M, Versions 1-10).
// Produces real, scannable QR codes as SVG and PNG with zero external dependencies.

type qrVersionSpec struct {
	version    int
	size       int
	totalCode  int
	ecPerBlock int
	blocksG1   int
	dataG1     int
	blocksG2   int
	dataG2     int
	alignPos   []int
}

// ISO/IEC 18004 Table 9 — Level M specs for Versions 1..10 (up to 213 bytes).
var qrSpecsM = []qrVersionSpec{
	{1, 21, 26, 10, 1, 16, 0, 0, nil},
	{2, 25, 44, 16, 1, 28, 0, 0, []int{6, 18}},
	{3, 29, 70, 26, 1, 44, 0, 0, []int{6, 22}},
	{4, 33, 100, 18, 2, 32, 0, 0, []int{6, 26}},
	{5, 37, 134, 24, 2, 43, 0, 0, []int{6, 30}},
	{6, 41, 172, 16, 4, 27, 0, 0, []int{6, 34}},
	{7, 45, 196, 18, 4, 31, 0, 0, []int{6, 22, 38}},
	{8, 49, 242, 22, 2, 38, 2, 39, []int{6, 24, 42}},
	{9, 53, 292, 22, 3, 36, 2, 37, []int{6, 26, 46}},
	{10, 57, 346, 26, 4, 43, 1, 44, []int{6, 28, 50}},
}

// GF(256) with primitive polynomial 0x11d (x^8 + x^4 + x^3 + x^2 + 1)
var gfExp [512]byte
var gfLog [256]byte

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsGeneratorPoly(degree int) []byte {
	poly := []byte{1}
	for i := 0; i < degree; i++ {
		next := make([]byte, len(poly)+1)
		factor := gfExp[i]
		for j, p := range poly {
			next[j] ^= p
			next[j+1] ^= gfMul(p, factor)
		}
		poly = next
	}
	return poly
}

func rsComputeEC(data []byte, ecLen int) []byte {
	gen := rsGeneratorPoly(ecLen)
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		if factor != 0 {
			for i := 0; i < ecLen; i++ {
				rem[i] ^= gfMul(gen[i+1], factor)
			}
		}
	}
	return rem
}

// QRMatrix holds the final boolean module matrix (true = dark).
type QRMatrix struct {
	Size    int
	Modules [][]bool
}

// EncodeQR encodes UTF-8 text into a scannable ISO/IEC 18004 QR Code (Level M).
func EncodeQR(text string) (*QRMatrix, error) {
	raw := []byte(text)
	var spec *qrVersionSpec
	for i := range qrSpecsM {
		s := &qrSpecsM[i]
		dataCap := s.blocksG1*s.dataG1 + s.blocksG2*s.dataG2
		// Byte mode header: 4 bits mode + 8 bits count (v1-9) or 16 bits count (v10)
		countBits := 8
		if s.version >= 10 {
			countBits = 16
		}
		neededBits := 4 + countBits + len(raw)*8
		if neededBits <= dataCap*8 {
			spec = s
			break
		}
	}
	if spec == nil {
		return nil, errors.New("QR payload exceeds Version 10-M capacity")
	}

	dataCap := spec.blocksG1*spec.dataG1 + spec.blocksG2*spec.dataG2
	bits := make([]byte, 0, dataCap*8)
	appendBits := func(val, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, byte((val>>i)&1))
		}
	}
	// Mode indicator: 0100 (Byte)
	appendBits(0b0100, 4)
	if spec.version >= 10 {
		appendBits(len(raw), 16)
	} else {
		appendBits(len(raw), 8)
	}
	for _, b := range raw {
		appendBits(int(b), 8)
	}
	// Terminator (up to 4 zero bits)
	for i := 0; i < 4 && len(bits) < dataCap*8; i++ {
		bits = append(bits, 0)
	}
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}
	codewords := make([]byte, 0, dataCap)
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b = (b << 1) | bits[i+j]
		}
		codewords = append(codewords, b)
	}
	padBytes := []byte{0xEC, 0x11}
	for i := 0; len(codewords) < dataCap; i++ {
		codewords = append(codewords, padBytes[i%2])
	}

	// Split into blocks and compute Reed-Solomon EC codewords
	var dataBlocks [][]byte
	var ecBlocks [][]byte
	off := 0
	for i := 0; i < spec.blocksG1; i++ {
		blk := codewords[off : off+spec.dataG1]
		off += spec.dataG1
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsComputeEC(blk, spec.ecPerBlock))
	}
	for i := 0; i < spec.blocksG2; i++ {
		blk := codewords[off : off+spec.dataG2]
		off += spec.dataG2
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsComputeEC(blk, spec.ecPerBlock))
	}

	// Interleave data codewords, then EC codewords
	finalBytes := make([]byte, 0, spec.totalCode)
	maxData := spec.dataG1
	if spec.dataG2 > maxData {
		maxData = spec.dataG2
	}
	for i := 0; i < maxData; i++ {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				finalBytes = append(finalBytes, blk[i])
			}
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for _, blk := range ecBlocks {
			finalBytes = append(finalBytes, blk[i])
		}
	}

	// Build base matrix with function patterns
	n := spec.size
	base := make([][]bool, n)
	isFunc := make([][]bool, n)
	for y := 0; y < n; y++ {
		base[y] = make([]bool, n)
		isFunc[y] = make([]bool, n)
	}
	setFunc := func(x, y int, dark bool) {
		if x >= 0 && x < n && y >= 0 && y < n {
			base[y][x] = dark
			isFunc[y][x] = true
		}
	}
	drawFinder := func(cx, cy int) {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := cx+dx, cy+dy
				if x < 0 || x >= n || y < 0 || y >= n {
					continue
				}
				dist := max(abs(dx), abs(dy))
				setFunc(x, y, dist != 2 && dist != 4)
			}
		}
	}
	drawFinder(3, 3)
	drawFinder(n-4, 3)
	drawFinder(3, n-4)

	// Timing patterns
	for i := 8; i < n-8; i++ {
		setFunc(i, 6, i%2 == 0)
		setFunc(6, i, i%2 == 0)
	}

	// Alignment patterns
	for i, cy := range spec.alignPos {
		for j, cx := range spec.alignPos {
			if (i == 0 && j == 0) || (i == 0 && j == len(spec.alignPos)-1) || (i == len(spec.alignPos)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					dist := max(abs(dx), abs(dy))
					setFunc(cx+dx, cy+dy, dist != 1)
				}
			}
		}
	}

	// Reserve format info areas + dark module
	for i := 0; i <= 8; i++ {
		if i != 6 {
			setFunc(8, i, false)
			setFunc(i, 8, false)
		}
	}
	for i := 0; i < 8; i++ {
		setFunc(n-1-i, 8, false)
	}
	for i := 0; i < 7; i++ {
		setFunc(8, n-1-i, false)
	}
	setFunc(8, n-8, true) // Dark module

	// Version info for Version >= 7 (18-bit BCH)
	if spec.version >= 7 {
		vBits := versionInfoBits(spec.version)
		for i := 0; i < 18; i++ {
			dark := ((vBits >> i) & 1) != 0
			a := n - 11 + (i % 3)
			b := i / 3
			setFunc(a, b, dark)
			setFunc(b, a, dark)
		}
	}

	// Place data bits in zigzag order
	bitIdx := 0
	totalBits := len(finalBytes) * 8
	up := true
	for x := n - 1; x >= 1; x -= 2 {
		if x == 6 {
			x = 5
		}
		for step := 0; step < n; step++ {
			y := step
			if up {
				y = n - 1 - step
			}
			for dx := 0; dx < 2; dx++ {
				cx := x - dx
				if isFunc[y][cx] {
					continue
				}
				dark := false
				if bitIdx < totalBits {
					dark = ((finalBytes[bitIdx>>3] >> (7 - (bitIdx & 7))) & 1) != 0
				}
				base[y][cx] = dark
				bitIdx++
			}
		}
		up = !up
	}

	// Try all 8 masks, pick lowest penalty score
	bestMask := 0
	bestPenalty := 1 << 30
	var bestGrid [][]bool

	for mask := 0; mask < 8; mask++ {
		grid := cloneGrid(base)
		for y := 0; y < n; y++ {
			for x := 0; x < n; x++ {
				if isFunc[y][x] {
					continue
				}
				if maskCond(mask, x, y) {
					grid[y][x] = !grid[y][x]
				}
			}
		}
		applyFormatBits(grid, 0b00, mask) // Level M = 00
		p := penaltyScore(grid)
		if p < bestPenalty {
			bestPenalty = p
			bestMask = mask
			bestGrid = grid
		}
	}
	_ = bestMask
	return &QRMatrix{Size: n, Modules: bestGrid}, nil
}

func maskCond(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (y/2+x/3)%2 == 0
	case 5:
		return (x*y)%2+(x*y)%3 == 0
	case 6:
		return ((x*y)%2+(x*y)%3)%2 == 0
	case 7:
		return ((x+y)%2+(x*y)%3)%2 == 0
	}
	return false
}

func applyFormatBits(grid [][]bool, ecBits, mask int) {
	n := len(grid)
	data := (ecBits << 3) | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := ((data << 10) | rem) ^ 0x5412

	for i := 0; i <= 5; i++ {
		grid[i][8] = ((bits >> i) & 1) != 0
	}
	grid[7][8] = ((bits >> 6) & 1) != 0
	grid[8][8] = ((bits >> 7) & 1) != 0
	grid[8][7] = ((bits >> 8) & 1) != 0
	for i := 9; i < 15; i++ {
		grid[8][14-i] = ((bits >> i) & 1) != 0
	}
	for i := 0; i < 8; i++ {
		grid[8][n-1-i] = ((bits >> i) & 1) != 0
	}
	for i := 8; i < 15; i++ {
		grid[n-15+i][8] = ((bits >> i) & 1) != 0
	}
	grid[n-8][8] = true
}

func versionInfoBits(ver int) int {
	rem := ver
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
	}
	return (ver << 12) | rem
}

func penaltyScore(grid [][]bool) int {
	n := len(grid)
	score := 0
	// Rule 1: adjacent runs >= 5
	for y := 0; y < n; y++ {
		run := 1
		for x := 1; x < n; x++ {
			if grid[y][x] == grid[y][x-1] {
				run++
				if run == 5 {
					score += 3
				} else if run > 5 {
					score++
				}
			} else {
				run = 1
			}
		}
	}
	for x := 0; x < n; x++ {
		run := 1
		for y := 1; y < n; y++ {
			if grid[y][x] == grid[y-1][x] {
				run++
				if run == 5 {
					score += 3
				} else if run > 5 {
					score++
				}
			} else {
				run = 1
			}
		}
	}
	// Rule 2: 2x2 blocks
	for y := 0; y < n-1; y++ {
		for x := 0; x < n-1; x++ {
			c := grid[y][x]
			if c == grid[y][x+1] && c == grid[y+1][x] && c == grid[y+1][x+1] {
				score += 3
			}
		}
	}
	return score
}

func cloneGrid(src [][]bool) [][]bool {
	dst := make([][]bool, len(src))
	for i := range src {
		dst[i] = append([]bool(nil), src[i]...)
	}
	return dst
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// ToSVG renders the QRMatrix as a crisp standalone SVG with quiet zone.
func (q *QRMatrix) ToSVG(scale int) string {
	if scale <= 0 {
		scale = 6
	}
	quiet := 4
	dim := (q.Size + quiet*2) * scale
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" shape-rendering="crispEdges">`, dim, dim, dim, dim)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#ffffff"/>`, dim, dim)
	b.WriteString(`<path fill="#000000" d="`)
	for y := 0; y < q.Size; y++ {
		for x := 0; x < q.Size; x++ {
			if q.Modules[y][x] {
				px := (x + quiet) * scale
				py := (y + quiet) * scale
				fmt.Fprintf(&b, "M%d %dh%dv%dh-%dz", px, py, scale, scale, scale)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}

// ToPNG renders the QRMatrix as PNG bytes with quiet zone.
func (q *QRMatrix) ToPNG(scale int) ([]byte, error) {
	if scale <= 0 {
		scale = 6
	}
	quiet := 4
	dim := (q.Size + quiet*2) * scale
	img := image.NewRGBA(image.Rect(0, 0, dim, dim))
	white := color.RGBA{255, 255, 255, 255}
	black := color.RGBA{0, 0, 0, 255}
	for y := 0; y < dim; y++ {
		for x := 0; x < dim; x++ {
			img.SetRGBA(x, y, white)
		}
	}
	for y := 0; y < q.Size; y++ {
		for x := 0; x < q.Size; x++ {
			if q.Modules[y][x] {
				for dy := 0; dy < scale; dy++ {
					for dx := 0; dx < scale; dx++ {
						img.SetRGBA((x+quiet)*scale+dx, (y+quiet)*scale+dy, black)
					}
				}
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
