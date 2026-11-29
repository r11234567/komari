package public

import (
	"fmt"
	"golang.org/x/image/font"
	"golang.org/x/image/math/fixed"
	"image"
	"image/color"
	"strings"
	"time"
)

// 绘图辅助函数

func fillRect(img *image.RGBA, x, y, w, h int, c color.Color) {
	for dy := 0; dy < h; dy++ {
		for dx := 0; dx < w; dx++ {
			img.Set(x+dx, y+dy, c)
		}
	}
}

func drawRect(img *image.RGBA, x, y, w, h int, c color.Color) {
	for dx := 0; dx < w; dx++ {
		img.Set(x+dx, y, c)
		img.Set(x+dx, y+h-1, c)
	}
	for dy := 0; dy < h; dy++ {
		img.Set(x, y+dy, c)
		img.Set(x+w-1, y+dy, c)
	}
}

func drawProgressBar(img *image.RGBA, x, y, w, h int, pct float64, face font.Face) {
	// 背景
	fillRect(img, x, y, w, h, color.RGBA{230, 230, 230, 255})

	// 选择颜色
	var barColor color.RGBA
	if pct < 50 {
		barColor = color.RGBA{76, 175, 80, 255} // 绿色
	} else if pct < 80 {
		barColor = color.RGBA{255, 193, 7, 255} // 黄色
	} else {
		barColor = color.RGBA{244, 67, 54, 255} // 红色
	}

	// 进度
	fillW := int(float64(w) * pct / 100)
	if fillW > w {
		fillW = w
	}
	if fillW > 0 {
		fillRect(img, x, y, fillW, h, barColor)
	}

	// 百分比文字
	text := fmt.Sprintf("%.1f%%", pct)
	if face != nil {
		// opentype.Face caches glyph state internally and is not safe for concurrent BoundString/DrawString.
		fontDrawMu.Lock()
		bounds, _ := font.BoundString(face, text)
		textW := (bounds.Max.X - bounds.Min.X).Ceil()
		textX := x + (w-textW)/2
		textY := y + h/2 + 4
		drawStringLocked(img, text, textX, textY, color.Black, face)
		fontDrawMu.Unlock()
	}
}

func drawProgressBarBasic(img *image.RGBA, x, y, w, h int, pct float64) {
	// 背景
	fillRect(img, x, y, w, h, color.RGBA{230, 230, 230, 255})

	// 选择颜色
	var barColor color.RGBA
	if pct < 50 {
		barColor = color.RGBA{76, 175, 80, 255} // 绿色
	} else if pct < 80 {
		barColor = color.RGBA{255, 193, 7, 255} // 黄色
	} else {
		barColor = color.RGBA{244, 67, 54, 255} // 红色
	}

	// 进度
	fillW := int(float64(w) * pct / 100)
	if fillW > w {
		fillW = w
	}
	if fillW > 0 {
		fillRect(img, x, y, fillW, h, barColor)
	}

	// 百分比文字（使用基础字体）
	text := fmt.Sprintf("%.0f%%", pct)
	bounds, _ := font.BoundString(basicFace, text)
	textW := (bounds.Max.X - bounds.Min.X).Ceil()
	textX := x + (w-textW)/2
	textY := y + h/2 + 4
	drawStringBasic(img, text, textX, textY, color.Black)
}

func drawString(img *image.RGBA, s string, x, y int, c color.Color, face font.Face) {
	if face == nil {
		// 备用渲染（无字体时）
		drawStringBasic(img, s, x, y, c)
		return
	}

	// opentype.Face caches glyph state internally and is not safe for concurrent draws.
	fontDrawMu.Lock()
	defer fontDrawMu.Unlock()
	drawStringLocked(img, s, x, y, c, face)
}

func drawStringLocked(img *image.RGBA, s string, x, y int, c color.Color, face font.Face) {
	d := &font.Drawer{
		Dst:  img,
		Src:  image.NewUniform(c),
		Face: face,
		Dot:  fixed.Point26_6{X: fixed.I(x), Y: fixed.I(y)},
	}
	d.DrawString(s)
}

func drawCenteredString(img *image.RGBA, s string, centerX, y int, c color.Color, face font.Face) {
	if face == nil {
		// 备用渲染
		drawCenteredStringBasic(img, s, centerX, y, c)
		return
	}

	fontDrawMu.Lock()
	defer fontDrawMu.Unlock()
	bounds, _ := font.BoundString(face, s)
	textW := (bounds.Max.X - bounds.Min.X).Ceil()
	x := centerX - textW/2

	d := &font.Drawer{
		Dst:  img,
		Src:  image.NewUniform(c),
		Face: face,
		Dot:  fixed.Point26_6{X: fixed.I(x), Y: fixed.I(y)},
	}
	d.DrawString(s)
}

// drawStringBasic 使用基础字体渲染字符串
func drawStringBasic(img *image.RGBA, s string, x, y int, c color.Color) {
	d := &font.Drawer{
		Dst:  img,
		Src:  image.NewUniform(c),
		Face: basicFace,
		Dot:  fixed.Point26_6{X: fixed.I(x), Y: fixed.I(y)},
	}
	d.DrawString(s)
}

// drawCenteredStringBasic 使用基础字体居中渲染字符串
func drawCenteredStringBasic(img *image.RGBA, s string, centerX, y int, c color.Color) {
	bounds, _ := font.BoundString(basicFace, s)
	textW := (bounds.Max.X - bounds.Min.X).Ceil()
	x := centerX - textW/2

	d := &font.Drawer{
		Dst:  img,
		Src:  image.NewUniform(c),
		Face: basicFace,
		Dot:  fixed.Point26_6{X: fixed.I(x), Y: fixed.I(y)},
	}
	d.DrawString(s)
}

// 格式化辅助函数

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%dB", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	val := float64(b) / float64(div)
	units := []string{"K", "M", "G", "T", "P"}
	if exp >= len(units) {
		exp = len(units) - 1
	}
	if val >= 100 {
		return fmt.Sprintf("%.0f%s", val, units[exp])
	} else if val >= 10 {
		return fmt.Sprintf("%.1f%s", val, units[exp])
	}
	return fmt.Sprintf("%.2f%s", val, units[exp])
}

func formatUptimeL(seconds int64, lp langPack) string {
	days := seconds / 86400
	if days > 0 {
		return fmt.Sprintf("%d%s", days, lp.Days)
	}
	hours := seconds / 3600
	if hours > 0 {
		return fmt.Sprintf("%d%s", hours, lp.Hours)
	}
	minutes := seconds / 60
	return fmt.Sprintf("%d%s", minutes, lp.Minutes)
}

func formatPriceL(price float64, cycle int, currency string, lp langPack) string {
	if currency == "" {
		currency = "$"
	}

	var cycleStr string
	switch cycle {
	case 30:
		cycleStr = lp.Month
	case 90:
		cycleStr = lp.Quarter
	case 180:
		cycleStr = lp.HalfYear
	case 360, 365:
		cycleStr = lp.Year
	case -1:
		cycleStr = lp.OneTime
	default:
		if cycle > 0 {
			cycleStr = fmt.Sprintf("%d%s", cycle, lp.Days)
		} else {
			cycleStr = lp.OneTime
		}
	}
	if price <= 0 {
		return fmt.Sprintf("%s/%s", lp.Free, cycleStr)
	}
	// 如果是整数，不显示小数点
	if price == float64(int(price)) {
		return fmt.Sprintf("%s%d/%s", currency, int(price), cycleStr)
	}
	return fmt.Sprintf("%s%.2f/%s", currency, price, cycleStr)
}

func formatRemainingL(expiredAt time.Time, autoRenewal bool, lp langPack) string {
	now := time.Now().UTC()
	if expiredAt.IsZero() || expiredAt.Year() > 2200 {
		return lp.LongTerm
	}

	diff := expiredAt.Sub(now)
	if diff <= 0 {
		return lp.Expired
	}

	days := int(diff.Hours() / 24)
	if days > 365 {
		years := days / 365
		return fmt.Sprintf("%d%s", years, lp.YearPlus)
	}
	return fmt.Sprintf("%d%s", days, lp.Days)
}

func getNetworkTypeL(ipv4, ipv6 string, lp langPack) string {
	hasV4 := ipv4 != ""
	hasV6 := ipv6 != ""

	if hasV4 && hasV6 {
		return lp.DualStack
	} else if hasV4 {
		return "IPv4"
	} else if hasV6 {
		return "IPv6"
	}
	return "-"
}

// formatTimeWithOffset 根据时区偏移格式化时间
func formatTimeWithOffset(t time.Time, tzOffset *int) string {
	var loc *time.Location
	var tzName string

	if tzOffset != nil {
		offset := *tzOffset
		loc = time.FixedZone(fmt.Sprintf("UTC%+d", offset), offset*3600)
		if offset >= 0 {
			tzName = fmt.Sprintf("GMT+%d", offset)
		} else {
			tzName = fmt.Sprintf("GMT%d", offset)
		}
	} else {
		loc = t.Location()
		tzName = t.Format("MST")
	}

	return t.In(loc).Format("2006-01-02 15:04:05") + " " + tzName
}

func getRegionShort(region string) string {
	// 提取国旗 emoji 后的地区代码
	if len(region) == 0 {
		return "-"
	}

	// 常见国旗映射
	regionMap := map[string]string{
		"🇭🇰": "HK",
		"🇨🇳": "CN",
		"🇺🇸": "US",
		"🇯🇵": "JP",
		"🇸🇬": "SG",
		"🇰🇷": "KR",
		"🇬🇧": "UK",
		"🇩🇪": "DE",
		"🇫🇷": "FR",
		"🇳🇱": "NL",
		"🇦🇺": "AU",
		"🇨🇦": "CA",
		"🇷🇺": "RU",
		"🇮🇳": "IN",
		"🇹🇼": "TW",
	}

	for flag, code := range regionMap {
		if strings.Contains(region, flag) {
			return code
		}
	}

	// 如果是短字符串，直接返回
	if len(region) <= 4 {
		return region
	}

	// 截取前4个字符
	runes := []rune(region)
	if len(runes) > 4 {
		return string(runes[:4])
	}
	return region
}

func truncateString(s string, maxLen int) string {
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	return string(runes[:maxLen-1]) + "…"
}
