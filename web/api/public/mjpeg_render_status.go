package public

import (
	"context"
	"fmt"
	conf "github.com/komari-monitor/komari/pkg/config"
	"image"
	"image/color"
	"sort"
	"time"
)

// renderDownloadProgress 渲染下载进度（使用基础字体）
func renderDownloadProgress(p DownloadProgress) *image.RGBA {
	width := 600
	height := 200
	img := image.NewRGBA(image.Rect(0, 0, width, height))

	// 白色背景
	fillRect(img, 0, 0, width, height, color.White)

	// 使用基础字体渲染
	y := 60
	drawCenteredStringBasic(img, "Preparing MJPEG Stream", width/2, y, color.Black)

	y += 40
	downloaded := formatBytes(p.Downloaded)
	total := formatBytes(p.Total)
	drawCenteredStringBasic(img, fmt.Sprintf("Downloading font %s / %s", downloaded, total), width/2, y, color.Gray{128})

	y += 30
	speed := formatBytes(int64(p.Speed)) + "/s"
	remaining := p.RemainingSeconds()
	drawCenteredStringBasic(img, fmt.Sprintf("Speed %s, %ds remaining", speed, remaining), width/2, y, color.Gray{128})

	// 进度条
	barW := 400
	barH := 20
	barX := (width - barW) / 2
	barY := y + 20
	drawRect(img, barX, barY, barW, barH, color.Gray{200})
	fillW := int(float64(barW) * p.Percentage() / 100)
	if fillW > 0 {
		fillRect(img, barX, barY, fillW, barH, color.RGBA{66, 133, 244, 255})
	}

	return img
}

// renderError 渲染错误信息（使用基础字体）
func renderError(err error) *image.RGBA {
	width := 800
	height := 250
	img := image.NewRGBA(image.Rect(0, 0, width, height))

	fillRect(img, 0, 0, width, height, color.White)

	y := 60
	drawCenteredStringBasic(img, "Preparing MJPEG Stream...", width/2, y, color.Black)

	if err != nil {
		y += 40
		drawCenteredStringBasic(img, "Error:", width/2, y, color.RGBA{200, 0, 0, 255})
		y += 25
		// 显示错误信息（截断过长的内容）
		errMsg := err.Error()
		if len(errMsg) > 80 {
			errMsg = errMsg[:77] + "..."
		}
		drawCenteredStringBasic(img, errMsg, width/2, y, color.RGBA{150, 0, 0, 255})
		y += 35
		drawCenteredStringBasic(img, "Please check ./data/font.ttf or server logs", width/2, y, color.Gray{100})
	}

	return img
}

// NodeInfo 节点信息结构
type NodeInfo struct {
	UUID           string
	Name           string
	IPv4           string
	IPv6           string
	Region         string
	Virtualization string
	Price          float64
	BillingCycle   int
	Currency       string
	ExpiredAt      time.Time
	AutoRenewal    bool
	Hidden         bool
	Weight         int
	MemTotal       int64
	DiskTotal      int64
}

// NodeStatus 节点状态结构
type NodeStatus struct {
	Online       bool
	Uptime       int64
	Load         float32
	CPU          float32
	Ram          int64
	RamTotal     int64
	Disk         int64
	DiskTotal    int64
	NetTotalUp   int64
	NetTotalDown int64
	NetIn        int64
	NetOut       int64
}

// renderStatusTable 渲染状态表格
func renderStatusTable(ctx context.Context, lang string, tzOffset *int, fontErr error) *image.RGBA {
	lp := getLangPack(lang)

	// 获取节点数据
	nodes, statuses, fetchErr := fetchNodeData(ctx)
	if fetchErr != nil {
		return renderError(fetchErr)
	}

	// 过滤隐藏节点并排序（weight 小号在前）
	var visibleNodes []NodeInfo
	for _, n := range nodes {
		if !n.Hidden {
			visibleNodes = append(visibleNodes, n)
		}
	}
	sort.Slice(visibleNodes, func(i, j int) bool {
		if visibleNodes[i].Weight != visibleNodes[j].Weight {
			return visibleNodes[i].Weight < visibleNodes[j].Weight
		}
		return visibleNodes[i].Name < visibleNodes[j].Name
	})

	// 计算图像高度
	numRows := len(visibleNodes)
	if numRows == 0 {
		numRows = 1
	}
	height := headerHeight + rowHeight + numRows*rowHeight + footerHeight + padding*2

	img := image.NewRGBA(image.Rect(0, 0, imageWidth, height))
	fillRect(img, 0, 0, imageWidth, height, color.White)

	y := padding

	// 标题
	siteName, _ := conf.GetAs[string](conf.SitenameKey, "Komari Monitor")
	fontMutex.RLock()
	boldFace := fontFaceBold
	normalFace := fontFace
	fontMutex.RUnlock()

	drawString(img, siteName, padding+5, y+titleFontSize, color.Black, boldFace)
	y += headerHeight

	// 表头
	headers := []string{lp.Server, lp.Network, lp.Online, lp.Location, lp.Virtualization, lp.Load, lp.Traffic, lp.Speed, lp.CPU, lp.Memory, lp.Disk, lp.Price, lp.Remaining}
	colWidths := []int{130, 70, 55, 60, 90, 50, 140, 140, 70, 70, 70, 110, 80}

	// 绘制表头背景
	fillRect(img, padding, y, imageWidth-padding*2, rowHeight, color.RGBA{245, 245, 245, 255})

	x := padding + 5
	for i, h := range headers {
		drawString(img, h, x, y+rowHeight/2+fontSize/3, color.RGBA{100, 100, 100, 255}, normalFace)
		x += colWidths[i]
	}
	y += rowHeight

	// 数据行
	for idx, node := range visibleNodes {
		// 交替背景色
		if idx%2 == 1 {
			fillRect(img, padding, y, imageWidth-padding*2, rowHeight, color.RGBA{250, 250, 250, 255})
		}

		status, hasStatus := statuses[node.UUID]
		x = padding + 5
		textY := y + rowHeight/2 + fontSize/3

		// 服务器名
		drawString(img, truncateString(node.Name, 14), x, textY, color.Black, normalFace)
		x += colWidths[0]

		// 网络
		network := getNetworkTypeL(node.IPv4, node.IPv6, lp)
		drawString(img, network, x, textY, color.Black, normalFace)
		x += colWidths[1]

		// 在线时间
		if hasStatus && status.Online {
			uptime := formatUptimeL(status.Uptime, lp)
			drawString(img, uptime, x, textY, color.RGBA{0, 150, 0, 255}, normalFace)
		} else {
			drawString(img, lp.Offline, x, textY, color.RGBA{200, 0, 0, 255}, normalFace)
		}
		x += colWidths[2]

		// 位置
		drawString(img, getRegionShort(node.Region), x, textY, color.Black, normalFace)
		x += colWidths[3]

		// 虚拟化
		drawString(img, truncateString(node.Virtualization, 12), x, textY, color.Black, normalFace)
		x += colWidths[4]

		if hasStatus && status.Online {
			// 负载
			drawString(img, fmt.Sprintf("%.2f", status.Load), x, textY, color.Black, normalFace)
			x += colWidths[5]

			// 流量
			traffic := fmt.Sprintf("↑%s/↓%s", formatBytes(status.NetTotalUp), formatBytes(status.NetTotalDown))
			drawString(img, traffic, x, textY, color.Black, normalFace)
			x += colWidths[6]

			// 网速
			speed := fmt.Sprintf("↑%s/↓%s", formatBytes(status.NetOut), formatBytes(status.NetIn))
			drawString(img, speed, x, textY, color.Black, normalFace)
			x += colWidths[7]

			// CPU 进度条
			drawProgressBar(img, x, y+(rowHeight-progressBarH)/2, progressBarW, progressBarH, float64(status.CPU), normalFace)
			x += colWidths[8]

			// 内存进度条
			memPct := 0.0
			if status.RamTotal > 0 {
				memPct = float64(status.Ram) / float64(status.RamTotal) * 100
			}
			drawProgressBar(img, x, y+(rowHeight-progressBarH)/2, progressBarW, progressBarH, memPct, normalFace)
			x += colWidths[9]

			// 磁盘进度条
			diskPct := 0.0
			if status.DiskTotal > 0 {
				diskPct = float64(status.Disk) / float64(status.DiskTotal) * 100
			}
			drawProgressBar(img, x, y+(rowHeight-progressBarH)/2, progressBarW, progressBarH, diskPct, normalFace)
			x += colWidths[10]
		} else {
			// 离线状态显示 -
			for i := 5; i < 11; i++ {
				drawString(img, "-", x, textY, color.Gray{150}, normalFace)
				x += colWidths[i]
			}
		}

		// 价格
		priceStr := formatPriceL(node.Price, node.BillingCycle, node.Currency, lp)
		drawString(img, priceStr, x, textY, color.Black, normalFace)
		x += colWidths[11]

		// 剩余时间
		remainStr := formatRemainingL(node.ExpiredAt, node.AutoRenewal, lp)
		drawString(img, remainStr, x, textY, color.Black, normalFace)

		y += rowHeight
	}

	// 页脚
	y += 10
	now := formatTimeWithOffset(time.Now().UTC(), tzOffset)
	drawCenteredString(img, lp.LastUpdate+now, imageWidth/2, y+footerFontSize, color.Gray{100}, normalFace)

	y += 25
	drawCenteredString(img, lp.PoweredBy, imageWidth/2, y+footerFontSize, color.Gray{150}, normalFace)

	// 如果字体加载失败，显示警告
	if fontErr != nil {
		y += 20
		drawCenteredString(img, "Warning: Failed to load custom font", imageWidth/2, y+footerFontSize, color.RGBA{200, 100, 0, 255}, normalFace)
	}

	return img
}

// renderStatusTableWithBasicFont 使用基础字体渲染状态表格（当自定义字体下载失败时）
func renderStatusTableWithBasicFont(ctx context.Context, lang string, tzOffset *int, fontErr error) *image.RGBA {
	lp := getLangPack("en") // 基础字体只支持英文

	// 获取节点数据
	nodes, statuses, fetchErr := fetchNodeData(ctx)
	if fetchErr != nil {
		return renderError(fetchErr)
	}

	// 过滤隐藏节点并排序（weight 小号在前）
	var visibleNodes []NodeInfo
	for _, n := range nodes {
		if !n.Hidden {
			visibleNodes = append(visibleNodes, n)
		}
	}
	sort.Slice(visibleNodes, func(i, j int) bool {
		if visibleNodes[i].Weight != visibleNodes[j].Weight {
			return visibleNodes[i].Weight < visibleNodes[j].Weight
		}
		return visibleNodes[i].Name < visibleNodes[j].Name
	})

	// 计算图像高度
	numRows := len(visibleNodes)
	if numRows == 0 {
		numRows = 1
	}
	height := headerHeight + rowHeight + numRows*rowHeight + footerHeight + padding*2 + 30

	img := image.NewRGBA(image.Rect(0, 0, imageWidth, height))
	fillRect(img, 0, 0, imageWidth, height, color.White)

	y := padding

	// 标题
	siteName, _ := conf.GetAs[string](conf.SitenameKey, "Komari Monitor")

	drawStringBasic(img, siteName, padding+5, y+titleFontSize, color.Black)
	y += headerHeight

	// 表头
	headers := []string{lp.Server, lp.Network, lp.Online, lp.Location, lp.Virtualization, lp.Load, lp.Traffic, lp.Speed, lp.CPU, lp.Memory, lp.Disk, lp.Price, lp.Remaining}
	colWidths := []int{130, 50, 55, 60, 70, 50, 120, 110, 70, 70, 70, 110, 80}

	// 绘制表头背景
	fillRect(img, padding, y, imageWidth-padding*2, rowHeight, color.RGBA{245, 245, 245, 255})

	x := padding + 5
	for i, h := range headers {
		drawStringBasic(img, h, x, y+rowHeight/2+fontSize/3, color.RGBA{100, 100, 100, 255})
		x += colWidths[i]
	}
	y += rowHeight

	// 数据行
	for idx, node := range visibleNodes {
		// 交替背景色
		if idx%2 == 1 {
			fillRect(img, padding, y, imageWidth-padding*2, rowHeight, color.RGBA{250, 250, 250, 255})
		}

		status, hasStatus := statuses[node.UUID]
		x = padding + 5
		textY := y + rowHeight/2 + fontSize/3

		// 服务器名
		drawStringBasic(img, truncateString(node.Name, 14), x, textY, color.Black)
		x += colWidths[0]

		// 网络
		network := getNetworkTypeL(node.IPv4, node.IPv6, lp)
		drawStringBasic(img, network, x, textY, color.Black)
		x += colWidths[1]

		// 在线时间
		if hasStatus && status.Online {
			uptime := formatUptimeL(status.Uptime, lp)
			drawStringBasic(img, uptime, x, textY, color.RGBA{0, 150, 0, 255})
		} else {
			drawStringBasic(img, lp.Offline, x, textY, color.RGBA{200, 0, 0, 255})
		}
		x += colWidths[2]

		// 位置
		drawStringBasic(img, getRegionShort(node.Region), x, textY, color.Black)
		x += colWidths[3]

		// 虚拟化
		drawStringBasic(img, truncateString(node.Virtualization, 8), x, textY, color.Black)
		x += colWidths[4]

		if hasStatus && status.Online {
			// 负载
			drawStringBasic(img, fmt.Sprintf("%.2f", status.Load), x, textY, color.Black)
			x += colWidths[5]

			// 流量
			traffic := fmt.Sprintf("u%s/d%s", formatBytes(status.NetTotalUp), formatBytes(status.NetTotalDown))
			drawStringBasic(img, traffic, x, textY, color.Black)
			x += colWidths[6]

			// 网速
			speed := fmt.Sprintf("u%s/d%s", formatBytes(status.NetOut), formatBytes(status.NetIn))
			drawStringBasic(img, speed, x, textY, color.Black)
			x += colWidths[7]

			// CPU 进度条
			drawProgressBarBasic(img, x, y+(rowHeight-progressBarH)/2, progressBarW, progressBarH, float64(status.CPU))
			x += colWidths[8]

			// 内存进度条
			memPct := 0.0
			if status.RamTotal > 0 {
				memPct = float64(status.Ram) / float64(status.RamTotal) * 100
			}
			drawProgressBarBasic(img, x, y+(rowHeight-progressBarH)/2, progressBarW, progressBarH, memPct)
			x += colWidths[9]

			// 磁盘进度条
			diskPct := 0.0
			if status.DiskTotal > 0 {
				diskPct = float64(status.Disk) / float64(status.DiskTotal) * 100
			}
			drawProgressBarBasic(img, x, y+(rowHeight-progressBarH)/2, progressBarW, progressBarH, diskPct)
			x += colWidths[10]
		} else {
			// 离线状态显示 -
			for i := 5; i < 11; i++ {
				drawStringBasic(img, "-", x, textY, color.Gray{150})
				x += colWidths[i]
			}
		}

		// 价格
		priceStr := formatPriceL(node.Price, node.BillingCycle, node.Currency, lp)
		drawStringBasic(img, priceStr, x, textY, color.Black)
		x += colWidths[11]

		// 剩余时间
		remainStr := formatRemainingL(node.ExpiredAt, node.AutoRenewal, lp)
		drawStringBasic(img, remainStr, x, textY, color.Black)

		y += rowHeight
	}

	// 页脚
	y += 10
	now := formatTimeWithOffset(time.Now().UTC(), tzOffset)
	drawCenteredStringBasic(img, lp.LastUpdate+now, imageWidth/2, y+footerFontSize, color.Gray{100})

	y += 25
	drawCenteredStringBasic(img, lp.PoweredBy, imageWidth/2, y+footerFontSize, color.Gray{150})

	// 显示字体加载失败警告
	y += 20
	drawCenteredStringBasic(img, "Warning: Failed to load custom font. Save TTF to ./data/font.ttf", imageWidth/2, y+footerFontSize, color.RGBA{200, 100, 0, 255})

	return img
}
