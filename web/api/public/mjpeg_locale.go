package public

import (
	"strings"
	"time"
)

const (
	fontURL      = "https://hyperos.mi.com/font-download/MiSans.zip"
	fontPath     = "./data/font.ttf"
	fontZipEntry = "MiSans/ttf/MiSans-Normal.ttf"

	maxMJPEGStreams      = 16
	maxMJPEGStreamsPerIP = 2
	maxFontZipBytes      = 10 << 20 // 10 MiB
	maxFontFileBytes     = 10 << 20 // 10 MiB

	// 渲染参数
	imageWidth      = 1280
	headerHeight    = 60
	rowHeight       = 36
	footerHeight    = 50
	padding         = 20
	progressBarW    = 60
	progressBarH    = 16
	fontSize        = 14
	titleFontSize   = 24
	footerFontSize  = 12
	refreshInterval = 2 * time.Second
)

// 语言包
type langPack struct {
	Server          string
	Network         string
	Online          string
	Location        string
	Virtualization  string
	Load            string
	Traffic         string
	Speed           string
	CPU             string
	Memory          string
	Disk            string
	Price           string
	Remaining       string
	Offline         string
	DualStack       string
	Day             string
	Days            string
	Hour            string
	Hours           string
	Minute          string
	Minutes         string
	Year            string
	YearPlus        string
	Month           string
	Quarter         string
	HalfYear        string
	Free            string
	OneTime         string
	LongTerm        string
	Expired         string
	LastUpdate      string
	PoweredBy       string
	PreparingMJPEG  string
	DownloadingFont string
	SpeedRemaining  string
	FontLoadFailed  string
	SaveFontTo      string
}

var langEN = langPack{
	Server:          "Server",
	Network:         "Network",
	Online:          "Uptime",
	Location:        "Loc",
	Virtualization:  "Virt",
	Load:            "Load",
	Traffic:         "Traffic",
	Speed:           "Speed",
	CPU:             "CPU",
	Memory:          "Mem",
	Disk:            "Disk",
	Price:           "Price",
	Remaining:       "Expire",
	Offline:         "Offline",
	DualStack:       "Dual",
	Day:             "d",
	Days:            "d",
	Hour:            "h",
	Hours:           "h",
	Minute:          "m",
	Minutes:         "m",
	Year:            "y",
	YearPlus:        "y+",
	Month:           "mo",
	Quarter:         "q",
	HalfYear:        "6mo",
	Free:            "Free",
	OneTime:         "Once",
	LongTerm:        "Long-term",
	Expired:         "Expired",
	LastUpdate:      "Last Update: ",
	PoweredBy:       "Powered by Komari Monitor",
	PreparingMJPEG:  "Preparing MJPEG Stream",
	DownloadingFont: "Downloading font %s / %s",
	SpeedRemaining:  "Speed %s, %ds remaining",
	FontLoadFailed:  "Failed to load font. Please manually download TTF file",
	SaveFontTo:      "and save to ./data/font.ttf",
}

var langZH = langPack{
	Server:          "服务器",
	Network:         "网络",
	Online:          "在线",
	Location:        "位置",
	Virtualization:  "虚拟化",
	Load:            "负载",
	Traffic:         "流量",
	Speed:           "网速",
	CPU:             "CPU",
	Memory:          "内存",
	Disk:            "磁盘",
	Price:           "价格",
	Remaining:       "剩余",
	Offline:         "离线",
	DualStack:       "双栈",
	Day:             "天",
	Days:            "天",
	Hour:            "时",
	Hours:           "时",
	Minute:          "分",
	Minutes:         "分",
	Year:            "年",
	YearPlus:        "年+",
	Month:           "月",
	Quarter:         "季",
	HalfYear:        "半年",
	Free:            "免费",
	OneTime:         "一次性",
	LongTerm:        "长期",
	Expired:         "已过期",
	LastUpdate:      "最后更新：",
	PoweredBy:       "Powered by Komari Monitor",
	PreparingMJPEG:  "Preparing MJPEG Stream",
	DownloadingFont: "Downloading font %s / %s",
	SpeedRemaining:  "Speed %s, %ds remaining",
	FontLoadFailed:  "Failed to load font. Please manually download TTF file",
	SaveFontTo:      "and save to ./data/font.ttf",
}

func getLangPack(lang string) langPack {
	switch strings.ToLower(lang) {
	case "zh_cn", "zh-cn", "zh":
		return langZH
	default:
		return langEN
	}
}
