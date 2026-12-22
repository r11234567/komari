package cmd

import (
	logger "github.com/komari-monitor/komari/utils/log"

	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/pkg/requestmeta"
	"github.com/spf13/cobra"
)

var ServerCmd = &cobra.Command{
	Use:   "server",
	Short: "Start the server",
	Long:  `Start the server`,
	Run: func(cmd *cobra.Command, args []string) {
		RunServer()
	},
}

func init() {
	// 从环境变量获取监听地址
	listenAddr := GetEnv("KOMARI_LISTEN", "0.0.0.0:25774")
	ServerCmd.PersistentFlags().StringVarP(&flags.Listen, "listen", "l", listenAddr, "监听地址 [env: KOMARI_LISTEN]")
	ServerCmd.PersistentFlags().StringVar(&flags.PanelListen, "panel-listen", "", "管理台与控制面独立监听地址 [env: KOMARI_PANEL_LISTEN]")
	ServerCmd.PersistentFlags().StringVar(&flags.PanelOrigin, "panel-origin", "", "管理台外部 Origin [env: KOMARI_PANEL_ORIGIN]")
	ServerCmd.PersistentFlags().StringVar(&flags.PublicOrigin, "public-origin", "", "公开状态页外部 Origin [env: KOMARI_PUBLIC_ORIGIN]")
	ServerCmd.PersistentFlags().StringVar(&requestmeta.TrustedProxyOverride, "trusted-proxies", "", "Exact trusted proxy IPs or CIDRs, comma separated")
	ServerCmd.PersistentFlags().BoolVar(&flags.AllowSharedOriginThemes, "allow-shared-origin-themes", false, "Allow installed themes to share the administrator origin")
	ServerCmd.PersistentFlags().BoolVar(&flags.LegacyRemoteCompat, "legacy-remote-compat", false, "Expose legacy WebSocket terminal and remote-control routes")
	ServerCmd.PersistentFlags().StringVar(&flags.DiagnosticArchive, "diagnostic-archive", "", "Sealed diagnostic archive directory")
	ServerCmd.PersistentFlags().StringSliceVar(&flags.DiagnosticNodes, "diagnostic-node", nil, "Node UUID allowed to upload sealed diagnostics, repeatable")
	ServerCmd.PersistentFlags().StringVar(&flags.DiagnosticReceiptKey, "diagnostic-receipt-key", "", "Path to the private ML-DSA-65 receipt signing key")
	ServerCmd.PersistentFlags().StringVar(&flags.DiagnosticLegacySigningKey, "diagnostic-legacy-signing-key", "", "Path to the legacy receipt signing key")
	ServerCmd.PersistentFlags().StringVar(&flags.DiagnosticLegacyReceiptPublicKey, "diagnostic-legacy-receipt-public-key", "", "Base64 verification key for historical Ed25519 receipts")
	RootCmd.AddCommand(ServerCmd)
}

// RunServer 按显式的生命周期阶段启动服务端。
//
// 具体各阶段的职责与顺序见 App（cmd/app.go）。这里只负责串联：
// 任一初始化阶段失败即中止启动，避免在半初始化状态下对外提供服务。
func RunServer() {
	reportTransparentHugePages()
	app := NewApp()
	if err := app.Bootstrap(); err != nil {
		_ = app.Shutdown()
		logger.Fatalf("server", "server startup failed at %q: %v", "bootstrap", err)
	}

	installRequired, err := app.InstallRequired()
	if err != nil {
		_ = app.Shutdown()
		logger.Fatalf("server", "server startup failed at %q: %v", "detect-first-run-install", err)
	}
	if installRequired {
		completed, err := app.RunInstallGuide()
		if err != nil {
			_ = app.Shutdown()
			logger.Fatalf("server", "server startup failed at %q: %v", "run-first-run-install", err)
		}
		if !completed {
			return
		}
	}

	required, summary, err := app.LegacyUpgradeRequired()
	if err != nil {
		_ = app.Shutdown()
		logger.Fatalf("server", "server startup failed at %q: %v", "detect-1.2.7-upgrade", err)
	}
	if required {
		completed, err := app.RunLegacyUpgrade(summary)
		if err != nil {
			_ = app.Shutdown()
			logger.Fatalf("server", "server startup failed at %q: %v", "run-1.2.7-upgrade", err)
		}
		if !completed {
			return
		}
	}

	storageUpgradeRequired, storageSummary, err := app.MetricStorageUpgradeRequired()
	if err != nil {
		_ = app.Shutdown()
		logger.Fatalf("server", "server startup failed at %q: %v", "detect-metric-storage-upgrade", err)
	}
	if storageUpgradeRequired {
		completed, err := app.RunMetricStorageUpgrade(storageSummary)
		if err != nil {
			_ = app.Shutdown()
			logger.Fatalf("server", "server startup failed at %q: %v", "run-metric-storage-upgrade", err)
		}
		if !completed {
			return
		}
	}

	// 初始化阶段：任一步失败都不应继续对外服务。
	type stage struct {
		name string
		fn   func() error
	}
	stages := []stage{
		{"init-stores", app.InitStores},
		{"init-providers", app.InitProviders},
		{"start-background", app.StartBackground},
		{"build-router", app.BuildRouter},
	}
	for _, s := range stages {
		if err := s.fn(); err != nil {
			// 已登记的资源尽力回收，再退出。
			_ = app.Shutdown()
			logger.Fatalf("server", "server startup failed at %q: %v", s.name, err)
		}
	}

	if err := app.Run(); err != nil {
		logger.Fatalf("server", "server exited with error: %v", err)
	}
}
