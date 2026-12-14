package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/apiserver"
	"github.com/solarhell/certship/internal/config"
	"github.com/solarhell/certship/internal/daemon"
	"github.com/solarhell/certship/internal/version"
	"github.com/solarhell/certship/pkg/database"
)

type rootOptions struct {
	configPath string
	debug      bool
	addr       string
}

func newRootCmd() *cobra.Command {
	var opts rootOptions
	rootCmd := &cobra.Command{
		Use:   "certship",
		Short: "自动为阿里云 OSS 自定义域名颁发并续期 SSL 证书",
		RunE: func(_ *cobra.Command, _ []string) error {
			return run(opts)
		},
	}
	rootCmd.Flags().StringVar(&opts.configPath, "config", "config.toml", "配置文件路径")
	rootCmd.Flags().BoolVar(&opts.debug, "debug", false, "开启 debug 日志")
	rootCmd.Flags().StringVar(&opts.addr, "addr", "127.0.0.1:8080", "API server 监听地址")
	rootCmd.AddCommand(newVersionCmd(), newMigratePreviewCmd())
	return rootCmd
}

// newMigratePreviewCmd 打印启动时自动迁移将执行的 DDL,不修改数据库。发版前用它核对删列等变更。
func newMigratePreviewCmd() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "migrate-preview",
		Short: "打印将执行的数据库迁移 DDL（只读）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(configPath)
			if err != nil {
				return err
			}
			return database.PreviewMigration(cmd.Context(), cfg.Database, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "config.toml", "配置文件路径")
	return cmd
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "打印版本信息",
		Run: func(_ *cobra.Command, _ []string) {
			fmt.Println(version.Get())
		},
	}
}

func run(opts rootOptions) error {
	logger, err := buildLogger(opts.debug)
	if err != nil {
		return fmt.Errorf("初始化日志失败: %w", err)
	}
	defer func() { _ = logger.Sync() }()

	// database 与整个 logic 层都用 zap.L() 取 logger,不替换全局的话
	// 那些日志会全部写进 no-op logger——包括 migration 阶段的输出
	zap.ReplaceGlobals(logger)

	cfg, err := config.Load(opts.configPath)
	if err != nil {
		return err
	}

	database.Setup(cfg.Database)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	d := daemon.New(logger)

	// API server 与 daemon 并行运行
	errCh := make(chan error, 2)

	go func() {
		errCh <- apiserver.Run(ctx, opts.addr, logger, d)
	}()

	go func() {
		errCh <- d.Run(ctx)
	}()

	select {
	case runErr := <-errCh:
		cancel()
		return runErr
	case <-ctx.Done():
		return nil
	}
}

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func buildLogger(debug bool) (*zap.Logger, error) {
	if debug {
		return zap.NewDevelopment()
	}
	cfg := zap.NewProductionConfig()
	cfg.OutputPaths = []string{"stdout"}
	return cfg.Build()
}
