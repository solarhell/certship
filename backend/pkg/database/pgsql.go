package database

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	entdialect "entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"entgo.io/ent/dialect/sql/schema"
	pgx "github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"go.uber.org/zap"

	"github.com/solarhell/certship/internal/config"
	"github.com/solarhell/certship/pkg/ent"
)

//nolint:gochecknoglobals // 进程级数据库连接单例：logic、daemon、middleware 都经 GetClient 共享，Setup 只执行一次
var (
	client *ent.Client
	once   sync.Once
)

func GetClient() *ent.Client {
	if client == nil {
		panic("database client 未初始化，请先调用 Setup")
	}
	return client
}

// HasClient reports whether a database client is configured.
func HasClient() bool {
	return client != nil
}

// SetClientForTest replaces the global client for isolated integration tests and returns a restore callback.
func SetClientForTest(c *ent.Client) func() {
	prev := client
	client = c
	return func() {
		client = prev
	}
}

// MigrateOptions 是自动迁移的选项。
//
// 删列、删索引都打开:schema 是表结构的唯一来源,改语义的迁移在同一次发布里删掉旧列,
// 不留兼容层。发版前先用 `certship migrate-preview` 核对将执行的 DDL。
func MigrateOptions() []schema.MigrateOption {
	return []schema.MigrateOption{schema.WithDropColumn(true), schema.WithDropIndex(true)}
}

// open 连接 PostgreSQL 并返回 ent client,不执行迁移。
func open(ctx context.Context, cfg config.DatabaseConfig) (*ent.Client, error) {
	dsn := fmt.Sprintf(
		"host=%s port=%d user=%s password=%s dbname=%s sslmode=disable TimeZone=Asia/Shanghai",
		cfg.Host,
		cfg.Port,
		cfg.Username,
		cfg.Password,
		cfg.DB,
	)

	pgxCfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("解析 PostgreSQL DSN 失败: %w", err)
	}

	db := stdlib.OpenDB(*pgxCfg)
	db.SetMaxIdleConns(5)
	db.SetMaxOpenConns(10)
	db.SetConnMaxLifetime(5 * time.Minute)

	if err = db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("PostgreSQL ping 失败: %w", err)
	}
	return ent.NewClient(ent.Driver(entsql.OpenDB(entdialect.Postgres, db))), nil
}

// PreviewMigration 把自动迁移将要执行的 DDL 写到 w,不修改数据库。
func PreviewMigration(ctx context.Context, cfg config.DatabaseConfig, w io.Writer) error {
	c, err := open(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	return c.Schema.WriteTo(ctx, w, MigrateOptions()...)
}

func Setup(cfg config.DatabaseConfig) {
	once.Do(func() {
		var err error
		client, err = open(context.Background(), cfg)
		if err != nil {
			panic(err)
		}

		zap.L().Info("数据库连接成功，开始执行 migration")
		if err = client.Schema.Create(context.Background(), MigrateOptions()...); err != nil {
			panic(fmt.Errorf("数据库 migration 失败: %w", err))
		}
		zap.L().Info("数据库 migration 完成")

		if err = ensureAppSettings(context.Background()); err != nil {
			panic(fmt.Errorf("初始化全局配置失败: %w", err))
		}
	})
}
