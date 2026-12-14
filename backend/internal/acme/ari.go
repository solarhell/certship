package acme

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/go-acme/lego/v5/acme/api"
)

// ErrNoARI 表示 CA 未提供 ARI(RFC 9773)或返回了无效的建议窗口。
var ErrNoARI = api.ErrNoARI

// RenewalInfo 是 CA 对一张证书给出的续期建议。
type RenewalInfo struct {
	WindowStart    time.Time
	WindowEnd      time.Time
	ExplanationURL string
	// RetryAfter 是 CA 建议的下次查询间隔,未给出时为 0。
	RetryAfter time.Duration
}

// CertID 返回 leaf 的 ARI 证书 ID(RFC 9773 §4.1),同时用作订单的 replaces 字段。
func CertID(leaf *x509.Certificate) (string, error) {
	return api.MakeARICertID(leaf)
}

// RenewalInfo 查询 leaf 的 ARI 建议续期窗口。CA 不支持或窗口无效时返回 ErrNoARI。
func (m *Manager) RenewalInfo(ctx context.Context, account *Account, leaf *x509.Certificate) (*RenewalInfo, error) {
	client, err := m.newClient(account.user)
	if err != nil {
		return nil, err
	}
	info, err := client.Certificate.GetRenewalInfo(ctx, leaf)
	if err != nil {
		if errors.Is(err, api.ErrNoARI) {
			return nil, ErrNoARI
		}
		return nil, fmt.Errorf("get renewal info: %w", err)
	}
	return &RenewalInfo{
		WindowStart:    info.SuggestedWindow.Start.UTC(),
		WindowEnd:      info.SuggestedWindow.End.UTC(),
		ExplanationURL: info.ExplanationURL,
		RetryAfter:     info.RetryAfter,
	}, nil
}

// Profiles 返回 CA 目录公布的证书 profile(名称 → 说明链接)。
func (m *Manager) Profiles(ctx context.Context, account *Account) (map[string]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	client, err := m.newClient(account.user)
	if err != nil {
		return nil, err
	}
	return client.GetServerMetadata().Profiles, nil
}
