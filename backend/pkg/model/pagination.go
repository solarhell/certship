package model

import "encoding/base64"

const (
	DefaultLimit uint64 = 20
	MaxLimit     uint64 = 100
)

func EncodeCursor(id string) string {
	return base64.StdEncoding.EncodeToString([]byte(id))
}

func DecodeCursor(cursor string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(cursor)
	if err != nil {
		return "", err
	}
	return string(decoded), nil
}

// NormalizeLimit 把请求的分页大小规范到 [1, MaxLimit]，0 表示使用 DefaultLimit。
func NormalizeLimit(limit uint64) int {
	if limit == 0 {
		return int(DefaultLimit)
	}
	if limit > MaxLimit {
		return int(MaxLimit)
	}
	return int(limit)
}
