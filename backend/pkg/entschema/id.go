package entschema

import "uuid"

// newID 生成字符串形式的 UUIDv4 主键，格式与原 github.com/google/uuid.NewString 一致。
func newID() string {
	return uuid.New().String()
}
