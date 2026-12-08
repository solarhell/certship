package model

import "math"

// ClampUint32 把非负计数转换为 proto 的 uint32 字段，越界时截断到取值范围内。
func ClampUint32(n int) uint32 {
	if n < 0 {
		return 0
	}
	if n > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(n)
}

// ClampInt32 把 int 转换为 proto 的 int32 字段，越界时截断到取值范围内。
func ClampInt32(n int) int32 {
	if n < math.MinInt32 {
		return math.MinInt32
	}
	if n > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(n)
}

// CountToUint64 把数据库计数转换为 proto 的 uint64 字段，负数按 0 处理。
func CountToUint64(n int) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n)
}
