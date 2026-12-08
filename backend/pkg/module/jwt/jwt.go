package jwt

import (
	"errors"
	"fmt"
	"time"
	"uuid"

	jwtlib "github.com/golang-jwt/jwt/v5"
)

type claims struct {
	jwtlib.RegisteredClaims

	AdminID string `json:"admin_id"`
}

func GenerateToken(adminID, secret string) (string, error) {
	t := jwtlib.NewWithClaims(jwtlib.SigningMethodHS256, claims{
		Issuer:    "",
		Subject:   "",
		Audience:  nil,
		ExpiresAt: nil, // 会话有效性由 auth_token 表控制，JWT 本身不设过期
		NotBefore: nil,
		IssuedAt:  jwtlib.NewNumericDate(time.Now()),
		ID:        uuid.New().String(),
		AdminID:   adminID,
	})
	return t.SignedString([]byte(secret))
}

func ParseToken(token, secret string) (string, error) {
	t, err := jwtlib.ParseWithClaims(token, new(claims), func(t *jwtlib.Token) (any, error) {
		if _, ok := t.Method.(*jwtlib.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return []byte(secret), nil
	})
	if err != nil {
		return "", err
	}
	c, ok := t.Claims.(*claims)
	if !ok || !t.Valid {
		return "", errors.New("invalid token")
	}
	return c.AdminID, nil
}
