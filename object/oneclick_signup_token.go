// Copyright 2026 The Casdoor Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package object

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// oneClickSignupTokenTTL 一键注册凭证有效期：与调用方（Hub 后端）保存的注册票据有效期一致
const oneClickSignupTokenTTL = 10 * time.Minute

// oneClickSignupClaims 一键注册凭证载荷：绑定组织、应用、已通过运营商校验的手机号与过期时间
type oneClickSignupClaims struct {
	Organization string `json:"org"`
	Application  string `json:"app"`
	Phone        string `json:"phone"`
	ExpiresAt    int64  `json:"exp"`
}

func getOneClickSignupKey() ([]byte, error) {
	cert, err := getCert("admin", "cert-built-in")
	if err != nil {
		return nil, err
	}
	if cert == nil {
		return nil, fmt.Errorf("the cert: admin/cert-built-in is not found")
	}
	seed := cert.PrivateKey
	if cert.IsHsmKey() {
		seed, err = getHsmSecret(cert, "oneclick-signup")
		if err != nil {
			return nil, err
		}
	}
	if seed == "" {
		return nil, fmt.Errorf("the cert: admin/cert-built-in is not found")
	}
	key := sha256.Sum256([]byte("oneclick-signup:" + seed))
	return key[:], nil
}

func signOneClickSignupPayload(key []byte, payload string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// GenerateOneClickSignupToken 为已通过运营商校验但尚未注册的手机号签发短期注册凭证。
// 凭证无状态（HMAC 签名），由 /api/signup 校验并消费；手机号若已注册会因唯一性校验失败，
// 天然不可重复用于建号。
func GenerateOneClickSignupToken(organization string, application string, phone string) (string, error) {
	if organization == "" || application == "" || phone == "" {
		return "", fmt.Errorf("organization, application and phone are required for one-click signup token")
	}
	key, err := getOneClickSignupKey()
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(oneClickSignupClaims{
		Organization: organization,
		Application:  application,
		Phone:        phone,
		ExpiresAt:    time.Now().Add(oneClickSignupTokenTTL).Unix(),
	})
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + signOneClickSignupPayload(key, payload), nil
}

// VerifyOneClickSignupToken 校验一键注册凭证，返回其中的已验证手机号（E.164）
func VerifyOneClickSignupToken(token string, organization string, application string) (string, error) {
	token = strings.TrimSpace(token)
	payload, signature, ok := strings.Cut(token, ".")
	if !ok || payload == "" || signature == "" {
		return "", fmt.Errorf("the one-click signup token is invalid")
	}
	key, err := getOneClickSignupKey()
	if err != nil {
		return "", fmt.Errorf("the one-click signup token is invalid")
	}
	expected := signOneClickSignupPayload(key, payload)
	if !hmac.Equal([]byte(signature), []byte(expected)) {
		return "", fmt.Errorf("the one-click signup token is invalid")
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return "", fmt.Errorf("the one-click signup token is invalid")
	}
	var claims oneClickSignupClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return "", fmt.Errorf("the one-click signup token is invalid")
	}
	if claims.ExpiresAt <= time.Now().Unix() {
		return "", fmt.Errorf("the one-click signup token has expired, please use one-click login again")
	}
	if claims.Organization != organization || claims.Application != application {
		return "", fmt.Errorf("the one-click signup token does not belong to this application")
	}
	if claims.Phone == "" {
		return "", fmt.Errorf("the one-click signup token is invalid")
	}
	return claims.Phone, nil
}
