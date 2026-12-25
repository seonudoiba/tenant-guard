// Signs a tenant-guard v1 token.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// TenantToken signs a token. key is the content of the key file, as bytes,
// without surrounding whitespace.
func TenantToken(tenant string, key []byte, ttl time.Duration, actor string) string {
	b64 := base64.RawURLEncoding.EncodeToString
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	expiry := strconv.FormatInt(time.Now().Add(ttl).Unix(), 10)
	payload := strings.Join([]string{"v1", b64([]byte(tenant)), b64([]byte(actor)), expiry, b64(nonce)}, ".")
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	return payload + "." + b64(mac.Sum(nil))
}

// go run sign.go <tenant> <key file> [actor]
func main() {
	key, err := os.ReadFile(os.Args[2])
	if err != nil {
		panic(err)
	}
	actor := ""
	if len(os.Args) > 3 {
		actor = os.Args[3]
	}
	fmt.Println(TenantToken(os.Args[1], bytes.TrimSpace(key), time.Hour, actor))
}
