package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// uploadTokenHeader carries proof that the sender passed the step-up check for
// this upload, so a long upload can outlive the step-up window without leaving
// later chunks open to any other admin session.
const uploadTokenHeader = "X-Upload-Token"

const uploadTokenTTL = 24 * time.Hour

// uploadTokenKey is per process: after a restart the client confirms again.
var uploadTokenKey = func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("upload token key: " + err.Error())
	}
	return k
}()

func uploadTokenMAC(expiry, userID, nodeID, path string) string {
	m := hmac.New(sha256.New, uploadTokenKey)
	fmt.Fprintf(m, "%q %q %q %q", expiry, userID, nodeID, path)
	return hex.EncodeToString(m.Sum(nil))
}

func newUploadToken(userID, nodeID, path string, now time.Time) string {
	expiry := strconv.FormatInt(now.Add(uploadTokenTTL).Unix(), 10)
	return expiry + "." + uploadTokenMAC(expiry, userID, nodeID, path)
}

func validUploadToken(token, userID, nodeID, path string, now time.Time) bool {
	expiry, mac, ok := strings.Cut(token, ".")
	if !ok || !hmac.Equal([]byte(mac), []byte(uploadTokenMAC(expiry, userID, nodeID, path))) {
		return false
	}
	unix, err := strconv.ParseInt(expiry, 10, 64)
	return err == nil && now.Unix() < unix
}
