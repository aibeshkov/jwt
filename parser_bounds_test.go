package jwt_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// A numeric date claim whose magnitude is outside what time.Unix can
// represent without its own internal arithmetic wrapping (seconds near or
// beyond the int64 range, or a non-finite float from an overflowing
// json.Number) must be rejected rather than silently turned into an
// arbitrary time.
func TestNumericDateRejectsOutOfRangeValues(t *testing.T) {
	cases := []string{
		`1e19`,
		`9223372036854775807`,
		`1e999`,
	}
	for _, raw := range cases {
		var nd jwt.NumericDate
		if err := nd.UnmarshalJSON([]byte(raw)); err == nil {
			t.Errorf("value %s: expected an error, got none (time=%v)", raw, nd.Time)
		}
	}

	var nd jwt.NumericDate
	if err := nd.UnmarshalJSON([]byte(`NaN`)); err == nil {
		t.Error("expected an error for a non-numeric JSON value, got none")
	}
}

func sign(t *testing.T, signingInput string, secret []byte) string {
	t.Helper()
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// With WithJSONNumber, claims are decoded with a streaming json.Decoder
// instead of json.Unmarshal. Decoder.Decode only consumes one top-level
// JSON value and, unlike Unmarshal, does not itself reject bytes left
// over afterwards; a validly signed token whose claims segment has a
// trailing JSON value must still be rejected.
func TestParseRejectsTrailingDataInClaimsWithJSONNumber(t *testing.T) {
	secret := []byte("test-secret")

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice"}0`))
	token := sign(t, header+"."+claims, secret)

	keyFunc := func(*jwt.Token) (any, error) { return secret, nil }

	_, err := jwt.NewParser(jwt.WithJSONNumber()).Parse(token, keyFunc)
	if err == nil {
		t.Fatal("expected an error for trailing data after the claims JSON value, got none")
	}
}
