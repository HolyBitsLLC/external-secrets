//go:build vaultwarden || all_providers

/*
Copyright © The ESO Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package vaultwarden

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/external-secrets/external-secrets/providers/v1/vaultwarden/internal/crypto"
)

// TestGetSecretAttachmentFollowsMetadataURL is the regression test for the
// transport defect that shipped in v2.10.2/v2.10.3-holybits: the provider
// treated the attachment route's JSON metadata as ciphertext, so every real
// read failed with "invalid ciphertext". Vaultwarden 1.37.1 answers
// GET /api/ciphers/{id}/attachment/{aid} with the metadata envelope and serves
// the bytes at its `url`; this asserts the bytes are fetched from there and
// decrypted with the cipher key.
func TestGetSecretAttachmentFollowsMetadataURL(t *testing.T) {
	ctx := context.Background()
	c, fv := newHarness(t, nil)
	ciph := noteCipher(t, "c-1", "item", "", "")
	addAttachment(&ciph, t, "att-1", "cert.pem", nil)
	fv.setCiphers(ciph)

	blob, err := crypto.EncryptBlob([]byte("PEM-FROM-METADATA-URL"), testEncKey, testMacKey)
	require.NoError(t, err)
	fv.setAttachmentViaMetadata("c-1", "att-1", blob)

	got, err := c.GetSecret(ctx, ref("item", "cert.pem"))
	require.NoError(t, err)
	assert.Equal(t, "PEM-FROM-METADATA-URL", string(got))
	assert.Equal(t, 1, fv.count("attachment"), "the metadata route is fetched once")
	assert.Equal(t, 1, fv.count("attachment_bytes"), "the blob is fetched once from the metadata url")
	assert.Empty(t, fv.attachmentURLAuthorization(),
		"the Vaultwarden session header must never be forwarded to the metadata url")
}

// TestGetSecretAttachmentFollowsRelativeMetadataURL verifies a metadata url that
// is not absolute is resolved against the configured provider URL rather than
// rejected. Vaultwarden builds the url from its configured domain, but the
// fallback must not depend on that.
func TestGetSecretAttachmentFollowsRelativeMetadataURL(t *testing.T) {
	ctx := context.Background()
	c, fv := newHarness(t, nil)
	ciph := noteCipher(t, "c-1", "item", "", "")
	addAttachment(&ciph, t, "att-1", "rel.pem", nil)
	fv.setCiphers(ciph)

	blob, err := crypto.EncryptBlob([]byte("RELATIVE"), testEncKey, testMacKey)
	require.NoError(t, err)
	fv.setAttachmentViaMetadataURL("c-1", "att-1", blob, "/attachments/c-1/att-1?token=test-token")

	got, err := c.GetSecret(ctx, ref("item", "rel.pem"))
	require.NoError(t, err)
	assert.Equal(t, "RELATIVE", string(got))
}

// TestGetSecretAttachmentRawBytesFallback covers older Vaultwarden builds and
// self-hosted configurations that answer the attachment route with the
// encrypted blob directly. The raw body must keep working unchanged.
func TestGetSecretAttachmentRawBytesFallback(t *testing.T) {
	ctx := context.Background()
	c, fv := newHarness(t, nil)
	ciph := noteCipher(t, "c-1", "item", "", "")
	addAttachment(&ciph, t, "att-1", "raw.pem", nil)
	fv.setCiphers(ciph)

	blob, err := crypto.EncryptBlob([]byte("RAW-BYTES"), testEncKey, testMacKey)
	require.NoError(t, err)
	fv.setAttachment("c-1", "att-1", blob)

	got, err := c.GetSecret(ctx, ref("item", "raw.pem"))
	require.NoError(t, err)
	assert.Equal(t, "RAW-BYTES", string(got))
	assert.Equal(t, 0, fv.count("attachment_bytes"), "raw responses must not trigger a second fetch")
}

// TestGetSecretAttachmentRejectsNonHTTPURL ensures a metadata envelope cannot
// make the provider read a non-http(s) target such as file://.
func TestGetSecretAttachmentRejectsNonHTTPURL(t *testing.T) {
	ctx := context.Background()
	c, fv := newHarness(t, nil)
	ciph := noteCipher(t, "c-1", "item", "", "")
	addAttachment(&ciph, t, "att-1", "evil.bin", nil)
	fv.setCiphers(ciph)

	blob, err := crypto.EncryptBlob([]byte("NOPE"), testEncKey, testMacKey)
	require.NoError(t, err)
	fv.setAttachmentViaMetadataURL("c-1", "att-1", blob, "file:///etc/passwd")

	_, err = c.GetSecret(ctx, ref("item", "evil.bin"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported scheme")
	assert.Equal(t, 0, fv.count("attachment_bytes"), "an invalid url must not be fetched")
}

// TestGetSecretAttachmentURLErrorDoesNotLeakToken ensures a failed fetch of the
// metadata url does not surface the url — and therefore its short-lived token —
// in the error the operator sees.
func TestGetSecretAttachmentURLErrorDoesNotLeakToken(t *testing.T) {
	ctx := context.Background()
	c, fv := newHarness(t, nil)
	ciph := noteCipher(t, "c-1", "item", "", "")
	addAttachment(&ciph, t, "att-1", "gone.bin", nil)
	fv.setCiphers(ciph)

	blob, err := crypto.EncryptBlob([]byte("X"), testEncKey, testMacKey)
	require.NoError(t, err)
	fv.setAttachmentViaMetadataURL("c-1", "att-1", blob,
		"http://127.0.0.1:1/attachments/c-1/att-1?token=super-secret-download-token")

	_, err = c.GetSecret(ctx, ref("item", "gone.bin"))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "super-secret-download-token")
	assert.Contains(t, err.Error(), "downloading attachment url")
}

// TestParseAttachmentDownload pins the raw-vs-metadata decision: a JSON label or
// JSON-looking body is decoded, a binary body is left alone, and a JSON label
// whose body does not decode falls back to raw instead of failing.
func TestParseAttachmentDownload(t *testing.T) {
	for _, tc := range []struct {
		name        string
		contentType string
		body        string
		wantOK      bool
		wantURL     string
	}{
		{"json label", "application/json", `{"id":"a","url":"https://vw.test/x","object":"attachment"}`, true, "https://vw.test/x"},
		{"json charset", "application/json; charset=utf-8", `{"url":"/attachments/a/b"}`, true, "/attachments/a/b"},
		{"json-looking body", "application/octet-stream", `{"url":"/x"}`, true, "/x"},
		{"raw binary", "application/octet-stream", "\x02\x00\x01binary", false, ""},
		{"json label, empty url", "application/json", `{"id":"a"}`, false, ""},
		{"json label, binary body", "application/json", "\x02\x00\x01binary", false, ""},
		{"empty", "", "", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta, ok := parseAttachmentDownload(tc.contentType, []byte(tc.body))
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.wantURL, meta.URL)
		})
	}
}
