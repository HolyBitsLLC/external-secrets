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
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/external-secrets/external-secrets/providers/v1/vaultwarden/internal/crypto"
)

// itemKeyMaterial returns a deterministic 64-byte per-item key (AES half then
// HMAC half) that differs from the harness scope keys.
func itemKeyMaterial() []byte {
	key := make([]byte, 64)
	for i := range key {
		key[i] = byte(0xA0 + i)
	}
	return key
}

// wrapItemKey wraps raw per-item key bytes under the given scope key, the way a
// Bitwarden client does when it attaches a per-item key to a cipher.
func wrapItemKey(t *testing.T, raw []byte, encKey, macKey []byte) string {
	t.Helper()
	blob, err := crypto.Encrypt(raw, encKey, macKey)
	if err != nil {
		t.Fatalf("wrapping item key: %v", err)
	}
	return blob
}

// cipherWithItemKey builds a SecureNote whose name/notes are encrypted with the
// item's own key rather than the scope key. orgID selects which scope key wraps
// the item key; targetOrgID is the cipher's organizationId tag.
func cipherWithItemKey(t *testing.T, id, name, notes string, targetOrgID string, scopeEnc, scopeMac []byte) vaultwardenCipher {
	t.Helper()
	raw := itemKeyMaterial()
	itemEnc, itemMac := raw[:32], raw[32:]

	var org any
	if targetOrgID != "" {
		org = targetOrgID
	}
	return vaultwardenCipher{
		ID:             id,
		Type:           2,
		Name:           enc(t, name, itemEnc, itemMac),
		Notes:          enc(t, notes, itemEnc, itemMac),
		OrganizationID: org,
		Key:            wrapItemKey(t, raw, scopeEnc, scopeMac),
	}
}

func TestUnwrapItemKeySplitsHalves(t *testing.T) {
	raw := itemKeyMaterial()
	blob := wrapItemKey(t, raw, testEncKey, testMacKey)

	gotEnc, gotMac, err := unwrapItemKey(blob, testEncKey, testMacKey)
	if err != nil {
		t.Fatalf("unwrapItemKey: %v", err)
	}
	if !bytes.Equal(gotEnc, raw[:32]) {
		t.Errorf("encryption half mismatch")
	}
	if !bytes.Equal(gotMac, raw[32:]) {
		t.Errorf("mac half mismatch")
	}
}

func TestUnwrapItemKeyRejectsWrongLength(t *testing.T) {
	blob := wrapItemKey(t, make([]byte, 32), testEncKey, testMacKey)
	if _, _, err := unwrapItemKey(blob, testEncKey, testMacKey); err == nil {
		t.Fatal("expected an error for a 32-byte item key, got nil")
	}
}

// TestKeysForPrefersItemKey is the regression guard for the reported bug: an
// item wrapped with its own key must decrypt under that key, not the scope key.
func TestKeysForPrefersItemKey(t *testing.T) {
	got := cipherWithItemKey(t, "id-1", "k8s/crossplane-gcp", `{"private_key":"x"}`,
		"org-1", testEncKey, testMacKey)
	tok := &cachedToken{symEncKey: testEncKey, symMacKey: testMacKey}

	name, ok := cipherName(&got, tok)
	if !ok {
		t.Fatal("cipherName could not decrypt a per-item-key cipher")
	}
	if name != "k8s/crossplane-gcp" {
		t.Errorf("cipherName = %q, want %q", name, "k8s/crossplane-gcp")
	}
}

// TestFindCipherByNameResolvesItemKeyCipher covers the exact failure mode: the
// name lookup used to skip the cipher and report `secret "..." not found`.
func TestFindCipherByNameResolvesItemKeyCipher(t *testing.T) {
	got := cipherWithItemKey(t, "id-1", "k8s/hermes", "notes", "org-1", testEncKey, testMacKey)
	tok := &cachedToken{symEncKey: testEncKey, symMacKey: testMacKey}

	found, err := findCipherByName([]vaultwardenCipher{got}, "k8s/hermes", tok)
	if err != nil {
		t.Fatalf(`findCipherByName reported the item missing: %v`, err)
	}
	if found.ID != "id-1" {
		t.Errorf("found id = %q, want id-1", found.ID)
	}
}

// TestGetCipherValueDecryptsItemKeyNotes asserts the value read path (not just
// the name) uses the item key.
func TestGetCipherValueDecryptsItemKeyNotes(t *testing.T) {
	got := cipherWithItemKey(t, "id-1", "name", "the-secret", "org-1", testEncKey, testMacKey)
	tok := &cachedToken{symEncKey: testEncKey, symMacKey: testMacKey}

	val, err := decryptCipherPrimaryValue(&got, tok)
	if err != nil {
		t.Fatalf("decryptCipherPrimaryValue: %v", err)
	}
	if val != "the-secret" {
		t.Errorf("value = %q, want %q", val, "the-secret")
	}
}

// TestKeysForUsesOrgKeyToUnwrapItemKey covers the org-scoped shape, where the
// per-item key is wrapped under the org key rather than the user key.
func TestKeysForUsesOrgKeyToUnwrapItemKey(t *testing.T) {
	orgEnc := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	orgMac := []byte("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

	got := cipherWithItemKey(t, "id-1", "k8s/onstar2mqtt-onstar-credentials", "creds", "org-1", orgEnc, orgMac)
	tok := &cachedToken{
		symEncKey: testEncKey,
		symMacKey: testMacKey,
		orgID:     "org-1",
		orgEncKey: orgEnc,
		orgMacKey: orgMac,
	}

	name, ok := cipherName(&got, tok)
	if !ok {
		t.Fatal("cipherName could not decrypt an org cipher wrapped with its own key")
	}
	if name != "k8s/onstar2mqtt-onstar-credentials" {
		t.Errorf("cipherName = %q", name)
	}
}

// TestKeysForFallsBackWhenItemKeyUndecryptable keeps the pre-existing behaviour
// when the blob is not a usable item key: try the scope key rather than
// refusing the cipher outright.
func TestKeysForFallsBackWhenItemKeyUndecryptable(t *testing.T) {
	got := noteCipher(t, "id-1", "plain-item", "notes", "")
	got.Key = "2.this-is-not-a-valid-enc-string"

	tok := &cachedToken{symEncKey: testEncKey, symMacKey: testMacKey}
	name, ok := cipherName(&got, tok)
	if !ok {
		t.Fatal("expected the scope-key fallback to still decrypt the name")
	}
	if name != "plain-item" {
		t.Errorf("cipherName = %q, want plain-item", name)
	}
}

// TestBuildCipherBodyKeepsItemKeyOnUpdate asserts an update re-encrypts with the
// item's key and echoes the key, so a push cannot strand the ciphertext.
func TestBuildCipherBodyKeepsItemKeyOnUpdate(t *testing.T) {
	raw := itemKeyMaterial()
	existing := &vaultwardenCipher{
		ID:   "id-1",
		Type: 2,
		Key:  wrapItemKey(t, raw, testEncKey, testMacKey),
	}
	tok := &cachedToken{symEncKey: testEncKey, symMacKey: testMacKey}

	body, err := (&Client{}).buildCipherBody("name", "notes", existing, tok)
	if err != nil {
		t.Fatalf("buildCipherBody: %v", err)
	}
	var parsed cipherCreateBody
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("unmarshalling body: %v", err)
	}
	if parsed.Key != existing.Key {
		t.Error("body did not echo the existing per-item key")
	}
	decName, err := crypto.DecryptString(parsed.Name, raw[:32], raw[32:])
	if err != nil {
		t.Fatalf("decrypting body name with the item key: %v", err)
	}
	if decName != "name" {
		t.Errorf("decrypted name = %q, want name", decName)
	}
}

// TestBuildCipherBodyOmitsKeyOnCreate keeps create bodies unchanged.
func TestBuildCipherBodyOmitsKeyOnCreate(t *testing.T) {
	tok := &cachedToken{symEncKey: testEncKey, symMacKey: testMacKey}
	body, err := (&Client{}).buildCipherBody("name", "notes", nil, tok)
	if err != nil {
		t.Fatalf("buildCipherBody: %v", err)
	}
	if strings.Contains(string(body), `"key"`) {
		t.Errorf("create body should not carry a key field: %s", body)
	}
}
