package dns

import (
	"bytes"
	"testing"
)

func TestEncodeName(t *testing.T) {
	got := EncodeName("google.com")
	want := []byte{6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0}

	if !bytes.Equal(got, want) {
		t.Errorf("EncodeName(\"google.com\")\n  got:  %v\n  want: %v", got, want)
	}
}

func TestDecodeName(t *testing.T) {
	data := []byte{6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0}
	name, offset, err := DecodeName(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name != "google.com" {
		t.Errorf("got name %q, want %q", name, "google.com")
	}
	if offset != 12 {
		t.Errorf("got offset %d, want 12", offset)
	}
}

func TestQuestionMarshalRoundtrip(t *testing.T) {
	original := Question{
		Name:  "codecrafters.io",
		Type:  1, // A record
		Class: 1, // IN
	}

	data := original.Marshal()
	parsed, _, err := ParseQuestion(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if parsed != original {
		t.Errorf("roundtrip mismatch:\n  got:  %+v\n  want: %+v", parsed, original)
	}
}

func TestDecodeNameCompressed(t *testing.T) {
	// Simulate a packet where:
	// offset 0: \x06google\x03com\x00  (google.com, 12 bytes)
	// offset 12: \x03api + pointer to offset 0 (api.google.com)
	data := []byte{
		6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0, // offset 0-11: "google.com"
		3, 'a', 'p', 'i', 0xC0, 0x00, // offset 12-17: "api" + pointer to offset 0
	}

	name, offset, err := DecodeName(data, 12)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if name != "api.google.com" {
		t.Errorf("got name %q, want %q", name, "api.google.com")
	}
	// offset should land right after the 2-byte pointer (offset 18)
	if offset != 18 {
		t.Errorf("got offset %d, want 18", offset)
	}
}
