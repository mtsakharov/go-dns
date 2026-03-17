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
