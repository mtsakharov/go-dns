package dns

import (
	"net"
	"testing"
)

func TestAnswerMarshalRoundtrip(t *testing.T) {
	original := Answer{
		Name:   "codecrafters.io",
		Type:   1,
		Class:  1,
		TTL:    60,
		RDData: net.IPv4(8, 8, 8, 8).To4(),
	}

	data := original.Marshal()
	parsed, _, err := ParseAnswer(data, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if parsed.Name != original.Name {
		t.Errorf("Name: got %q, want %q", parsed.Name, original.Name)
	}
	if parsed.Type != original.Type {
		t.Errorf("Type: got %d, want %d", parsed.Type, original.Type)
	}
	if parsed.Class != original.Class {
		t.Errorf("Class: got %d, want %d", parsed.Class, original.Class)
	}
	if parsed.TTL != original.TTL {
		t.Errorf("TTL: got %d, want %d", parsed.TTL, original.TTL)
	}
	if !parsed.RDData.Equal(original.RDData) {
		t.Errorf("RDData: got %v, want %v", parsed.RDData, original.RDData)
	}
}
