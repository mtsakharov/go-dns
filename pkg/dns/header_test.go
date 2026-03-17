package dns

import (
	"testing"
)

func TestMarshalRoundtrip(t *testing.T) {
	original := DNSHeader{
		ID:      1234,
		QR:      1,
		OPCODE:  0,
		AA:      0,
		TC:      0,
		RD:      0,
		RA:      0,
		Z:       0,
		RCODE:   0,
		QDCount: 0,
		ANCount: 0,
		NSCount: 0,
		ARCount: 0,
	}

	data := original.Marshal()
	if len(data) != HeaderSize {
		t.Fatalf("expected %d bytes, got %d", HeaderSize, len(data))
	}

	parsed, err := ParseHeader(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if parsed != original {
		t.Errorf("roundtrip mismatch:\n  got:  %+v\n  want: %+v", parsed, original)
	}
}

func TestMarshalAllFlags(t *testing.T) {
	original := DNSHeader{
		ID:      0xABCD,
		QR:      1,
		OPCODE:  15,
		AA:      1,
		TC:      1,
		RD:      1,
		RA:      1,
		Z:       7,
		RCODE:   15,
		QDCount: 1,
		ANCount: 2,
		NSCount: 3,
		ARCount: 4,
	}

	parsed, err := ParseHeader(original.Marshal())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if parsed != original {
		t.Errorf("roundtrip mismatch:\n  got:  %+v\n  want: %+v", parsed, original)
	}
}

func TestParseHeaderTooShort(t *testing.T) {
	_, err := ParseHeader([]byte{0x00, 0x01})
	if err == nil {
		t.Fatal("expected error for short buffer, got nil")
	}
}
