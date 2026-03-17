package dns

import (
	"fmt"
	"strings"
)

// Question represents a single entry in the DNS question section.
type Question struct {
	Name  string // Domain name, e.g. "google.com"
	Type  uint16 // Record type (1=A, 5=CNAME, etc.)
	Class uint16 // Class (usually 1 for IN/Internet)
}

// EncodeName converts a domain name to DNS wire format.
// "google.com" → \x06google\x03com\x00
func EncodeName(name string) []byte {
	var buf []byte
	labels := strings.Split(name, ".")
	for _, label := range labels {
		buf = append(buf, byte(len(label)))
		buf = append(buf, []byte(label)...)
	}
	buf = append(buf, 0x00) // null terminator
	return buf
}

// DecodeName reads a domain name from DNS wire format starting at offset.
// Supports label compression (RFC 1035 Section 4.1.4): when the top 2 bits
// of a length byte are 11, the remaining 14 bits are a pointer to another
// position in the packet where the name continues.
// Returns the decoded name and the new offset after the name field.
func DecodeName(data []byte, offset int) (string, int, error) {
	var labels []string
	jumped := false
	returnOffset := 0 // where to resume after following a pointer
	maxJumps := 10    // safety limit to prevent infinite loops

	for jumps := 0; ; jumps++ {
		if jumps > maxJumps {
			return "", 0, fmt.Errorf("too many compression jumps (possible loop)")
		}
		if offset >= len(data) {
			return "", 0, fmt.Errorf("unexpected end of data at offset %d", offset)
		}

		length := int(data[offset])

		// Null terminator — end of name
		if length == 0 {
			offset++
			break
		}

		// Compression pointer: top 2 bits = 11
		if length&0xC0 == 0xC0 {
			if offset+1 >= len(data) {
				return "", 0, fmt.Errorf("compressed pointer extends beyond data at offset %d", offset)
			}
			if !jumped {
				// Save where to resume reading after the 2-byte pointer
				returnOffset = offset + 2
				jumped = true
			}
			// Follow the pointer: lower 14 bits = offset into packet
			pointer := int(data[offset]&0x3F)<<8 | int(data[offset+1])
			offset = pointer
			continue
		}

		// Normal label
		offset++
		if offset+length > len(data) {
			return "", 0, fmt.Errorf("label extends beyond data: need %d bytes at offset %d", length, offset)
		}
		labels = append(labels, string(data[offset:offset+length]))
		offset += length
	}

	// If we followed a pointer, return the saved offset (right after the pointer)
	// Otherwise return current offset (right after the null terminator)
	if jumped {
		return strings.Join(labels, "."), returnOffset, nil
	}
	return strings.Join(labels, "."), offset, nil
}

// Marshal encodes the question into DNS wire format.
func (q *Question) Marshal() []byte {
	buf := EncodeName(q.Name)
	// Type: 2 bytes big-endian
	buf = append(buf, byte(q.Type>>8), byte(q.Type))
	// Class: 2 bytes big-endian
	buf = append(buf, byte(q.Class>>8), byte(q.Class))
	return buf
}

// ParseQuestion reads a single question from data starting at offset.
// Returns the parsed question and the new offset.
func ParseQuestion(data []byte, offset int) (Question, int, error) {
	name, offset, err := DecodeName(data, offset)
	if err != nil {
		return Question{}, 0, fmt.Errorf("decoding name: %w", err)
	}

	if offset+4 > len(data) {
		return Question{}, 0, fmt.Errorf("not enough data for type/class at offset %d", offset)
	}

	qtype := uint16(data[offset])<<8 | uint16(data[offset+1])
	qclass := uint16(data[offset+2])<<8 | uint16(data[offset+3])
	offset += 4

	return Question{
		Name:  name,
		Type:  qtype,
		Class: qclass,
	}, offset, nil
}
