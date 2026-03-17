package dns

import (
	"fmt"
	"net"
)

// Answer represents a single resource record in the DNS answer section (RFC 1035 Section 4.1.3).
type Answer struct {
	Name   string // Domain name
	Type   uint16 // Record type (1=A, 5=CNAME, etc.)
	Class  uint16 // Class (usually 1 for IN/Internet)
	TTL    uint32 // Time to live in seconds
	RDData net.IP // For A records: 4-byte IPv4 address
}

// Marshal encodes the answer into DNS wire format.
func (a *Answer) Marshal() []byte {
	buf := EncodeName(a.Name)

	// Type: 2 bytes
	buf = append(buf, byte(a.Type>>8), byte(a.Type))
	// Class: 2 bytes
	buf = append(buf, byte(a.Class>>8), byte(a.Class))
	// TTL: 4 bytes
	buf = append(buf, byte(a.TTL>>24), byte(a.TTL>>16), byte(a.TTL>>8), byte(a.TTL))

	// RDLENGTH + RDATA
	rdata := a.RDData.To4()
	if rdata == nil {
		rdata = []byte{0, 0, 0, 0}
	}
	rdLength := uint16(len(rdata))
	buf = append(buf, byte(rdLength>>8), byte(rdLength))
	buf = append(buf, rdata...)

	return buf
}

// ParseAnswer reads a single resource record from data starting at offset.
func ParseAnswer(data []byte, offset int) (Answer, int, error) {
	name, offset, err := DecodeName(data, offset)
	if err != nil {
		return Answer{}, 0, fmt.Errorf("decoding name: %w", err)
	}

	// Need at least 10 bytes: type(2) + class(2) + ttl(4) + rdlength(2)
	if offset+10 > len(data) {
		return Answer{}, 0, fmt.Errorf("not enough data for answer fields at offset %d", offset)
	}

	atype := uint16(data[offset])<<8 | uint16(data[offset+1])
	aclass := uint16(data[offset+2])<<8 | uint16(data[offset+3])
	ttl := uint32(data[offset+4])<<24 | uint32(data[offset+5])<<16 |
		uint32(data[offset+6])<<8 | uint32(data[offset+7])
	rdLength := uint16(data[offset+8])<<8 | uint16(data[offset+9])
	offset += 10

	if offset+int(rdLength) > len(data) {
		return Answer{}, 0, fmt.Errorf("RDATA extends beyond data at offset %d", offset)
	}

	rdata := make([]byte, rdLength)
	copy(rdata, data[offset:offset+int(rdLength)])
	offset += int(rdLength)

	return Answer{
		Name:   name,
		Type:   atype,
		Class:  aclass,
		TTL:    ttl,
		RDData: net.IP(rdata),
	}, offset, nil
}
