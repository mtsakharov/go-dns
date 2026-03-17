package dns

import (
	"encoding/binary"
	"fmt"
)

// DNSHeader represents the 12-byte header of a DNS message as defined in RFC 1035.
//
// The header is the first section of every DNS message and contains metadata
// about the query or response, including the operation type, flags, and the
// number of records present in each section of the message.
//
// The Flags field is a 16-bit bitmask composed of the following subfields:
//
//	Bit 15      QR     Query/Response flag (0 = query, 1 = response)
//	Bits 14-11  OPCODE Operation code (standard query, inverse query, status, etc.)
//	Bit 10      AA     Authoritative Answer
//	Bit 9       TC     Truncated message
//	Bit 8       RD     Recursion Desired
//	Bit 7       RA     Recursion Available
//	Bits 6-4    Z      Reserved for future use (must be zero)
//	Bits 3-0    RCODE  Response code indicating success or failure
//
// See RFC 1035, Section 4.1.1 for the full DNS message format specification
type DNSHeader struct {
	ID      uint16 // 16 bits - Packet Identifier
	QR      byte   // 1 bit  - Query/Response (0=query, 1=response)
	OPCODE  byte   // 4 bits - Operation Code
	AA      byte   // 1 bit  - Authoritative Answer
	TC      byte   // 1 bit  - Truncation
	RD      byte   // 1 bit  - Recursion Desired
	RA      byte   // 1 bit  - Recursion Available
	Z       byte   // 3 bits - Reserved (DNSSEC)
	RCODE   byte   // 4 bits - Response Code
	QDCount uint16 // 16 bits - Question Count
	ANCount uint16 // 16 bits - Answer Record Count
	NSCount uint16 // 16 bits - Authority Record Count
	ARCount uint16 // 16 bits - Additional Record Count
}

const HeaderSize = 12

// Marshal packs the header into 12 bytes (big-endian).
func (h *DNSHeader) Marshal() []byte {
	buf := make([]byte, HeaderSize)

	binary.BigEndian.PutUint16(buf[0:2], h.ID)

	flags := uint16(h.QR&0x1) << 15
	flags |= uint16(h.OPCODE&0xF) << 11
	flags |= uint16(h.AA&0x1) << 10
	flags |= uint16(h.TC&0x1) << 9
	flags |= uint16(h.RD&0x1) << 8
	flags |= uint16(h.RA&0x1) << 7
	flags |= uint16(h.Z&0x7) << 4
	flags |= uint16(h.RCODE & 0xF)
	binary.BigEndian.PutUint16(buf[2:4], flags)

	binary.BigEndian.PutUint16(buf[4:6], h.QDCount)
	binary.BigEndian.PutUint16(buf[6:8], h.ANCount)
	binary.BigEndian.PutUint16(buf[8:10], h.NSCount)
	binary.BigEndian.PutUint16(buf[10:12], h.ARCount)

	return buf
}

// ParseHeader unpacks 12 bytes into a DNSHeader.
func ParseHeader(data []byte) (DNSHeader, error) {
	if len(data) < HeaderSize {
		return DNSHeader{}, fmt.Errorf("buffer too short: need %d bytes, got %d", HeaderSize, len(data))
	}

	flags := binary.BigEndian.Uint16(data[2:4])

	return DNSHeader{
		ID:      binary.BigEndian.Uint16(data[0:2]),
		QR:      byte(flags >> 15 & 0x1),
		OPCODE:  byte(flags >> 11 & 0xF),
		AA:      byte(flags >> 10 & 0x1),
		TC:      byte(flags >> 9 & 0x1),
		RD:      byte(flags >> 8 & 0x1),
		RA:      byte(flags >> 7 & 0x1),
		Z:       byte(flags >> 4 & 0x7),
		RCODE:   byte(flags & 0xF),
		QDCount: binary.BigEndian.Uint16(data[4:6]),
		ANCount: binary.BigEndian.Uint16(data[6:8]),
		NSCount: binary.BigEndian.Uint16(data[8:10]),
		ARCount: binary.BigEndian.Uint16(data[10:12]),
	}, nil
}
