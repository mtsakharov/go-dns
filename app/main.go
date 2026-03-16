package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
)

type DNSHeader struct {
	ID      uint16 // 16 bits - Packet Identifier
	QR      byte   // 1 bit  - Query/Response Indicator (0=query, 1=response)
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

// Marshal packs the header into 12 bytes (big-endian per RFC 1035).
//
// Byte layout of the flags word (bytes 2-3):
//
//	Bit:  15    14-11   10   9    8    7    6-4    3-0
//	Field: QR | OPCODE | AA | TC | RD | RA |  Z  | RCODE
func (h *DNSHeader) Marshal() []byte {
	buf := make([]byte, 12)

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

// ParseDNSHeader unpacks 12 bytes into individual header fields.
func ParseDNSHeader(data []byte) (DNSHeader, error) {
	if len(data) < 12 {
		return DNSHeader{}, fmt.Errorf("buffer too short: need 12 bytes, got %d", len(data))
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

type UDPServer struct {
	addr string
	conn *net.UDPConn
}

func NewUDPServer(addr string) *UDPServer {
	return &UDPServer{addr: addr}
}

func (s *UDPServer) Start() error {
	udpAddr, err := net.ResolveUDPAddr("udp", s.addr)
	if err != nil {
		return fmt.Errorf("resolving address: %w", err)
	}

	s.conn, err = net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("binding to address: %w", err)
	}
	defer s.conn.Close()

	log.Printf("DNS server listening on %s", s.addr)

	buf := make([]byte, 512)
	for {
		size, source, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			log.Printf("Error receiving data: %v", err)
			break
		}

		log.Printf("Received %d bytes from %s", size, source)

		if err := s.handleQuery(buf[:size], source); err != nil {
			log.Printf("Error handling query from %s: %v", source, err)
		}
	}
	return nil
}

func (s *UDPServer) handleQuery(data []byte, source *net.UDPAddr) error {
	reqHeader, err := ParseDNSHeader(data)
	if err != nil {
		return fmt.Errorf("parsing header: %w", err)
	}

	respHeader := DNSHeader{
		ID:      reqHeader.ID,
		QR:      1, // Response
		OPCODE:  reqHeader.OPCODE,
		AA:      0,
		TC:      0,
		RD:      reqHeader.RD,
		RA:      0,
		Z:       0,
		RCODE:   0, // No error
		QDCount: 0,
		ANCount: 0,
		NSCount: 0,
		ARCount: 0,
	}

	_, err = s.conn.WriteToUDP(respHeader.Marshal(), source)
	if err != nil {
		return fmt.Errorf("sending response: %w", err)
	}

	log.Printf("Sent response to %s (ID: %d, OPCODE: %d, RCODE: %d)",
		source, respHeader.ID, respHeader.OPCODE, respHeader.RCODE)

	return nil
}

func main() {
	server := NewUDPServer("127.0.0.1:2053")
	if err := server.Start(); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}
