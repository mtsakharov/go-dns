package server

import (
	"fmt"
	"log"
	"net"

	"github.com/codecrafters-io/dns-server-starter-go/pkg/dns"
)

type UDPServer struct {
	addr string
	conn *net.UDPConn
}

func New(addr string) *UDPServer {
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
	reqHeader, err := dns.ParseHeader(data)
	if err != nil {
		return fmt.Errorf("parsing header: %w", err)
	}

	// Parse questions from the request (they start right after the 12-byte header)
	var questions []dns.Question
	offset := dns.HeaderSize
	for i := 0; i < int(reqHeader.QDCount); i++ {
		q, newOffset, err := dns.ParseQuestion(data, offset)
		if err != nil {
			return fmt.Errorf("parsing question %d: %w", i, err)
		}
		questions = append(questions, q)
		offset = newOffset
	}

	respHeader := dns.DNSHeader{
		ID:      reqHeader.ID,
		QR:      1,
		OPCODE:  reqHeader.OPCODE,
		AA:      0,
		TC:      0,
		RD:      reqHeader.RD,
		RA:      0,
		Z:       0,
		RCODE:   0,
		QDCount: uint16(len(questions)),
		ANCount: 0,
		NSCount: 0,
		ARCount: 0,
	}

	// Build response: header + question section
	response := respHeader.Marshal()
	for _, q := range questions {
		response = append(response, q.Marshal()...)
	}

	_, err = s.conn.WriteToUDP(response, source)
	if err != nil {
		return fmt.Errorf("sending response: %w", err)
	}

	log.Printf("Sent response to %s (ID: %d, questions: %d)",
		source, respHeader.ID, len(questions))

	return nil
}
