package server

import (
	"fmt"
	"log"
	"net"

	"github.com/codecrafters-io/dns-server-starter-go/pkg/dns"
)

type UDPServer struct {
	addr     string
	resolver string
	conn     *net.UDPConn
}

func New(addr, resolver string) *UDPServer {
	return &UDPServer{addr: addr, resolver: resolver}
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

	log.Printf("DNS server listening on %s (resolver: %s)", s.addr, s.resolver)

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

	// Parse questions from request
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

	var answers []dns.Answer

	if s.resolver != "" {
		// Forward each question individually to the resolver
		// (resolver won't respond if there are multiple questions)
		for _, q := range questions {
			fwdAnswers, err := s.forward(reqHeader, q)
			if err != nil {
				log.Printf("Forward failed for %s: %v", q.Name, err)
				continue
			}
			answers = append(answers, fwdAnswers...)
		}
	} else {
		// No resolver — respond with placeholder (previous stages)
		for _, q := range questions {
			answers = append(answers, dns.Answer{
				Name:   q.Name,
				Type:   q.Type,
				Class:  q.Class,
				TTL:    60,
				RDData: net.IPv4(8, 8, 8, 8).To4(),
			})
		}
	}

	// RCODE: 0 if standard query, 4 otherwise
	var rcode byte
	if reqHeader.OPCODE != 0 {
		rcode = 4
	}

	respHeader := dns.DNSHeader{
		ID:      reqHeader.ID, // mimic original tester ID
		QR:      1,
		OPCODE:  reqHeader.OPCODE,
		AA:      0,
		TC:      0,
		RD:      reqHeader.RD,
		RA:      0,
		Z:       0,
		RCODE:   rcode,
		QDCount: uint16(len(questions)),
		ANCount: uint16(len(answers)),
		NSCount: 0,
		ARCount: 0,
	}

	// Build response: header + questions + answers
	response := respHeader.Marshal()
	for _, q := range questions {
		response = append(response, q.Marshal()...)
	}
	for _, a := range answers {
		response = append(response, a.Marshal()...)
	}

	_, err = s.conn.WriteToUDP(response, source)
	if err != nil {
		return fmt.Errorf("sending response: %w", err)
	}

	log.Printf("Sent response to %s (ID: %d, questions: %d, answers: %d)",
		source, respHeader.ID, len(questions), len(answers))

	return nil
}

// forward sends a single question to the upstream resolver and parses the answers.
func (s *UDPServer) forward(origHeader dns.DNSHeader, q dns.Question) ([]dns.Answer, error) {
	resolverAddr, err := net.ResolveUDPAddr("udp", s.resolver)
	if err != nil {
		return nil, fmt.Errorf("resolving resolver address: %w", err)
	}

	conn, err := net.DialUDP("udp", nil, resolverAddr)
	if err != nil {
		return nil, fmt.Errorf("connecting to resolver: %w", err)
	}
	defer conn.Close()

	// Build a single-question query packet
	fwdHeader := dns.DNSHeader{
		ID:      origHeader.ID,
		QR:      0, // query
		OPCODE:  origHeader.OPCODE,
		AA:      0,
		TC:      0,
		RD:      origHeader.RD,
		RA:      0,
		Z:       0,
		RCODE:   0,
		QDCount: 1,
		ANCount: 0,
		NSCount: 0,
		ARCount: 0,
	}

	packet := fwdHeader.Marshal()
	packet = append(packet, q.Marshal()...)

	_, err = conn.Write(packet)
	if err != nil {
		return nil, fmt.Errorf("sending to resolver: %w", err)
	}

	// Read response
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("reading from resolver: %w", err)
	}
	buf = buf[:n]

	// Parse response header
	respHeader, err := dns.ParseHeader(buf)
	if err != nil {
		return nil, fmt.Errorf("parsing resolver response header: %w", err)
	}

	// Skip past questions in the response
	offset := dns.HeaderSize
	for i := 0; i < int(respHeader.QDCount); i++ {
		_, newOffset, err := dns.ParseQuestion(buf, offset)
		if err != nil {
			return nil, fmt.Errorf("parsing resolver response question %d: %w", i, err)
		}
		offset = newOffset
	}

	// Parse answers
	var answers []dns.Answer
	for i := 0; i < int(respHeader.ANCount); i++ {
		a, newOffset, err := dns.ParseAnswer(buf, offset)
		if err != nil {
			return nil, fmt.Errorf("parsing resolver response answer %d: %w", i, err)
		}
		answers = append(answers, a)
		offset = newOffset
	}

	return answers, nil
}
