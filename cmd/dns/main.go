package main

import (
	"flag"
	"log"
	"net"

	"github.com/codecrafters-io/dns-server-starter-go/pkg/server"
)

func main() {
	resolver := flag.String("resolver", "", "upstream DNS resolver address (ip:port)")
	flag.Parse()

	if *resolver != "" {
		if _, err := net.ResolveUDPAddr("udp", *resolver); err != nil {
			log.Fatalf("Invalid resolver address %q: %v", *resolver, err)
		}
	}

	s := server.New("127.0.0.1:2053", *resolver)
	if err := s.Start(); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}
