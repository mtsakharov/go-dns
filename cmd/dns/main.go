package main

import (
	"log"

	"github.com/codecrafters-io/dns-server-starter-go/pkg/server"
)

func main() {
	// start new udp server
	s := server.New("127.0.0.1:2053")
	if err := s.Start(); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}
