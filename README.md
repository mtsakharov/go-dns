# DNS Server

A DNS server built from scratch in Go, capable of parsing and creating DNS packets, responding to DNS queries, and forwarding requests to upstream resolvers.

Built as part of the [CodeCrafters "Build Your Own DNS Server" Challenge](https://app.codecrafters.io/courses/dns-server/overview).

## Features

- Full DNS header parsing and serialization (RFC 1035 Section 4.1.1)
- Question section encoding/decoding with label compression support (RFC 1035 Section 4.1.4)
- Answer section (resource records) for A record responses
- Forwarding mode — proxies queries to an upstream resolver
- Multi-question splitting — resolvers that only accept single-question packets are handled transparently
- RCODE logic — returns `Not Implemented (4)` for non-standard opcodes

## Project Structure

```
dns-server/
├── main.go                     # Entrypoint, CLI flag parsing
├── go.mod
├── pkg/
│   ├── dns/
│   │   ├── header.go           # DNSHeader struct, Marshal, ParseHeader
│   │   ├── header_test.go
│   │   ├── question.go         # Question struct, EncodeName, DecodeName (with compression)
│   │   ├── question_test.go
│   │   ├── answer.go           # Answer (resource record) struct, Marshal, ParseAnswer
│   │   └── answer_test.go
│   └── server/
│       └── server.go           # UDP server, query handling, forwarding logic
```

## DNS Packet Layout

A DNS message consists of the following sections, sent over UDP on port 53 (or 2053 for this project):

```
+---------------------+
| Header (12 bytes)   |
+---------------------+
| Question Section    |
+---------------------+
| Answer Section      |
+---------------------+
| Authority Section   |  (not implemented)
+---------------------+
| Additional Section  |  (not implemented)
+---------------------+
```

### Header (12 bytes)

```
  0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                      ID                         |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|QR|   OPCODE  |AA|TC|RD|RA|   Z    |   RCODE    |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    QDCOUNT                      |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    ANCOUNT                      |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    NSCOUNT                      |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    ARCOUNT                      |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
```

### Domain Name Encoding

Domain names are encoded as a sequence of labels. Each label is prefixed with its length byte, and the sequence is terminated by a null byte:

```
google.com → 0x06 g o o g l e 0x03 c o m 0x00
```

Compressed labels use a 2-byte pointer (top 2 bits = `11`) referencing an earlier position in the packet.

### Record Types

| Type  | Value | Description          | RFC Reference |
|-------|-------|----------------------|---------------|
| A     | 1     | IPv4 host address    | [RFC 1035 §3.2.2](https://www.rfc-editor.org/rfc/rfc1035#section-3.2.2) |
| NS    | 2     | Authoritative name server | [RFC 1035 §3.2.2](https://www.rfc-editor.org/rfc/rfc1035#section-3.2.2) |
| CNAME | 5     | Canonical name alias | [RFC 1035 §3.2.2](https://www.rfc-editor.org/rfc/rfc1035#section-3.2.2) |
| SOA   | 6     | Start of authority   | [RFC 1035 §3.2.2](https://www.rfc-editor.org/rfc/rfc1035#section-3.2.2) |
| MX    | 15    | Mail exchange        | [RFC 1035 §3.2.2](https://www.rfc-editor.org/rfc/rfc1035#section-3.2.2) |
| AAAA  | 28    | IPv6 host address    | [RFC 3596](https://www.rfc-editor.org/rfc/rfc3596) |

## Usage

### Direct mode (responds with placeholder answers)

```sh
go run main.go
```

### Forwarding mode (proxies to upstream resolver)

```sh
go run main.go --resolver 8.8.8.8:53
```

### Testing with dig

```sh
# Single query
dig @127.0.0.1 -p 2053 google.com

# Verify response
dig @127.0.0.1 -p 2053 codecrafters.io A
```

## Running Tests

```sh
go test ./... -v
```

## References

- [RFC 1035 — Domain Names: Implementation and Specification](https://www.rfc-editor.org/rfc/rfc1035)
   - [§3.2.2 — TYPE values](https://www.rfc-editor.org/rfc/rfc1035#section-3.2.2)
   - [§4.1.1 — Header section format](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.1)
   - [§4.1.2 — Question section format](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.2)
   - [§4.1.3 — Resource record format](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.3)
   - [§4.1.4 — Message compression](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.4)
- [RFC 3596 — DNS Extensions for IPv6](https://www.rfc-editor.org/rfc/rfc3596)