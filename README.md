# DNS Hijack Proxy

A high-performance DNS hijacking proxy server that selectively modifies DNS responses based on configurable rules. Built with Rust and Tokio for maximum performance and reliability.

## 🚀 Features

- **Domain Hijacking**: Supports exact domain matching and wildcard subdomain patterns
- **Multiple Record Types**: Hijacks A, AAAA, and SRV DNS records
- **Transparent Forwarding**: Automatically forwards unmatched queries to upstream DNS servers
- **Dual Protocol Support**: Handles both UDP and TCP DNS requests (compliant with RFC 1035/7766)
- **High Concurrency**: Asynchronous architecture using Tokio for handling thousands of concurrent requests
- **Cross-Platform**: Runs on Windows, Linux, and macOS
- **Production Ready**: Comprehensive error handling, logging, and resource management

## 📋 Requirements

- Rust 1.70 or later
- Administrator/root privileges to bind to port 53 (or use alternative port for testing)
- Network connectivity for upstream DNS forwarding

## 🔧 Installation

### Build from source

```bash
# Clone or navigate to the project directory
cd dns-hijack

# Build the project in release mode
cargo build --release
```

The compiled binary will be available at `target/release/dns-hijack`.

## 🚀 Running

### Production mode (port 53)

The server requires root/administrator privileges to bind to the standard DNS port 53:

```bash
# Linux/macOS
sudo ./target/release/dns-hijack

# Windows (run as Administrator)
.\target\release\dns-hijack.exe
```

### Development/Testing mode (alternative port)

For testing without root privileges, modify the `LISTEN_ADDR` constant in `src/main.rs`:

```rust
const LISTEN_ADDR: &str = "127.0.0.1:5353"; // Use non-privileged port
```

Then run without sudo:

```bash
./target/release/dns-hijack
```

## ⚙️ Configuration

Hijack rules are defined in `src/rules.rs` within the `get_rules()` function. Here's how to configure different types of rules:

### A Record Hijacking

```rust
matcher.add_rule(HijackRule {
    domain: Name::parse("example.com.", None).unwrap(),
    response: HijackResponse::A(std::net::Ipv4Addr::new(127, 0, 0, 1)),
});
```

### Wildcard Subdomain Matching

```rust
matcher.add_rule(HijackRule {
    domain: Name::parse("*.example.com.", None).unwrap(),
    response: HijackResponse::A(std::net::Ipv4Addr::new(127, 0, 0, 1)),
});
```

### AAAA Record Hijacking (IPv6)

```rust
matcher.add_rule(HijackRule {
    domain: Name::parse("ipv6.example.com.", None).unwrap(),
    response: HijackResponse::AAAA(std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)),
});
```

### SRV Record Hijacking

```rust
matcher.add_rule(HijackRule {
    domain: Name::parse("_http._tcp.proxy.", None).unwrap(),
    response: HijackResponse::SRV {
        priority: 0,
        weight: 0,
        port: 8080,
        target: "localproxy.".to_string(),
    },
});
```

## 🧪 Testing

Test the proxy using standard DNS tools like `dig` or `nslookup`:

### Basic A Record Testing

```bash
# Test A record hijacking
dig @127.0.0.1 example.com A

# Expected output: 127.0.0.1
```

### Wildcard Domain Testing

```bash
# Test wildcard matching
dig @127.0.0.1 www.example.com A
dig @127.0.0.1 api.example.com A

# Expected output: 127.0.0.1 (for any subdomain)
```

### IPv6 Record Testing

```bash
# Test AAAA record hijacking
dig @127.0.0.1 ipv6.example.com AAAA

# Expected output: ::1
```

### SRV Record Testing

```bash
# Test SRV record hijacking
dig @127.0.0.1 _http._tcp.proxy SRV

# Expected output: Priority 0, Weight 0, Port 8080, Target localproxy
```

### Transparent Forwarding Testing

```bash
# Test that unmatched queries are forwarded
dig @127.0.0.1 github.com A

# Expected output: Real GitHub IP address
```

### TCP Mode Testing

```bash
# Test TCP-based DNS queries
dig @127.0.0.1 +tcp example.com A

# Expected output: 127.0.0.1 via TCP
```

## 🏗️ Architecture

The project is organized into three main modules for maintainability and separation of concerns:

### `main.rs`
- Entry point for the application
- Server initialization and configuration
- UDP and TCP listener management
- Graceful shutdown handling
- Signal processing (Ctrl+C, SIGTERM)

### `rules.rs`
- Rule data structures (`HijackRule`, `HijackResponse`, `RuleMatcher`)
- Exact and wildcard domain matching logic
- Type compatibility checking
- Rule management and storage

### `proxy.rs`
- DNS request parsing and validation
- Query processing pipeline
- Response construction for hijacked domains
- Upstream DNS forwarding
- TCP and UDP protocol handling

## 🔄 Workflow

```
Client Request → Parse Query → Check Rules
                                      ↓
                              Rule Found? ──Yes─→ Build Hijacked Response
                                      ↓ No
                              Forward to Upstream DNS → Return Real Response
```

## 📊 Performance

- **Async Architecture**: Built on Tokio for non-blocking I/O
- **Zero-Copy Parsing**: Efficient DNS message handling
- **Concurrent Processing**: Each query handled in separate async task
- **Optimized Binary**: Release builds with LTO and symbol stripping

## 🔒 Security Considerations

- **Network Exposure**: When binding to `0.0.0.0:53`, the proxy is accessible from all network interfaces
- **Upstream DNS**: Currently uses public DNS (8.8.8.8). Consider using internal DNS for production
- **Logging**: Enable appropriate log levels for monitoring and debugging
- **Input Validation**: All DNS queries are validated before processing

## 🚧 Future Enhancements

- Configuration file support (TOML/YAML)
- Dynamic rule management via HTTP API
- DNS-over-TLS/HTTPS upstream support
- Response caching for reduced latency
- Metrics and monitoring endpoints
- Rate limiting and access control
- DNSSEC validation

## 🤝 Contributing

This project is provided as-is for educational and testing purposes. For improvements or bug reports, please refer to the project repository.

## 📝 License

This project is provided as-is for educational and testing purposes. Use responsibly and in accordance with applicable laws and regulations.

## ⚠️ Disclaimer

This tool is intended for educational purposes, network testing, and legitimate DNS management. Unauthorized DNS hijacking may be illegal in your jurisdiction. Always obtain proper authorization before using this tool on networks you do not own.