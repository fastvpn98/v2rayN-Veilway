package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const appVersion = "1.0.0"

type Config struct {
	WsURL        string   `json:"ws_url"`
	DialIP       string   `json:"dial_ip,omitempty"`
	SNI          string   `json:"sni,omitempty"`
	PrivateKey   string   `json:"private_key"`
	PublicKey    string   `json:"public_key"`
	PresharedKey string   `json:"preshared_key,omitempty"`
	Address      string   `json:"address"`
	DNS          []string `json:"dns,omitempty"`
	MTU          int      `json:"mtu,omitempty"`
	Keepalive    int      `json:"keepalive,omitempty"`
	Listen       string   `json:"listen,omitempty"`
	HTTPListen   string   `json:"http_listen,omitempty"`
	Insecure     bool     `json:"insecure,omitempty"`
	LogLevel     string   `json:"log_level,omitempty"`
}

func b64ToHexKey(k string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k))
	if err != nil {
		return "", err
	}
	if len(b) != 32 {
		return "", fmt.Errorf("invalid wireguard key length: %d (expected 32)", len(b))
	}
	return hex.EncodeToString(b), nil
}

func parseAddr(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Addr{}, err
		}
		return p.Addr(), nil
	}
	return netip.ParseAddr(s)
}

// wsBridge bridges WireGuard-Go's local UDP packets to a Veilway WebSocket relay.
type wsBridge struct {
	cfg       *Config
	udpConn   *net.UDPConn
	peerMu    sync.RWMutex
	wgPeer    *net.UDPAddr
	wsMu      sync.Mutex
	wsConn    *websocket.Conn
	writeMu   sync.Mutex
	closed    atomic.Bool
	dialCh    chan struct{}
	ctx       context.Context
	cancel    context.CancelFunc
	logSilent bool
}

func newWSBridge(ctx context.Context, cfg *Config) (*wsBridge, string, error) {
	udpAddr, err := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	udpConn, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		return nil, "", err
	}
	c, cancel := context.WithCancel(ctx)
	b := &wsBridge{
		cfg:       cfg,
		udpConn:   udpConn,
		dialCh:    make(chan struct{}, 1),
		ctx:       c,
		cancel:    cancel,
		logSilent: strings.EqualFold(cfg.LogLevel, "silent"),
	}
	go b.wsMaintainLoop()
	go b.udpReadLoop()
	return b, udpConn.LocalAddr().String(), nil
}

func (b *wsBridge) logf(format string, args ...any) {
	if !b.logSilent {
		log.Printf(format, args...)
	}
}

func (b *wsBridge) dialWS() (*websocket.Conn, error) {
	u, err := url.Parse(b.cfg.WsURL)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}
	sni := b.cfg.SNI
	if sni == "" {
		sni = host
	}

	dialer := websocket.Dialer{
		HandshakeTimeout: 12 * time.Second,
		TLSClientConfig: &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: b.cfg.Insecure,
			MinVersion:         tls.VersionTLS12,
		},
	}

	if strings.TrimSpace(b.cfg.DialIP) != "" {
		targetAddr := net.JoinHostPort(strings.TrimSpace(b.cfg.DialIP), port)
		baseDialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		dialer.NetDialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return baseDialer.DialContext(ctx, "tcp4", targetAddr)
		}
	}

	headers := http.Header{}
	headers.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

	ws, resp, err := dialer.DialContext(b.ctx, b.cfg.WsURL, headers)
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("ws dial failed (HTTP %d): %w", resp.StatusCode, err)
		}
		return nil, err
	}
	return ws, nil
}

func (b *wsBridge) wsMaintainLoop() {
	backoff := 500 * time.Millisecond
	for !b.closed.Load() {
		select {
		case <-b.ctx.Done():
			return
		default:
		}

		ws, err := b.dialWS()
		if err != nil {
			b.logf("[ws-bridge] connect error: %v (retrying in %v)", err, backoff)
			select {
			case <-b.ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 5*time.Second {
				backoff *= 2
			}
			continue
		}

		backoff = 500 * time.Millisecond
		b.logf("[ws-bridge] connected to %s (dial_ip=%q)", b.cfg.WsURL, b.cfg.DialIP)

		b.wsMu.Lock()
		b.wsConn = ws
		b.wsMu.Unlock()

		// Ping goroutine to keep Cloudflare/NAT connections alive
		pingDone := make(chan struct{})
		go func(conn *websocket.Conn) {
			ticker := time.NewTicker(25 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-pingDone:
					return
				case <-b.ctx.Done():
					return
				case <-ticker.C:
					b.writeMu.Lock()
					_ = conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
					err := conn.WriteMessage(websocket.PingMessage, nil)
					b.writeMu.Unlock()
					if err != nil {
						_ = conn.Close()
						return
					}
				}
			}
		}(ws)

		// Read loop from WS -> local WireGuard UDP socket
		for {
			msgType, data, err := ws.ReadMessage()
			if err != nil {
				if !b.closed.Load() {
					b.logf("[ws-bridge] read closed: %v", err)
				}
				break
			}
			if msgType != websocket.BinaryMessage || len(data) == 0 {
				continue
			}
			b.peerMu.RLock()
			peer := b.wgPeer
			b.peerMu.RUnlock()
			if peer != nil {
				_, _ = b.udpConn.WriteToUDP(data, peer)
			}
		}

		close(pingDone)
		b.wsMu.Lock()
		if b.wsConn == ws {
			b.wsConn = nil
		}
		b.wsMu.Unlock()
		_ = ws.Close()
	}
}

func (b *wsBridge) udpReadLoop() {
	buf := make([]byte, 65535)
	for !b.closed.Load() {
		n, addr, err := b.udpConn.ReadFromUDP(buf)
		if err != nil {
			if !b.closed.Load() {
				b.logf("[ws-bridge] udp read error: %v", err)
			}
			return
		}
		if n <= 0 {
			continue
		}
		b.peerMu.Lock()
		b.wgPeer = addr
		b.peerMu.Unlock()

		b.wsMu.Lock()
		ws := b.wsConn
		b.wsMu.Unlock()
		if ws == nil {
			continue
		}

		b.writeMu.Lock()
		_ = ws.SetWriteDeadline(time.Now().Add(8 * time.Second))
		err = ws.WriteMessage(websocket.BinaryMessage, buf[:n])
		b.writeMu.Unlock()
		if err != nil {
			_ = ws.Close()
		}
	}
}

func (b *wsBridge) Close() {
	b.closed.Store(true)
	b.cancel()
	b.wsMu.Lock()
	if b.wsConn != nil {
		_ = b.wsConn.Close()
	}
	b.wsMu.Unlock()
	_ = b.udpConn.Close()
}

// peekConn wraps a net.Conn with a bufio.Reader so we can inspect the first byte
// to multiplex SOCKS5 and HTTP proxy traffic on the same port.
type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekConn) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

func serveMixedProxy(ctx context.Context, listenAddr string, tnet *netstack.Net, silent bool) (net.Listener, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	if !silent {
		log.Printf("[proxy] mixed SOCKS5+HTTP listening on %s", listenAddr)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleClientConn(ctx, c, tnet)
		}
	}()
	return ln, nil
}

func handleClientConn(ctx context.Context, raw net.Conn, tnet *netstack.Net) {
	defer raw.Close()
	br := bufio.NewReaderSize(raw, 32*1024)
	_ = raw.SetReadDeadline(time.Now().Add(15 * time.Second))
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	_ = raw.SetReadDeadline(time.Time{})

	pc := &peekConn{Conn: raw, r: br}
	if first[0] == 0x05 {
		handleSOCKS5(ctx, pc, tnet)
	} else {
		handleHTTP(ctx, pc, br, tnet)
	}
}

func handleSOCKS5(ctx context.Context, c net.Conn, tnet *netstack.Net) {
	// Greeting: VER, NMETHODS, METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	// Accept NO AUTH (0x00)
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER, CMD, RSV, ATYP
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x05 {
		return
	}
	cmd := req[1]
	atyp := req[3]

	targetHost, targetPort, err := readSocksAddr(c, atyp)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	switch cmd {
	case 0x01: // CONNECT
		target := net.JoinHostPort(targetHost, strconv.Itoa(int(targetPort)))
		dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		remote, err := tnet.DialContext(dialCtx, "tcp", target)
		cancel()
		if err != nil {
			_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer remote.Close()
		_, err = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		if err != nil {
			return
		}
		relayBidirectional(c, remote)

	case 0x03: // UDP ASSOCIATE
		handleSOCKS5UDP(ctx, c, tnet)

	default:
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

func readSocksAddr(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case 0x01: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = net.IP(b).String()
	case 0x03: // Domain
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return "", 0, err
		}
		db := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(r, db); err != nil {
			return "", 0, err
		}
		host = string(db)
	case 0x04: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = net.IP(b).String()
	default:
		return "", 0, errors.New("unsupported atyp")
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(r, pb); err != nil {
		return "", 0, err
	}
	port := binary.BigEndian.Uint16(pb)
	return host, port, nil
}

func handleSOCKS5UDP(ctx context.Context, tcpConn net.Conn, tnet *netstack.Net) {
	udpLn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_, _ = tcpConn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpLn.Close()

	laddr := udpLn.LocalAddr().(*net.UDPAddr)
	resp := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(laddr.Port >> 8), byte(laddr.Port & 0xff)}
	if _, err := tcpConn.Write(resp); err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64)
		for {
			if _, err := tcpConn.Read(buf); err != nil {
				_ = udpLn.Close()
				return
			}
		}
	}()

	type udpSession struct {
		remote net.Conn
		last   atomic.Int64
	}
	var sessMu sync.Mutex
	sessions := make(map[string]*udpSession)
	defer func() {
		sessMu.Lock()
		for _, s := range sessions {
			_ = s.remote.Close()
		}
		sessMu.Unlock()
	}()

	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := udpLn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 10 || buf[2] != 0x00 { // no fragmentation
			continue
		}
		atyp := buf[3]
		var host string
		var port uint16
		var hdrLen int
		switch atyp {
		case 0x01:
			if n < 10 {
				continue
			}
			host = net.IP(buf[4:8]).String()
			port = binary.BigEndian.Uint16(buf[8:10])
			hdrLen = 10
		case 0x03:
			dlen := int(buf[4])
			if n < 7+dlen {
				continue
			}
			host = string(buf[5 : 5+dlen])
			port = binary.BigEndian.Uint16(buf[5+dlen : 7+dlen])
			hdrLen = 7 + dlen
		case 0x04:
			if n < 22 {
				continue
			}
			host = net.IP(buf[4:20]).String()
			port = binary.BigEndian.Uint16(buf[20:22])
			hdrLen = 22
		default:
			continue
		}

		payload := make([]byte, n-hdrLen)
		copy(payload, buf[hdrLen:n])
		key := net.JoinHostPort(host, strconv.Itoa(int(port)))

		sessMu.Lock()
		s, ok := sessions[key]
		sessMu.Unlock()

		if !ok {
			dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			rc, err := tnet.DialContext(dctx, "udp", key)
			cancel()
			if err != nil {
				continue
			}
			s = &udpSession{remote: rc}
			s.last.Store(time.Now().Unix())
			sessMu.Lock()
			sessions[key] = s
			sessMu.Unlock()

			// Capture original SOCKS5 header bytes for responses
			origHdr := make([]byte, hdrLen)
			copy(origHdr, buf[:hdrLen])

			go func(k string, sess *udpSession, cAddr *net.UDPAddr, header []byte) {
				defer func() {
					_ = sess.remote.Close()
					sessMu.Lock()
					delete(sessions, k)
					sessMu.Unlock()
				}()
				rb := make([]byte, 65535)
				for {
					_ = sess.remote.SetReadDeadline(time.Now().Add(60 * time.Second))
					rn, rerr := sess.remote.Read(rb)
					if rerr != nil {
						return
					}
					pkt := make([]byte, len(header)+rn)
					copy(pkt, header)
					copy(pkt[len(header):], rb[:rn])
					_, _ = udpLn.WriteToUDP(pkt, cAddr)
				}
			}(key, s, clientAddr, origHdr)
		}
		s.last.Store(time.Now().Unix())
		_, _ = s.remote.Write(payload)
	}
}

func handleHTTP(ctx context.Context, c net.Conn, br *bufio.Reader, tnet *netstack.Net) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method == http.MethodConnect {
		target := req.Host
		if !strings.Contains(target, ":") {
			target = net.JoinHostPort(target, "443")
		}
		dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		remote, err := tnet.DialContext(dialCtx, "tcp", target)
		cancel()
		if err != nil {
			_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		defer remote.Close()
		_, err = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if err != nil {
			return
		}
		relayBidirectional(c, remote)
		return
	}

	// Plain HTTP proxy request
	target := req.Host
	if target == "" {
		target = req.URL.Host
	}
	if !strings.Contains(target, ":") {
		target = net.JoinHostPort(target, "80")
	}
	dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	remote, err := tnet.DialContext(dialCtx, "tcp", target)
	cancel()
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer remote.Close()
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	if err := req.Write(remote); err != nil {
		return
	}
	relayBidirectional(c, remote)
}

func relayBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copySide := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go copySide(a, b)
	go copySide(b, a)
	wg.Wait()
}

func parseArgs(args []string) (configPath string, showVersion bool, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-v", "-V", "--version", "version":
			return "", true, nil
		case "run":
			continue
		case "-c", "--config", "-config":
			if i+1 >= len(args) {
				return "", false, errors.New("missing value after " + a)
			}
			configPath = args[i+1]
			i++
		default:
			if strings.HasPrefix(a, "-c=") {
				configPath = strings.TrimPrefix(a, "-c=")
			} else if strings.HasPrefix(a, "--config=") {
				configPath = strings.TrimPrefix(a, "--config=")
			} else if !strings.HasPrefix(a, "-") && configPath == "" {
				configPath = a
			}
		}
	}
	if configPath == "" {
		configPath = "config.json"
	}
	return configPath, false, nil
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	cfgPath, showVer, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	if showVer {
		fmt.Printf("veilway-core %s\n", appVersion)
		return
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		log.Fatalf("failed to read config %s: %v", cfgPath, err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("failed to parse config %s: %v", cfgPath, err)
	}

	if cfg.WsURL == "" || cfg.PrivateKey == "" || cfg.PublicKey == "" || cfg.Address == "" {
		log.Fatalf("config missing required fields (ws_url, private_key, public_key, address)")
	}
	if cfg.MTU <= 0 {
		cfg.MTU = 1280
	}
	if cfg.Keepalive <= 0 {
		cfg.Keepalive = 25
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:10808"
	}
	if len(cfg.DNS) == 0 {
		cfg.DNS = []string{"1.1.1.1", "8.8.8.8"}
	}

	privHex, err := b64ToHexKey(cfg.PrivateKey)
	if err != nil {
		log.Fatalf("invalid private_key: %v", err)
	}
	pubHex, err := b64ToHexKey(cfg.PublicKey)
	if err != nil {
		log.Fatalf("invalid public_key: %v", err)
	}
	var pskHex string
	if cfg.PresharedKey != "" {
		pskHex, err = b64ToHexKey(cfg.PresharedKey)
		if err != nil {
			log.Fatalf("invalid preshared_key: %v", err)
		}
	}

	localIP, err := parseAddr(cfg.Address)
	if err != nil {
		log.Fatalf("invalid address %q: %v", cfg.Address, err)
	}
	var dnsAddrs []netip.Addr
	for _, d := range cfg.DNS {
		ip, err := parseAddr(d)
		if err != nil {
			log.Fatalf("invalid dns %q: %v", d, err)
		}
		dnsAddrs = append(dnsAddrs, ip)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bridge, bridgeEndpoint, err := newWSBridge(ctx, &cfg)
	if err != nil {
		log.Fatalf("failed to start ws bridge: %v", err)
	}
	defer bridge.Close()

	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{localIP}, dnsAddrs, cfg.MTU)
	if err != nil {
		log.Fatalf("failed to create netstack TUN: %v", err)
	}

	wgLogLevel := device.LogLevelError
	switch strings.ToLower(cfg.LogLevel) {
	case "debug":
		wgLogLevel = device.LogLevelVerbose
	case "silent":
		wgLogLevel = device.LogLevelSilent
	}
	logger := device.NewLogger(wgLogLevel, "[wg] ")
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)

	var ipc strings.Builder
	fmt.Fprintf(&ipc, "private_key=%s\n", privHex)
	fmt.Fprintf(&ipc, "public_key=%s\n", pubHex)
	if pskHex != "" {
		fmt.Fprintf(&ipc, "preshared_key=%s\n", pskHex)
	}
	fmt.Fprintf(&ipc, "endpoint=%s\n", bridgeEndpoint)
	fmt.Fprintf(&ipc, "allowed_ip=0.0.0.0/0\n")
	fmt.Fprintf(&ipc, "persistent_keepalive_interval=%d\n", cfg.Keepalive)

	if err := dev.IpcSet(ipc.String()); err != nil {
		log.Fatalf("wireguard IpcSet failed: %v", err)
	}
	if err := dev.Up(); err != nil {
		log.Fatalf("wireguard Up failed: %v", err)
	}
	defer dev.Close()

	silent := strings.EqualFold(cfg.LogLevel, "silent")
	if !silent {
		log.Printf("[veilway-core %s] WireGuard userspace up (ip=%s mtu=%d ws=%s)", appVersion, localIP, cfg.MTU, cfg.WsURL)
	}

	ln, err := serveMixedProxy(ctx, cfg.Listen, tnet, silent)
	if err != nil {
		log.Fatalf("failed to listen on %s: %v", cfg.Listen, err)
	}
	defer ln.Close()

	if cfg.HTTPListen != "" && cfg.HTTPListen != cfg.Listen {
		ln2, err := serveMixedProxy(ctx, cfg.HTTPListen, tnet, silent)
		if err != nil {
			log.Fatalf("failed to listen on %s: %v", cfg.HTTPListen, err)
		}
		defer ln2.Close()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	if !silent {
		log.Printf("[veilway-core] shutting down")
	}
}
