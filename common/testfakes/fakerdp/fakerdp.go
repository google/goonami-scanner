/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Package fakerdp provides an in-process fake RDP server for unit and
// integration testing of RDP clients and plugins.
package fakerdp

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4"

	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
)

const (
	maxDERBytes = 65536

	ntStatusLogonFailure uint32 = 0xc000006d
)

var (
	serverSignMagic = []byte("session key to server-to-client signing key magic constant\x00")
	serverSealMagic = []byte("session key to server-to-client sealing key magic constant\x00")
	credSSPS2CMagic = []byte("CredSSP Server-To-Client Binding Hash\x00")
	ntlmSignature   = []byte("NTLMSSP\x00")
)

// Mode selects the RDP authentication handshake emulated by a fake Server.
type Mode int

const (
	// ModeCredSSP emulates NLA/CredSSP v6 with NTLMv2 authentication.
	ModeCredSSP Mode = iota
	// ModeNoAuthTLS emulates non-NLA TLS RDP that logs directly into a
	// passwordless desktop session via PDUTYPE2_SAVE_SESSION_INFO.
	ModeNoAuthTLS
	// ModeXrdpGreeter emulates a non-NLA TLS interactive login greeter (such as
	// xrdp) that initiates RDPELE license negotiation without inline auth.
	ModeXrdpGreeter
)

// Options configures a fake RDP Server for unit and integration tests.
type Options struct {
	Mode       Mode
	ValidCreds map[string]string
	ErrorCodes map[string]uint32
	OnAttempt  func(user string)
	OnConnect  func()
}

// Server is an in-process test RDP server supporting CredSSP v6 and non-NLA TLS
// handshakes with deterministic connection and goroutine cleanup.
type Server struct {
	listener net.Listener
	addr     string
	port     int
	opts     Options
	tlsCfg   *tls.Config
	pubKey   []byte

	mu                sync.Mutex
	closed            bool
	conns             map[net.Conn]struct{}
	wg                sync.WaitGroup
	emptyUserAttempts atomic.Int64
}

// New creates and starts a fake RDP Server configured with opts on 127.0.0.1:0.
func New(opts Options) (*Server, error) {
	tlsCfg, pubKey, err := selfSignedTLS()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("net.Listen failed: %w", err)
	}
	addr := ln.Addr().String()
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("net.SplitHostPort failed: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("strconv.Atoi failed: %w", err)
	}

	s := &Server{
		listener: ln,
		addr:     addr,
		port:     port,
		opts:     opts,
		tlsCfg:   tlsCfg,
		pubKey:   pubKey,
		conns:    make(map[net.Conn]struct{}),
	}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

// NewWithPasswordAuth starts a fake CredSSP v6 RDP server that accepts only the
// given username and password.
func NewWithPasswordAuth(user, password string) (*Server, error) {
	return New(Options{
		Mode:       ModeCredSSP,
		ValidCreds: map[string]string{user: password},
	})
}

// Close closes the TCP listener and all active client connections and waits for
// all background goroutines to finish.
func (s *Server) Close() error {
	if s == nil || s.listener == nil {
		return nil
	}
	err := s.listener.Close()
	if errors.Is(err, net.ErrClosed) {
		err = nil
	}
	s.mu.Lock()
	s.closed = true
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return err
}

// Addr returns the TCP address (host:port) the fake RDP server is listening on.
func (s *Server) Addr() string {
	return s.addr
}

// Port returns the TCP port the fake RDP server is listening on.
func (s *Server) Port() int {
	return s.port
}

// EmptyUsernameAttempts returns the number of CredSSP NTLMv2 authenticate
// messages received with an empty username.
func (s *Server) EmptyUsernameAttempts() int64 {
	return s.emptyUserAttempts.Load()
}

// NetworkService creates a Tsunami NetworkService proto targeting this server.
func (s *Server) NetworkService() *nspb.NetworkService {
	return nspb.NetworkService_builder{
		ServiceName:       "ms-wbt-server",
		TransportProtocol: npb.TransportProtocol_TCP,
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Type: npb.NetworkEndpoint_IP_PORT,
			IpAddress: npb.IpAddress_builder{
				Address:       "127.0.0.1",
				AddressFamily: npb.AddressFamily_IPV4,
			}.Build(),
			Port: npb.Port_builder{
				PortNumber: uint32(s.port),
			}.Build(),
		}.Build(),
	}.Build()
}

func (s *Server) trackConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		_ = c.Close()
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrackConn(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *Server) serve() {
	defer s.wg.Done()
	for {
		c, err := s.listener.Accept()
		if err != nil {
			return
		}
		if !s.trackConn(c) {
			return
		}
		s.wg.Add(1)
		go func(conn net.Conn) {
			defer s.wg.Done()
			defer s.untrackConn(conn)
			defer conn.Close()
			s.handleConn(conn)
		}(c)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if s.opts.OnConnect != nil {
		s.opts.OnConnect()
	}

	// Read X.224 Connection Request TPKT.
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	pktLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if hdr[0] != 0x03 || pktLen < 4 {
		return
	}
	if _, err := io.CopyN(io.Discard, conn, int64(pktLen-4)); err != nil {
		return
	}

	selectedProto := uint32(0x02) // PROTOCOL_HYBRID
	if s.opts.Mode == ModeNoAuthTLS || s.opts.Mode == ModeXrdpGreeter {
		selectedProto = 0x01 // PROTOCOL_SSL
	}
	var cc [19]byte
	cc[0], cc[3] = 3, 19
	cc[4], cc[5] = 14, 0xd0
	cc[11], cc[13] = 0x02, 8
	binary.LittleEndian.PutUint32(cc[15:19], selectedProto)
	if _, err := conn.Write(cc[:]); err != nil {
		return
	}

	tlsConn := tls.Server(conn, s.tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		return
	}

	if s.opts.Mode == ModeNoAuthTLS || s.opts.Mode == ModeXrdpGreeter {
		s.handleNonNLATLS(tlsConn, s.opts.Mode == ModeNoAuthTLS)
		return
	}
	s.handleCredSSP(tlsConn)
}

func (s *Server) handleCredSSP(tlsConn *tls.Conn) {
	if _, err := readDER(tlsConn); err != nil {
		return
	}

	srvChal := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	ti := make([]byte, 16)
	binary.LittleEndian.PutUint16(ti[0:2], 7) // MsvAvTimestamp
	binary.LittleEndian.PutUint16(ti[2:4], 8)
	binary.LittleEndian.PutUint64(ti[4:12], uint64(time.Now().Unix()+11644473600)*10000000)

	chal := make([]byte, 56+len(ti))
	copy(chal[0:8], ntlmSignature)
	binary.LittleEndian.PutUint32(chal[8:12], 2)
	binary.LittleEndian.PutUint32(chal[20:24], 0x60088235)
	copy(chal[24:32], srvChal)
	binary.LittleEndian.PutUint16(chal[40:42], uint16(len(ti)))
	binary.LittleEndian.PutUint16(chal[42:44], uint16(len(ti)))
	binary.LittleEndian.PutUint32(chal[44:48], 56)
	copy(chal[56:], ti)

	negoItem := derTLV(0x30, derTLV(0xa0, derTLV(0x04, chal)))
	tsChal := derTLV(0x30, append(derTLV(0xa0, derTLV(0x02, []byte{6})), derTLV(0xa1, derTLV(0x30, negoItem))...))
	if _, err := tlsConn.Write(tsChal); err != nil {
		return
	}

	rawAuth, err := readDER(tlsConn)
	if err != nil {
		return
	}
	tag, body, _, err := derRead(rawAuth, 0)
	if err != nil || tag != 0x30 {
		return
	}
	var authMsg, nonce []byte
	for off := 0; off < len(body); {
		t, v, next, err := derRead(body, off)
		if err != nil {
			return
		}
		off = next
		switch t {
		case 0xa1:
			st, seq, _, err := derRead(v, 0)
			if err != nil || st != 0x30 {
				return
			}
			it, item, _, err := derRead(seq, 0)
			if err != nil || it != 0x30 {
				return
			}
			ct, c0, _, err := derRead(item, 0)
			if err != nil || ct != 0xa0 {
				return
			}
			ot, octets, _, err := derRead(c0, 0)
			if err != nil || ot != 0x04 {
				return
			}
			authMsg = octets
		case 0xa5:
			ot, octets, _, err := derRead(v, 0)
			if err != nil || ot != 0x04 {
				return
			}
			nonce = octets
		}
	}

	ntResp, ok1 := readNTLMField(authMsg, 20)
	domBytes, ok2 := readNTLMField(authMsg, 28)
	usrBytes, ok3 := readNTLMField(authMsg, 36)
	encKey, ok4 := readNTLMField(authMsg, 52)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return
	}
	dom := decodeUTF16LE(domBytes)
	user := decodeUTF16LE(usrBytes)

	if user == "" {
		s.emptyUserAttempts.Add(1)
		return
	}
	if s.opts.OnAttempt != nil {
		s.opts.OnAttempt(user)
	}
	if code, ok := s.opts.ErrorCodes[user]; ok {
		var b [5]byte
		binary.BigEndian.PutUint32(b[1:5], code)
		resp := derTLV(0x30, append(derTLV(0xa0, derTLV(0x02, []byte{6})), derTLV(0xa4, derTLV(0x02, b[:]))...))
		_, _ = tlsConn.Write(resp)
		return
	}
	wantPass, ok := s.opts.ValidCreds[user]
	if !ok || len(ntResp) < 16 {
		var b [5]byte
		binary.BigEndian.PutUint32(b[1:5], ntStatusLogonFailure)
		resp := derTLV(0x30, append(derTLV(0xa0, derTLV(0x02, []byte{6})), derTLV(0xa4, derTLV(0x02, b[:]))...))
		_, _ = tlsConn.Write(resp)
		return
	}

	ntHash := md4Sum(encodeUTF16LE(wantPass))
	rk := hmacMD5(ntHash[:], encodeUTF16LE(strings.ToUpper(user)+dom))
	wantProof := hmacMD5(rk[:], srvChal, ntResp[16:])
	if subtle.ConstantTimeCompare(ntResp[:16], wantProof[:]) != 1 {
		var b [5]byte
		binary.BigEndian.PutUint32(b[1:5], ntStatusLogonFailure)
		resp := derTLV(0x30, append(derTLV(0xa0, derTLV(0x02, []byte{6})), derTLV(0xa4, derTLV(0x02, b[:]))...))
		_, _ = tlsConn.Write(resp)
		return
	}

	sbk := hmacMD5(rk[:], ntResp[:16])
	keyCipher, err := rc4.NewCipher(sbk[:])
	if err != nil {
		return
	}
	expKey := make([]byte, len(encKey))
	keyCipher.XORKeyStream(expKey, encKey)

	sSign := md5Sum(expKey, serverSignMagic)
	sSeal := md5Sum(expKey, serverSealMagic)
	sealCipher, err := rc4.NewCipher(sSeal[:])
	if err != nil {
		return
	}

	hasher := sha256.New()
	hasher.Write(credSSPS2CMagic)
	hasher.Write(nonce)
	hasher.Write(s.pubKey)
	plain := hasher.Sum(nil)

	ct := make([]byte, len(plain))
	sealCipher.XORKeyStream(ct, plain)
	var seq [4]byte
	mac := hmacMD5(sSign[:], seq[:], plain)
	chk := make([]byte, 8)
	sealCipher.XORKeyStream(chk, mac[:8])

	sealed := make([]byte, 16+len(ct))
	binary.LittleEndian.PutUint32(sealed[0:4], 1)
	copy(sealed[4:12], chk)
	copy(sealed[16:], ct)
	okResp := derTLV(0x30, append(derTLV(0xa0, derTLV(0x02, []byte{6})), derTLV(0xa3, derTLV(0x04, sealed))...))
	_, _ = tlsConn.Write(okResp)
}

func (s *Server) handleNonNLATLS(tlsConn *tls.Conn, noAuth bool) {
	readPkt := func() ([]byte, error) {
		var h [4]byte
		if _, err := io.ReadFull(tlsConn, h[:]); err != nil {
			return nil, err
		}
		l := int(binary.BigEndian.Uint16(h[2:4]))
		if h[0] != 0x03 || l < 4 {
			return nil, io.ErrUnexpectedEOF
		}
		body := make([]byte, l-4)
		if _, err := io.ReadFull(tlsConn, body); err != nil {
			return nil, err
		}
		return body, nil
	}
	writePkt := func(data []byte) error {
		p := make([]byte, 7+len(data))
		p[0] = 3
		binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
		p[4], p[5], p[6] = 0x02, 0xf0, 0x80
		copy(p[7:], data)
		_, err := tlsConn.Write(p)
		return err
	}
	sendInd := func(payload []byte) error {
		var b bytes.Buffer
		b.WriteByte(0x68)
		_ = binary.Write(&b, binary.BigEndian, uint16(1))
		_ = binary.Write(&b, binary.BigEndian, uint16(1003))
		b.WriteByte(0x70)
		b.WriteByte(byte(len(payload)))
		b.Write(payload)
		return writePkt(b.Bytes())
	}

	if _, err := readPkt(); err != nil {
		return
	}
	// MCS Connect-Response with "McDn" + PER userData length (8) + SC_NET (0x0c03, ioChannel=1003=0x03eb).
	cr := []byte{
		0x7f, 0x66, 0x0d,
		'M', 'c', 'D', 'n', 0x08,
		0x03, 0x0c, 0x08, 0x00, 0xeb, 0x03, 0x00, 0x00,
	}
	if err := writePkt(cr); err != nil {
		return
	}
	if _, err := readPkt(); err != nil {
		return
	}
	if _, err := readPkt(); err != nil {
		return
	}
	if err := writePkt([]byte{0x2e, 0x00, 0x00, 0x03}); err != nil {
		return
	}
	for range 2 {
		if _, err := readPkt(); err != nil {
			return
		}
		if err := writePkt([]byte{0x3e, 0x00, 0x00, 0x03, 0x03, 0xeb, 0x03, 0xeb}); err != nil {
			return
		}
	}
	infoBody, err := readPkt()
	if err != nil {
		return
	}
	if s.opts.OnAttempt != nil {
		user := parseClientInfoUsername(infoBody)
		s.opts.OnAttempt(user)
	}
	if !noAuth {
		// xrdp-style LICENSE_REQUEST (bMsgType=0x01).
		_ = sendInd([]byte{0x80, 0x00, 0x00, 0x00, 0x01, 0x02, 0x10, 0x00})
		return
	}
	_ = sendInd([]byte{0x80, 0x00, 0x00, 0x00, 0xff, 0x03, 0x10, 0x00, 0x07, 0x00, 0x00, 0x00})
	da := make([]byte, 14)
	binary.LittleEndian.PutUint16(da[0:2], 14)
	binary.LittleEndian.PutUint16(da[2:4], 0x0011)
	binary.LittleEndian.PutUint32(da[6:10], 0x103ec)
	_ = sendInd(da)
	for range 5 {
		if _, err := readPkt(); err != nil {
			return
		}
	}
	ssi := make([]byte, 22)
	binary.LittleEndian.PutUint16(ssi[0:2], 22)
	binary.LittleEndian.PutUint16(ssi[2:4], 0x0017)
	binary.LittleEndian.PutUint32(ssi[6:10], 0x103ec)
	ssi[14] = 0x26 // PDUTYPE2_SAVE_SESSION_INFO
	binary.LittleEndian.PutUint32(ssi[18:22], 0x02)
	_ = sendInd(ssi)
}

func parseClientInfoUsername(infoBody []byte) string {
	if len(infoBody) < 10 || infoBody[3] != 0x64 {
		return ""
	}
	off := 9
	if infoBody[off]&0x80 != 0 {
		off += 2
	} else {
		off++
	}
	if off > len(infoBody) {
		return ""
	}
	rdpInfo := infoBody[off:]
	if len(rdpInfo) < 22 {
		return ""
	}
	cbDom := int(binary.LittleEndian.Uint16(rdpInfo[12:14]))
	cbUsr := int(binary.LittleEndian.Uint16(rdpInfo[14:16]))
	cur := 22 + cbDom + 2
	if cur < 0 || cbUsr < 0 || cbUsr > len(rdpInfo)-cur {
		return ""
	}
	return decodeUTF16LE(rdpInfo[cur : cur+cbUsr])
}

func selfSignedTLS() (*tls.Config, []byte, error) {
	ts := httptest.NewTLSServer(nil)
	certs := ts.TLS.Certificates
	leaf := ts.Certificate()
	ts.Close()
	if len(certs) == 0 || leaf == nil {
		return nil, nil, errors.New("fakerdp: httptest.NewTLSServer returned no certificate")
	}
	pubKey, err := extractSPKIBitString(leaf.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, nil, err
	}
	return &tls.Config{Certificates: certs}, pubKey, nil
}

func extractSPKIBitString(spkiDER []byte) ([]byte, error) {
	tag, body, _, err := derRead(spkiDER, 0)
	if err != nil || tag != 0x30 {
		return nil, errors.New("fakerdp: invalid SubjectPublicKeyInfo")
	}
	_, _, off, err := derRead(body, 0)
	if err != nil {
		return nil, err
	}
	tag, bs, _, err := derRead(body, off)
	if err != nil || tag != 0x03 || len(bs) < 2 {
		return nil, errors.New("fakerdp: invalid SubjectPublicKey BIT STRING")
	}
	return bs[1:], nil
}

func encodeUTF16LE(s string) []byte {
	r := utf16.Encode([]rune(s))
	out := make([]byte, len(r)*2)
	for i, v := range r {
		binary.LittleEndian.PutUint16(out[i*2:], v)
	}
	return out
}

func decodeUTF16LE(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u))
}

func md4Sum(data []byte) [16]byte {
	h := md4.New()
	_, _ = h.Write(data)
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

func md5Sum(parts ...[]byte) [16]byte {
	h := md5.New()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hmacMD5(key []byte, parts ...[]byte) [16]byte {
	mac := hmac.New(md5.New, key)
	for _, p := range parts {
		_, _ = mac.Write(p)
	}
	var out [16]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func derTLV(tag byte, v []byte) []byte {
	var lb []byte
	n := len(v)
	switch {
	case n < 0x80:
		lb = []byte{byte(n)}
	case n <= 0xff:
		lb = []byte{0x81, byte(n)}
	default:
		lb = []byte{0x82, byte(n >> 8), byte(n)}
	}
	out := make([]byte, 0, 1+len(lb)+len(v))
	out = append(out, tag)
	out = append(out, lb...)
	out = append(out, v...)
	return out
}

// derRead parses a single DER TLV at offset with full bounds checking.
func derRead(data []byte, offset int) (byte, []byte, int, error) {
	if offset < 0 || offset > len(data)-2 {
		return 0, nil, 0, errors.New("fakerdp: truncated DER header")
	}
	tag := data[offset]
	l0 := data[offset+1]
	offset += 2

	var length int
	if l0 < 0x80 {
		length = int(l0)
	} else {
		nBytes := int(l0 & 0x7f)
		if nBytes == 0 || nBytes > 4 || nBytes > len(data)-offset {
			return 0, nil, 0, errors.New("fakerdp: invalid DER length")
		}
		for i := range nBytes {
			length = (length << 8) | int(data[offset+i])
		}
		offset += nBytes
	}
	if length < 0 || length > len(data)-offset {
		return 0, nil, 0, errors.New("fakerdp: DER value exceeds buffer")
	}
	return tag, data[offset : offset+length], offset + length, nil
}

// readNTLMField reads a security-buffer slice from an NTLMSSP message header
// with full bounds checking against truncated wire frames.
func readNTLMField(msg []byte, hdrOff int) ([]byte, bool) {
	if hdrOff < 0 || hdrOff > len(msg)-8 {
		return nil, false
	}
	fieldLen := int(binary.LittleEndian.Uint16(msg[hdrOff : hdrOff+2]))
	fieldOff := int(binary.LittleEndian.Uint32(msg[hdrOff+4 : hdrOff+8]))
	if fieldOff < 0 || fieldLen < 0 || fieldLen > len(msg)-fieldOff {
		return nil, false
	}
	return msg[fieldOff : fieldOff+fieldLen], true
}

func readDER(r io.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	var (
		l  int
		lb []byte
	)
	if h[1] < 0x80 {
		l = int(h[1])
		lb = []byte{h[1]}
	} else {
		n := int(h[1] & 0x7f)
		if n == 0 || n > 4 {
			return nil, errors.New("fakerdp: invalid DER length prefix")
		}
		ex := make([]byte, n)
		if _, err := io.ReadFull(r, ex); err != nil {
			return nil, err
		}
		for _, b := range ex {
			l = (l << 8) | int(b)
		}
		lb = append([]byte{h[1]}, ex...)
	}
	if l <= 0 || l > maxDERBytes {
		return nil, errors.New("fakerdp: DER payload out of bounds")
	}
	body := make([]byte, l)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return append(append([]byte{h[0]}, lb...), body...), nil
}
