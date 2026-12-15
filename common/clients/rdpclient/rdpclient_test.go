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

package rdpclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/google/goonami-scanner/core/config"
	"google.golang.org/protobuf/proto"

	configpb "github.com/google/goonami-scanner/core/config/config_go_proto"
)

func selfSignedTLSConfig(t *testing.T) (*tls.Config, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() failed: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fake-rdp.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate() failed: %v", err)
	}
	parsedCert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("x509.ParseCertificate() failed: %v", err)
	}
	pubKey, err := extractSubjectPublicKey(parsedCert.RawSubjectPublicKeyInfo)
	if err != nil {
		t.Fatalf("extractSubjectPublicKey() failed: %v", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  priv,
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}, pubKey
}

func startFakeTCPServer(t *testing.T, handler func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() failed: %v", err)
	}
	var (
		mu     sync.Mutex
		closed bool
		conns  = make(map[net.Conn]struct{})
		wg     sync.WaitGroup
	)
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		closed = true
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if closed {
				mu.Unlock()
				_ = c.Close()
				return
			}
			conns[c] = struct{}{}
			mu.Unlock()

			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(conns, conn)
					mu.Unlock()
					_ = conn.Close()
				}()
				handler(conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func readClientX224ConnReq(conn net.Conn) error {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 0x03 || hdr[1] != 0x00 {
		return errors.New("invalid TPKT header")
	}
	pktLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if pktLen < 19 {
		return errors.New("TPKT too short")
	}
	body := make([]byte, pktLen-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return err
	}
	if int(body[0])+1 != len(body) || (body[1]&0xf0) != 0xe0 {
		return errors.New("invalid X.224 CR TPDU")
	}
	neg := body[len(body)-8:]
	if neg[0] != rdpNegReq || neg[1] != 0x00 || binary.LittleEndian.Uint16(neg[2:4]) != 8 || binary.LittleEndian.Uint32(neg[4:8]) == 0 {
		return errors.New("invalid RDP_NEG_REQ")
	}
	return nil
}

func sendX224Confirm(conn net.Conn, respType byte, val uint32) error {
	var body [15]byte
	body[0] = 14
	body[1] = 0xd0
	body[7] = respType
	body[8] = 0x00
	binary.LittleEndian.PutUint16(body[9:11], 8)
	binary.LittleEndian.PutUint32(body[11:15], val)

	var pkt [19]byte
	pkt[0] = 0x03
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], 19)
	copy(pkt[4:], body[:])
	_, err := conn.Write(pkt[:])
	return err
}

func decodeUTF16LE(b []byte) string {
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u16))
}

func buildTestMCSConnectResponse(prefix, userData []byte) []byte {
	perLen, err := encodePERLength(len(userData))
	if err != nil {
		panic(err)
	}
	var payload []byte
	payload = append(payload, prefix...)
	payload = append(payload, gccServerKey...)
	payload = append(payload, perLen...)
	payload = append(payload, userData...)
	out := []byte{0x7f, 0x66}
	out = append(out, derEncodeLength(len(payload))...)
	out = append(out, payload...)
	return out
}

type fakeCredSSPOpts struct {
	version                int
	protocol               uint32
	validCreds             map[string]string
	errorCodes             map[string]uint32
	tamperPubKey           bool
	tamperMAC              bool
	shortPubKeyAuth        bool
	step2ZeroErrorCode     bool
	step4ZeroErrorCode     bool
	dropOnFail             bool
	noKeyExch              bool
	noRequestTarget        bool
	emptyChallenge         bool
	challengeErrorCode     uint32
	requireSPNEGO          bool
	stallRawNTLM           bool
	spnegoChallengeOnly    bool
	requireEPA             bool
	omitServerVersion      bool
	omitChallengeTimestamp bool
	truncateChallengeTI    bool
	stallBeforeStep4       bool
	reachedStep4           *atomic.Bool
	corruptStep2DER        bool
	corruptStep4DER        bool
}

func countAVPairs(ntResp []byte, wantID uint16) int {
	if len(ntResp) < 44 {
		return 0
	}
	ti := ntResp[44:]
	count := 0
	for off := 0; off+4 <= len(ti); {
		id := binary.LittleEndian.Uint16(ti[off : off+2])
		l := int(binary.LittleEndian.Uint16(ti[off+2 : off+4]))
		off += 4
		if off+l > len(ti) {
			return count
		}
		off += l
		if id == 0 {
			return count
		}
		if id == wantID {
			count++
		}
	}
	return count
}

func validateNTLMv2ClientBlob(blob []byte) bool {
	if len(blob) < 36 {
		return false
	}
	if !bytes.Equal(blob[0:8], []byte{0x01, 0x01, 0, 0, 0, 0, 0, 0}) {
		return false
	}
	if !bytes.Equal(blob[24:28], []byte{0, 0, 0, 0}) {
		return false
	}
	ti := blob[28:]
	for off := 0; off+4 <= len(ti); {
		id := binary.LittleEndian.Uint16(ti[off : off+2])
		l := int(binary.LittleEndian.Uint16(ti[off+2 : off+4]))
		off += 4
		if off+l > len(ti) {
			return false
		}
		off += l
		if id == avIDEOL {
			return l == 0 && off+4 == len(ti) && bytes.Equal(ti[off:], []byte{0, 0, 0, 0})
		}
	}
	return false
}

func ntRespContainsAVPair(ntResp []byte, wantID uint16, wantVal []byte) bool {
	if len(ntResp) < 44 {
		return false
	}
	ti := ntResp[44:]
	for off := 0; off+4 <= len(ti); {
		id := binary.LittleEndian.Uint16(ti[off : off+2])
		l := int(binary.LittleEndian.Uint16(ti[off+2 : off+4]))
		off += 4
		if off+l > len(ti) {
			return false
		}
		val := ti[off : off+l]
		off += l
		if id == 0 {
			return false
		}
		if id == wantID && bytes.Equal(val, wantVal) {
			return true
		}
	}
	return false
}

func startFakeCredSSPServer(t *testing.T, opts fakeCredSSPOpts) string {
	t.Helper()
	serverCtx := t.Context()
	tlsCfg, serverPubKey := selfSignedTLSConfig(t)
	certDER := tlsCfg.Certificates[0].Certificate[0]
	leafCert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("x509.ParseCertificate() failed: %v", err)
	}
	if opts.version == 0 {
		opts.version = 6
	}
	if opts.protocol == 0 {
		opts.protocol = protocolHybrid
	}

	return startFakeTCPServer(t, func(conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := readClientX224ConnReq(conn); err != nil {
			return
		}
		if err := sendX224Confirm(conn, rdpNegRsp, opts.protocol); err != nil {
			return
		}
		tlsConn := tls.Server(conn, tlsCfg)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		if tlsConn.ConnectionState().Version != tls.VersionTLS12 {
			return
		}
		raw1, err := readDERMessage(tlsConn)
		if err != nil {
			return
		}
		req1, err := parseTSRequest(raw1)
		if err != nil || len(req1.negoToken) < 12 || req1.pubKeyAuth != nil || req1.clientNonce != nil {
			return
		}
		if opts.requireSPNEGO && req1.negoToken[0] != 0x60 {
			if opts.stallRawNTLM {
				<-serverCtx.Done()
				return
			}
			if opts.challengeErrorCode != 0 {
				var errInt [4]byte
				binary.BigEndian.PutUint32(errInt[:], opts.challengeErrorCode)
				fields := append(derTLV(0xa0, derInt(opts.version)), derTLV(0xa4, derTLV(0x02, append([]byte{0x00}, errInt[:]...)))...)
				_, _ = tlsConn.Write(derTLV(0x30, fields))
			}
			return
		}
		neg1, _, negOK := extractNTLMFromNegoToken(req1.negoToken)
		if !negOK || len(neg1) < 40 || !bytes.Equal(neg1[0:8], ntlmSignature) || binary.LittleEndian.Uint32(neg1[8:12]) != 1 || binary.LittleEndian.Uint32(neg1[12:16]) == 0 || !bytes.Equal(neg1[32:40], ntlmVersion) {
			return
		}
		if opts.corruptStep2DER {
			_, _ = tlsConn.Write([]byte{0x04, 0x02, 0xaa, 0xbb})
			return
		}
		if opts.emptyChallenge {
			_, _ = tlsConn.Write(buildTSRequest(opts.version, nil, nil, nil))
			return
		}
		if opts.challengeErrorCode != 0 && !opts.requireSPNEGO {
			var errInt [4]byte
			binary.BigEndian.PutUint32(errInt[:], opts.challengeErrorCode)
			fields := append(derTLV(0xa0, derInt(opts.version)), derTLV(0xa4, derTLV(0x02, append([]byte{0x00}, errInt[:]...)))...)
			_, _ = tlsConn.Write(derTLV(0x30, fields))
			return
		}

		// Build NTLM Type 2 CHALLENGE target info.
		srvChal := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
		const fixedSrvTimestamp uint64 = 133500000000000000
		var ti []byte
		switch {
		case opts.truncateChallengeTI:
			ti = []byte{0x01, 0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00}
		case opts.omitChallengeTimestamp:
			ti = []byte{0x06, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
		default:
			ti = make([]byte, 16)
			binary.LittleEndian.PutUint16(ti[0:2], avIDTimestamp)
			binary.LittleEndian.PutUint16(ti[2:4], 8)
			binary.LittleEndian.PutUint64(ti[4:12], fixedSrvTimestamp)
		}

		flags := ntlmNegotiateUnicode | ntlmNegotiateNTLM | ntlmNegotiateExtendedSessionSecurity |
			ntlmNegotiateSign | ntlmNegotiateSeal | ntlmNegotiate128
		if !opts.noRequestTarget {
			flags |= ntlmRequestTarget
		}
		if !opts.noKeyExch {
			flags |= ntlmNegotiateKeyExch
		}
		chal := make([]byte, 56+len(ti))
		copy(chal[0:8], ntlmSignature)
		binary.LittleEndian.PutUint32(chal[8:12], 2)
		binary.LittleEndian.PutUint32(chal[20:24], flags)
		copy(chal[24:32], srvChal)
		binary.LittleEndian.PutUint16(chal[40:42], uint16(len(ti)))
		binary.LittleEndian.PutUint16(chal[42:44], uint16(len(ti)))
		binary.LittleEndian.PutUint32(chal[44:48], 56)
		copy(chal[56:], ti)

		chalToken := chal
		if opts.spnegoChallengeOnly {
			chalToken = wrapSPNEGONegTokenResp(chal)
		}
		var tsChal []byte
		switch {
		case opts.omitServerVersion:
			negoDataItem := derTLV(0x30, derTLV(0xa0, derTLV(0x04, chalToken)))
			tsChal = derTLV(0x30, derTLV(0xa1, derTLV(0x30, negoDataItem)))
		case opts.step2ZeroErrorCode:
			negoDataItem := derTLV(0x30, derTLV(0xa0, derTLV(0x04, chalToken)))
			var fields []byte
			fields = append(fields, derTLV(0xa0, derInt(opts.version))...)
			fields = append(fields, derTLV(0xa1, derTLV(0x30, negoDataItem))...)
			fields = append(fields, derTLV(0xa4, derInt(0))...)
			tsChal = derTLV(0x30, fields)
		default:
			tsChal = buildTSRequest(opts.version, chalToken, nil, nil)
		}
		if _, err := tlsConn.Write(tsChal); err != nil {
			return
		}

		raw2, err := readDERMessage(tlsConn)
		if err != nil {
			return
		}
		req2, err := parseTSRequest(raw2)
		// Per MS-CSSP (C03), client keeps advertising credSSPClientVersion (6) in Step 3.
		if err != nil || len(req2.negoToken) == 0 || req2.version != credSSPClientVersion {
			return
		}
		auth := req2.negoToken
		if (opts.requireSPNEGO || opts.spnegoChallengeOnly) && auth[0] != 0xa1 {
			return
		}
		if auth[0] == 0xa1 {
			unwrapped, spnego, ok := extractNTLMFromNegoToken(auth)
			if !ok || !spnego {
				return
			}
			auth = unwrapped
		}
		if len(auth) < 88 ||
			!bytes.Equal(auth[0:8], ntlmSignature) ||
			binary.LittleEndian.Uint32(auth[8:12]) != 3 ||
			!bytes.Equal(auth[64:72], ntlmVersion) {
			return
		}
		wantAuthFlags := ntlmNegotiateUnicode | ntlmNegotiateSign | ntlmNegotiateSeal |
			ntlmNegotiateNTLM | ntlmNegotiateAlwaysSign | ntlmNegotiateExtendedSessionSecurity |
			ntlmNegotiateVersion | ntlmNegotiate128 | ntlmNegotiate56
		if !opts.noKeyExch {
			wantAuthFlags |= ntlmNegotiateKeyExch
		}
		if !opts.noRequestTarget {
			wantAuthFlags |= ntlmRequestTarget
		}
		if binary.LittleEndian.Uint32(auth[60:64]) != wantAuthFlags {
			return
		}
		readField := func(off int) []byte {
			if off < 0 || off > len(auth)-8 {
				return nil
			}
			l := int(binary.LittleEndian.Uint16(auth[off : off+2]))
			o := int(binary.LittleEndian.Uint32(auth[off+4 : off+8]))
			if o < 0 || l < 0 || l > len(auth)-o {
				return nil
			}
			return auth[o : o+l]
		}
		lmResp := readField(12)
		ntResp := readField(20)
		domBytes := readField(28)
		usrBytes := readField(36)
		wsBytes := readField(44)
		domStr := decodeUTF16LE(domBytes)
		userStr := decodeUTF16LE(usrBytes)
		wsStr := decodeUTF16LE(wsBytes)
		encKey := readField(52)
		wantAuthLen := 88 + len(lmResp) + len(ntResp) + len(domBytes) + len(usrBytes) + len(wsBytes) + len(encKey)
		wantKeyLen := 16
		if opts.noKeyExch {
			wantKeyLen = 0
		}
		if len(auth) != wantAuthLen || len(encKey) != wantKeyLen || len(lmResp) != 24 || wsStr != "GOONAMI" || len(ntResp) < 52 || !validateNTLMv2ClientBlob(ntResp[16:]) {
			return
		}

		if !opts.omitChallengeTimestamp && !opts.truncateChallengeTI {
			if len(ntResp) < 32 || binary.LittleEndian.Uint64(ntResp[24:32]) != fixedSrvTimestamp {
				return
			}
		}

		wantAVFlags := []byte{0x02, 0x00, 0x00, 0x00}
		if opts.omitChallengeTimestamp {
			wantAVFlags = []byte{0x03, 0x00, 0x00, 0x00}
		}
		if !ntRespContainsAVPair(ntResp, avIDFlags, wantAVFlags) {
			return
		}

		if opts.requireEPA {
			wantCBT := computeTLSChannelBindingsHash(leafCert)
			if domStr != "" ||
				!ntRespContainsAVPair(ntResp, avIDChannelBindings, wantCBT) ||
				!ntRespContainsAVPair(ntResp, avIDTargetName, encodeUTF16LE("TERMSRV/127.0.0.1")) {
				return
			}
		}

		if opts.corruptStep4DER {
			_, _ = tlsConn.Write([]byte{0x04, 0x02, 0xaa, 0xbb})
			return
		}
		if opts.stallBeforeStep4 {
			if opts.reachedStep4 != nil {
				opts.reachedStep4.Store(true)
			}
			<-serverCtx.Done()
			return
		}
		if code, ok := opts.errorCodes[userStr]; ok {
			var errInt [4]byte
			binary.BigEndian.PutUint32(errInt[:], code)
			fields := append(derTLV(0xa0, derInt(opts.version)), derTLV(0xa4, derTLV(0x02, append([]byte{0x00}, errInt[:]...)))...)
			_, _ = tlsConn.Write(derTLV(0x30, fields))
			return
		}

		wantPass, ok := opts.validCreds[userStr]
		if !ok || len(ntResp) < 16 {
			if !opts.dropOnFail {
				var errInt [4]byte
				binary.BigEndian.PutUint32(errInt[:], ntStatusLogonFailure)
				fields := append(derTLV(0xa0, derInt(opts.version)), derTLV(0xa4, derTLV(0x02, append([]byte{0x00}, errInt[:]...)))...)
				_, _ = tlsConn.Write(derTLV(0x30, fields))
			}
			return
		}

		// Verify NTLMv2 proof against wantPass.
		ntHash := md4Sum(encodeUTF16LE(wantPass))
		respKeyNT := hmacMD5(ntHash[:], encodeUTF16LE(strings.ToUpper(userStr)+domStr))
		ntProof := ntResp[:16]
		clientBlob := ntResp[16:]
		expectedProof := hmacMD5(respKeyNT[:], srvChal, clientBlob)
		if subtle.ConstantTimeCompare(ntProof, expectedProof[:]) != 1 {
			if !opts.dropOnFail {
				var errInt [4]byte
				binary.BigEndian.PutUint32(errInt[:], ntStatusLogonFailure)
				fields := append(derTLV(0xa0, derInt(opts.version)), derTLV(0xa4, derTLV(0x02, append([]byte{0x00}, errInt[:]...)))...)
				_, _ = tlsConn.Write(derTLV(0x30, fields))
			}
			return
		}

		sessionBaseKey := hmacMD5(respKeyNT[:], ntProof)
		var exportedKey []byte
		if !opts.noKeyExch {
			keyCipher, err := rc4.NewCipher(sessionBaseKey[:])
			if err != nil {
				return
			}
			exportedKey = make([]byte, len(encKey))
			keyCipher.XORKeyStream(exportedKey, encKey)
		} else {
			exportedKey = sessionBaseKey[:]
		}

		// Verify NTLMv2 MIC over (NEGOTIATE || CHALLENGE || AUTHENTICATE_zero_mic).
		authZero := append([]byte(nil), auth...)
		clear(authZero[72:88])
		wantMIC := hmacMD5(exportedKey, neg1, chal, authZero)
		if subtle.ConstantTimeCompare(auth[72:88], wantMIC[:]) != 1 {
			return
		}

		// Verify Client-To-Server pubKeyAuth binding under client NTLMv2 session keys.
		cSign := md5Sum(exportedKey, clientSignMagic)
		cSeal := md5Sum(exportedKey, clientSealMagic)
		cCipher, err := rc4.NewCipher(cSeal[:])
		if err != nil || len(req2.pubKeyAuth) < 16 {
			return
		}
		cPlain := make([]byte, len(req2.pubKeyAuth)-16)
		cCipher.XORKeyStream(cPlain, req2.pubKeyAuth[16:])
		var cSeq [4]byte
		cMAC := hmacMD5(cSign[:], cSeq[:], cPlain)
		cChk := make([]byte, 8)
		if !opts.noKeyExch {
			cCipher.XORKeyStream(cChk, cMAC[:8])
		} else {
			copy(cChk, cMAC[:8])
		}
		var wantCSig [16]byte
		binary.LittleEndian.PutUint32(wantCSig[0:4], 1)
		copy(wantCSig[4:12], cChk)
		if subtle.ConstantTimeCompare(req2.pubKeyAuth[:16], wantCSig[:]) != 1 {
			return
		}

		sSign := md5Sum(exportedKey, serverSignMagic)
		sSeal := md5Sum(exportedKey, serverSealMagic)
		sCipher, err := rc4.NewCipher(sSeal[:])
		if err != nil {
			return
		}

		srvVer := opts.version
		if opts.omitServerVersion {
			srvVer = 2
		}
		effVer := min(credSSPClientVersion, srvVer)
		var wantCPlain, respPlain []byte
		if effVer >= 5 {
			if len(req2.clientNonce) != 32 {
				return
			}
			hc := sha256.New()
			hc.Write(credSSPC2SMagic)
			hc.Write(req2.clientNonce)
			hc.Write(serverPubKey)
			wantCPlain = hc.Sum(nil)

			h := sha256.New()
			h.Write(credSSPS2CMagic)
			h.Write(req2.clientNonce)
			h.Write(serverPubKey)
			respPlain = h.Sum(nil)
		} else {
			if req2.clientNonce != nil {
				return
			}
			wantCPlain = serverPubKey
			respPlain = append([]byte(nil), serverPubKey...)
			respPlain[0]++
		}
		if subtle.ConstantTimeCompare(cPlain, wantCPlain) != 1 {
			return
		}
		if opts.shortPubKeyAuth {
			_, _ = tlsConn.Write(buildTSRequest(opts.version, nil, []byte("short-10b!"), nil))
			return
		}
		if opts.tamperPubKey {
			respPlain[0] ^= 0xff
		}

		ct := make([]byte, len(respPlain))
		sCipher.XORKeyStream(ct, respPlain)
		var seq [4]byte
		mac := hmacMD5(sSign[:], seq[:], respPlain)
		chk := make([]byte, 8)
		if !opts.noKeyExch {
			sCipher.XORKeyStream(chk, mac[:8])
		} else {
			copy(chk, mac[:8])
		}
		if opts.tamperMAC {
			chk[0] ^= 0xff
		}
		sealed := make([]byte, 16+len(ct))
		binary.LittleEndian.PutUint32(sealed[0:4], 1)
		copy(sealed[4:12], chk)
		copy(sealed[16:], ct)

		if opts.step4ZeroErrorCode {
			var fields []byte
			fields = append(fields, derTLV(0xa0, derInt(opts.version))...)
			fields = append(fields, derTLV(0xa3, derTLV(0x04, sealed))...)
			fields = append(fields, derTLV(0xa4, derInt(0))...)
			_, _ = tlsConn.Write(derTLV(0x30, fields))
			return
		}
		_, _ = tlsConn.Write(buildTSRequest(opts.version, nil, sealed, nil))
	})
}

type fakeTLSServerMode int

const (
	fakeTLSInlineAuth fakeTLSServerMode = iota
	fakeTLSNoAuthSaveSessionInfo
	fakeTLSLoginScreenGreeter
	fakeTLSXrdpLicenseRequest
	fakeTLSFastPathThenSaveSessionInfo
	fakeTLSFastPathThenLogonError
)

func sendMCSIndication(conn net.Conn, payload []byte) error {
	perLen, err := encodePERLength(len(payload))
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	buf.WriteByte(0x68) // SendDataIndication
	_ = binary.Write(&buf, binary.BigEndian, uint16(1))
	_ = binary.Write(&buf, binary.BigEndian, uint16(1003))
	buf.WriteByte(0x70)
	buf.Write(perLen)
	buf.Write(payload)
	return writeTPKT(conn, buf.Bytes())
}

func startFakeNonNLATLSServer(t *testing.T, mode fakeTLSServerMode, validCreds map[string]string) string {
	t.Helper()
	tlsCfg, _ := selfSignedTLSConfig(t)

	return startFakeTCPServer(t, func(conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := readClientX224ConnReq(conn); err != nil {
			return
		}
		if err := sendX224Confirm(conn, rdpNegRsp, protocolSSL); err != nil {
			return
		}
		tlsConn := tls.Server(conn, tlsCfg)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		if tlsConn.ConnectionState().Version != tls.VersionTLS12 {
			return
		}
		// Read MCS Connect-Initial.
		if _, err := readTPKT(tlsConn); err != nil {
			return
		}
		// Exercise McDn-anchored SC_NET ioChannel=1007 (0x03ef) with BER decoy {0x03, 0x0c},
		// truncated SC_NET fallback (1003), and missing McDn fallback (1003).
		expectedIOCh := uint16(1007)
		berDecoy := []byte{0x03, 0x0c, 0x08, 0x00, 0x99, 0x99, 0x00, 0x00}
		scCoreAndNet := []byte{
			0x01, 0x0c, 0x08, 0x00, 0x04, 0x00, 0x08, 0x00,
			0x03, 0x0c, 0x08, 0x00, 0xef, 0x03, 0x00, 0x00,
		}
		cr := buildTestMCSConnectResponse(berDecoy, scCoreAndNet)
		switch mode {
		case fakeTLSNoAuthSaveSessionInfo:
			expectedIOCh = 1003
			cr = buildTestMCSConnectResponse(nil, []byte{0x03, 0x0c, 0x04, 0x00})
		case fakeTLSFastPathThenSaveSessionInfo:
			expectedIOCh = 1003
			cr = []byte{0x7f, 0x66, 0x01, 0x00}
		}
		if err := writeTPKT(tlsConn, cr); err != nil {
			return
		}
		// Read Erect Domain + Attach User and verify exact wire bytes.
		edBody, err := readTPKT(tlsConn)
		if err != nil || !bytes.Equal(edBody, []byte{0x02, 0xf0, 0x80, 0x04, 0x01, 0x00, 0x01, 0x00}) {
			return
		}
		auBody, err := readTPKT(tlsConn)
		if err != nil || !bytes.Equal(auBody, []byte{0x02, 0xf0, 0x80, 0x28}) {
			return
		}
		// Attach User Confirm: userId = 1004 (initiator=3).
		if err := writeTPKT(tlsConn, []byte{0x2e, 0x00, 0x00, 0x03}); err != nil {
			return
		}
		// Channel Join Requests (userId=1004 -> initiator=3, ioChannel=expectedIOCh).
		wantChannels := []uint16{1004, expectedIOCh}
		for _, wantCh := range wantChannels {
			cjBody, err := readTPKT(tlsConn)
			wantCJ := []byte{0x02, 0xf0, 0x80, 0x38, 0x00, 0x03, byte(wantCh >> 8), byte(wantCh)}
			if err != nil || !bytes.Equal(cjBody, wantCJ) {
				return
			}
			if err := writeTPKT(tlsConn, []byte{0x3e, 0x00, 0x00, 0x03, byte(wantCh >> 8), byte(wantCh), byte(wantCh >> 8), byte(wantCh)}); err != nil {
				return
			}
		}
		// Read Client Info PDU and parse username + password from TS_INFO_PACKET.
		infoBody, err := readTPKT(tlsConn)
		if err != nil || len(infoBody) < 12 || infoBody[3] != 0x64 ||
			binary.BigEndian.Uint16(infoBody[4:6]) != 3 ||
			binary.BigEndian.Uint16(infoBody[6:8]) != expectedIOCh {
			return
		}
		off := 9
		if infoBody[off]&0x80 != 0 {
			off += 2
		} else {
			off++
		}
		if off > len(infoBody) {
			return
		}
		rdpInfo := infoBody[off:]
		if len(rdpInfo) < 22 {
			return
		}
		cbDom := int(binary.LittleEndian.Uint16(rdpInfo[12:14]))
		cbUsr := int(binary.LittleEndian.Uint16(rdpInfo[14:16]))
		cbPwd := int(binary.LittleEndian.Uint16(rdpInfo[16:18]))
		cur := 22 + cbDom + 2
		if cur+cbUsr+2+cbPwd > len(rdpInfo) {
			return
		}
		userStr := decodeUTF16LE(rdpInfo[cur : cur+cbUsr])
		cur += cbUsr + 2
		passStr := decodeUTF16LE(rdpInfo[cur : cur+cbPwd])

		if mode == fakeTLSXrdpLicenseRequest {
			licReq := []byte{0x80, 0x00, 0x00, 0x00, 0x01, 0x02, 0x10, 0x00}
			_ = sendMCSIndication(tlsConn, licReq)
			return
		}

		validClient := []byte{0x80, 0x00, 0x00, 0x00, 0xff, 0x03, 0x10, 0x00, 0x07, 0x00, 0x00, 0x00}
		if err := sendMCSIndication(tlsConn, validClient); err != nil {
			return
		}
		preData := make([]byte, 18)
		binary.LittleEndian.PutUint16(preData[0:2], 18)
		binary.LittleEndian.PutUint16(preData[2:4], pduTypeData|(1<<4))
		binary.LittleEndian.PutUint16(preData[4:6], 1002)
		binary.LittleEndian.PutUint32(preData[6:10], 0xdeadbeef)
		if err := sendMCSIndication(tlsConn, preData); err != nil {
			return
		}
		demandActive := make([]byte, 140)
		binary.LittleEndian.PutUint16(demandActive[0:2], 140)
		binary.LittleEndian.PutUint16(demandActive[2:4], pduTypeDemandActive|(1<<4))
		binary.LittleEndian.PutUint16(demandActive[4:6], 1002)
		binary.LittleEndian.PutUint32(demandActive[6:10], 0x103ec)
		if err := sendMCSIndication(tlsConn, demandActive); err != nil {
			return
		}

		wantPostDemand := []byte{
			byte(pduTypeConfirmActive),
			pduType2Synchronize,
			pduType2Control,
			pduType2Control,
			pduType2FontList,
		}
		for idx, wantType := range wantPostDemand {
			pkt, err := readTPKT(tlsConn)
			if err != nil || len(pkt) < 16 || pkt[3] != 0x64 {
				return
			}
			pOff := 9
			if pkt[pOff]&0x80 != 0 {
				pOff += 2
			} else {
				pOff++
			}
			if pOff > len(pkt) {
				return
			}
			rdp := pkt[pOff:]
			if idx == 0 {
				if len(rdp) < 10 || (binary.LittleEndian.Uint16(rdp[2:4])&0x000f) != uint16(wantType) ||
					binary.LittleEndian.Uint32(rdp[6:10]) != 0x103ec {
					return
				}
			} else {
				if len(rdp) < 19 || (binary.LittleEndian.Uint16(rdp[2:4])&0x000f) != pduTypeData ||
					binary.LittleEndian.Uint32(rdp[6:10]) != 0x103ec || rdp[14] != wantType {
					return
				}
			}
		}

		fontMap := make([]byte, 18)
		binary.LittleEndian.PutUint16(fontMap[0:2], 18)
		binary.LittleEndian.PutUint16(fontMap[2:4], pduTypeData|(1<<4))
		binary.LittleEndian.PutUint16(fontMap[4:6], 1002)
		binary.LittleEndian.PutUint32(fontMap[6:10], 0x103ec)
		fontMap[14] = pduType2FontMap
		if err := sendMCSIndication(tlsConn, fontMap); err != nil {
			return
		}

		switch mode {
		case fakeTLSInlineAuth:
			if wantPass, ok := validCreds[userStr]; ok && wantPass == passStr {
				errNone := make([]byte, 22)
				binary.LittleEndian.PutUint16(errNone[0:2], 22)
				binary.LittleEndian.PutUint16(errNone[2:4], pduTypeData|(1<<4))
				binary.LittleEndian.PutUint16(errNone[4:6], 1002)
				binary.LittleEndian.PutUint32(errNone[6:10], 0x103ec)
				errNone[14] = pduType2SetErrorInfo
				_ = sendMCSIndication(tlsConn, errNone)
				_, _ = tlsConn.Write([]byte{0x00, 0x06, 0x01, 0x00, 0x00, 0x00})
				// Keep active desktop connection open until client disconnects after drain deadline.
				_, _ = io.Copy(io.Discard, tlsConn)
			}
			// Rejected: close connection immediately after Font Map.
		case fakeTLSNoAuthSaveSessionInfo:
			ssi := make([]byte, 22)
			binary.LittleEndian.PutUint16(ssi[0:2], 22)
			binary.LittleEndian.PutUint16(ssi[2:4], pduTypeData|(1<<4))
			binary.LittleEndian.PutUint16(ssi[4:6], 1002)
			binary.LittleEndian.PutUint32(ssi[6:10], 0x103ec)
			ssi[14] = pduType2SaveSessionInfo
			binary.LittleEndian.PutUint32(ssi[18:22], infoTypeLogonPlainNotify)
			_ = sendMCSIndication(tlsConn, ssi)
		case fakeTLSLoginScreenGreeter:
			_, _ = tlsConn.Write([]byte{0x00, 0x06, 0x01, 0x00, 0x00, 0x00})
			_, _ = io.Copy(io.Discard, tlsConn)
		case fakeTLSFastPathThenSaveSessionInfo:
			_, _ = tlsConn.Write([]byte{0x00, 0x80, 0x07, 0x01, 0x00, 0x00, 0x00})
			ssi := make([]byte, 22)
			binary.LittleEndian.PutUint16(ssi[0:2], 22)
			binary.LittleEndian.PutUint16(ssi[2:4], pduTypeData|(1<<4))
			binary.LittleEndian.PutUint16(ssi[4:6], 1002)
			binary.LittleEndian.PutUint32(ssi[6:10], 0x103ec)
			ssi[14] = pduType2SaveSessionInfo
			binary.LittleEndian.PutUint32(ssi[18:22], infoTypeLogonPlainNotify)
			_ = sendMCSIndication(tlsConn, ssi)
		case fakeTLSFastPathThenLogonError:
			_, _ = tlsConn.Write([]byte{0x00, 0x06, 0x01, 0x00, 0x00, 0x00})
			if wantPass, ok := validCreds[userStr]; !ok || wantPass != passStr {
				errPDU := make([]byte, 22)
				binary.LittleEndian.PutUint16(errPDU[0:2], 22)
				binary.LittleEndian.PutUint16(errPDU[2:4], pduTypeData|(1<<4))
				binary.LittleEndian.PutUint16(errPDU[4:6], 1002)
				binary.LittleEndian.PutUint32(errPDU[6:10], 0x103ec)
				errPDU[14] = pduType2SetErrorInfo
				binary.LittleEndian.PutUint32(errPDU[18:22], 0x00000009)
				_ = sendMCSIndication(tlsConn, errPDU)
				return
			}
			_, _ = io.Copy(io.Discard, tlsConn)
		}
	})
}

func fastClient() *Client {
	return New(config.FromProto(configpb.Config_builder{
		Globalcfg: configpb.GlobalConfig_builder{
			Performance: configpb.GlobalConfig_Performance_builder{
				TimeoutPerRequestSeconds: proto.Int32(2),
			}.Build(),
		}.Build(),
	}.Build()))
}

func TestMD4Sum(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "empty_utf16le",
			input: "",
			want:  "31d6cfe0d16ae931b73c59d7e0c089c0",
		},
		{
			name:  "password_utf16le",
			input: "password",
			want:  "8846f7eaee8fb117ad06bdd830b7586c",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sum := md4Sum(encodeUTF16LE(tc.input))
			if got := hex.EncodeToString(sum[:]); got != tc.want {
				t.Errorf("md4Sum(encodeUTF16LE(%q)) = %s, want %s", tc.input, got, tc.want)
			}
		})
	}
}

func TestMD5Sum(t *testing.T) {
	tests := []struct {
		name  string
		parts [][]byte
		want  string
	}{
		{
			name:  "rfc1321_abc",
			parts: [][]byte{[]byte("abc")},
			want:  "900150983cd24fb0d6963f7d28e17f72",
		},
		{
			name:  "multipart_concatenation",
			parts: [][]byte{[]byte("a"), []byte("bc")},
			want:  "900150983cd24fb0d6963f7d28e17f72",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sum := md5Sum(tc.parts...)
			if got := hex.EncodeToString(sum[:]); got != tc.want {
				t.Errorf("md5Sum(%q) = %s, want %s", tc.parts, got, tc.want)
			}
		})
	}
}

func TestHMACMD5(t *testing.T) {
	tests := []struct {
		name  string
		key   []byte
		parts [][]byte
		want  string
	}{
		{
			name:  "rfc2202_jefe",
			key:   []byte("Jefe"),
			parts: [][]byte{[]byte("what do ya want for nothing?")},
			want:  "750c783e6ab0b503eaa86e310a5db738",
		},
		{
			name:  "rfc2202_long_key",
			key:   bytes.Repeat([]byte{0xaa}, 80),
			parts: [][]byte{[]byte("Test Using Larger Than Block-Size Key - Hash Key First")},
			want:  "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sum := hmacMD5(tc.key, tc.parts...)
			if got := hex.EncodeToString(sum[:]); got != tc.want {
				t.Errorf("hmacMD5(%x, %q) = %s, want %s", tc.key, tc.parts, got, tc.want)
			}
		})
	}
}

func TestDEREncodeLength(t *testing.T) {
	tests := []struct {
		name string
		n    int
		want string
	}{
		{name: "short_max_0x7f", n: 0x7f, want: "7f"},
		{name: "one_byte_min_0x80", n: 0x80, want: "8180"},
		{name: "one_byte_max_0xff", n: 0xff, want: "81ff"},
		{name: "two_byte_min_0x0100", n: 0x0100, want: "820100"},
		{name: "two_byte_max_0xffff", n: 0xffff, want: "82ffff"},
		{name: "three_byte_0x010203", n: 0x010203, want: "83010203"},
		{name: "three_byte_max_0xffffff", n: 0xffffff, want: "83ffffff"},
		{name: "four_byte_0x01020304", n: 0x01020304, want: "8401020304"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := hex.EncodeToString(derEncodeLength(tc.n)); got != tc.want {
				t.Errorf("derEncodeLength(0x%x) = %s, want %s", tc.n, got, tc.want)
			}
		})
	}
}

func TestDERInt(t *testing.T) {
	tests := []struct {
		name string
		v    int
		want string
	}{
		{name: "zero", v: 0, want: "020100"},
		{name: "positive_msb_clear", v: 0x7f, want: "02017f"},
		{name: "positive_msb_set", v: 0x80, want: "02020080"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := hex.EncodeToString(derInt(tc.v)); got != tc.want {
				t.Errorf("derInt(0x%x) = %s, want %s", tc.v, got, tc.want)
			}
		})
	}
}

func TestBuildTSRequest(t *testing.T) {
	tests := []struct {
		name        string
		version     int
		negoToken   []byte
		pubKeyAuth  []byte
		clientNonce []byte
		want        string
	}{
		{
			name:       "omits_nil_nego_token_and_nonce",
			version:    6,
			pubKeyAuth: []byte{0xaa},
			want:       "300aa003020106a3030401aa",
		},
		{
			name:        "omits_nil_pubkey_auth",
			version:     6,
			negoToken:   []byte{0xbb},
			clientNonce: []byte{0xcc},
			want:        "3015a003020106a10930073005a0030401bba5030401cc",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := hex.EncodeToString(buildTSRequest(tc.version, tc.negoToken, tc.pubKeyAuth, tc.clientNonce))
			if got != tc.want {
				t.Errorf("buildTSRequest(%d, %x, %x, %x) = %s, want %s",
					tc.version, tc.negoToken, tc.pubKeyAuth, tc.clientNonce, got, tc.want)
			}
		})
	}
}

func TestNewAndTimeout(t *testing.T) {
	tests := []struct {
		name string
		c    *Client
		want time.Duration
	}{
		{
			name: "when_config_is_nil_uses_default_timeout",
			c:    New(nil),
			want: DefaultTimeout,
		},
		{
			name: "when_client_is_nil_uses_default_timeout",
			c:    nil,
			want: DefaultTimeout,
		},
		{
			name: "when_client_has_zero_timeout_uses_default_timeout",
			c:    &Client{},
			want: DefaultTimeout,
		},
		{
			name: "when_global_timeout_configured_uses_configured_timeout",
			c:    fastClient(),
			want: 2 * time.Second,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.c.Timeout(); got != tc.want {
				t.Errorf("Client.Timeout() = %v, want %v", got, tc.want)
			}
		})
	}

	if got := targetHostFromAddr("rdp-host.internal"); got != "rdp-host.internal" {
		t.Errorf("targetHostFromAddr(%q) = %q, want %q", "rdp-host.internal", got, "rdp-host.internal")
	}
	if got := targetHostFromAddr("127.0.0.1:3389"); got != "127.0.0.1" {
		t.Errorf("targetHostFromAddr(%q) = %q, want %q", "127.0.0.1:3389", got, "127.0.0.1")
	}

	if u, d := splitUserDomain("admin"); u != "admin" || d != "" {
		t.Errorf("splitUserDomain(%q) = (%q, %q), want (\"admin\", \"\")", "admin", u, d)
	}
	if u, d := splitUserDomain(".\\admin"); u != "admin" || d != "" {
		t.Errorf("splitUserDomain(%q) = (%q, %q), want (\"admin\", \"\")", ".\\admin", u, d)
	}
	if u, d := splitUserDomain("CORP\\admin"); u != "admin" || d != "CORP" {
		t.Errorf("splitUserDomain(%q) = (%q, %q), want (\"admin\", \"CORP\")", "CORP\\admin", u, d)
	}

	// Verify exact RFC 5929 + SEC_CHANNEL_BINDINGS MD5 digests across SHA-256, SHA-384, and SHA-512.
	c256 := hex.EncodeToString(computeTLSChannelBindingsHash(&x509.Certificate{Raw: []byte("cert-der"), SignatureAlgorithm: x509.ECDSAWithSHA256}))
	c384 := hex.EncodeToString(computeTLSChannelBindingsHash(&x509.Certificate{Raw: []byte("cert-der"), SignatureAlgorithm: x509.ECDSAWithSHA384}))
	c512 := hex.EncodeToString(computeTLSChannelBindingsHash(&x509.Certificate{Raw: []byte("cert-der"), SignatureAlgorithm: x509.ECDSAWithSHA512}))
	const (
		want256 = "6590a2d957ea153ffed9ee611c656a64"
		want384 = "cc80b0632f5f2a00e2e647fa3a28814a"
		want512 = "af9ca4c1dc2f5d03729279790ee6daae"
	)
	if c256 != want256 || c384 != want384 || c512 != want512 {
		t.Errorf("computeTLSChannelBindingsHash(\"cert-der\") = (%s, %s, %s), want (%s, %s, %s)",
			c256, c384, c512, want256, want384, want512)
	}

	// Verify NTSTATUS classification across all account restriction/expiry/lockout codes.
	for _, code := range []uint32{
		ntStatusAccountLockedOut,
		ntStatusAccountDisabled,
		ntStatusAccountExpired,
		ntStatusAccountRestriction,
		ntStatusPasswordExpired,
		ntStatusPasswordMustChange,
	} {
		if err := classifyNTStatus(code); !errors.Is(err, ErrAccountUnavailable) {
			t.Errorf("classifyNTStatus(0x%08x) = %v, want %v", code, err, ErrAccountUnavailable)
		}
	}
	if err := classifyNTStatus(ntStatusLogonFailure); !errors.Is(err, ErrAuthFailed) {
		t.Errorf("classifyNTStatus(0x%08x) = %v, want %v", ntStatusLogonFailure, err, ErrAuthFailed)
	}
}

func TestProtocolEdgeCases(t *testing.T) {
	t.Run("when_write_tpkt_frames_x224_data_emits_exact_header_and_length", func(t *testing.T) {
		var buf bytes.Buffer
		if err := writeTPKT(&buf, []byte{0xaa, 0xbb}); err != nil {
			t.Fatalf("writeTPKT([aabb]) error = %v, want nil", err)
		}
		want := []byte{0x03, 0x00, 0x00, 0x09, 0x02, 0xf0, 0x80, 0xaa, 0xbb}
		if !bytes.Equal(buf.Bytes(), want) {
			t.Errorf("writeTPKT([aabb]) = %x, want %x", buf.Bytes(), want)
		}
		if _, err := readTPKT(bytes.NewReader([]byte{0x04, 0x00, 0x00, 0x04})); !errors.Is(err, ErrNotRDPService) {
			t.Errorf("readTPKT(version=4, len=4) error = %v, want %v", err, ErrNotRDPService)
		}
		if _, err := readTPKT(bytes.NewReader([]byte{0x03, 0x00, 0x00, 0x03})); !errors.Is(err, ErrNotRDPService) {
			t.Errorf("readTPKT(version=3, len=3) error = %v, want %v", err, ErrNotRDPService)
		}
		eofC, eofS := net.Pipe()
		var pipeWG sync.WaitGroup
		pipeWG.Add(1)
		go func() {
			defer pipeWG.Done()
			_, _ = readTPKT(eofS)
			_ = eofS.Close()
		}()
		_, x224Err := x224Negotiate(eofC, protocolSSL|protocolHybrid)
		_ = eofC.Close()
		pipeWG.Wait()
		if !errors.Is(x224Err, ErrNotRDPService) || !errors.Is(x224Err, io.EOF) {
			t.Errorf("x224Negotiate(EOF) = %v, want %v + %v", x224Err, ErrNotRDPService, io.EOF)
		}
	})

	t.Run("when_x224_confirm_violates_each_header_invariant_rejects_independently", func(t *testing.T) {
		invalidTPKTs := []struct {
			name string
			pkt  []byte
		}{
			{
				name: "body_shorter_than_seven_bytes",
				pkt:  []byte{0x03, 0x00, 0x00, 0x0a, 0x05, 0xd0, 0, 0, 0, 0},
			},
			{
				name: "invalid_tpdu_code_0xe0",
				pkt:  []byte{0x03, 0x00, 0x00, 0x0c, 0x07, 0xe0, 0, 0, 0, 0, 0, 0},
			},
			{
				name: "li_exceeds_body_length",
				pkt:  []byte{0x03, 0x00, 0x00, 0x0c, 0x14, 0xd0, 0, 0, 0, 0, 0, 0},
			},
			{
				name: "rdp_neg_data_length_not_eight",
				pkt:  []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0, 0, 0, 0, 0, 0x02, 0, 0x09, 0, 0x02, 0, 0, 0},
			},
			{
				name: "unknown_rdp_neg_type_0x04",
				pkt:  []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0, 0, 0, 0, 0, 0x04, 0, 0x08, 0, 0x02, 0, 0, 0},
			},
		}
		for _, tc := range invalidTPKTs {
			t.Run(tc.name, func(t *testing.T) {
				cConn, sConn := net.Pipe()
				var pipeWG sync.WaitGroup
				pipeWG.Add(1)
				go func(pkt []byte) {
					defer pipeWG.Done()
					defer sConn.Close()
					_, _ = readTPKT(sConn)
					_, _ = sConn.Write(pkt)
				}(tc.pkt)
				_, err := x224Negotiate(cConn, protocolSSL|protocolHybrid)
				_ = cConn.Close()
				pipeWG.Wait()
				if !errors.Is(err, ErrNotRDPService) {
					t.Errorf("x224Negotiate(%x) error = %v, want %v", tc.pkt, err, ErrNotRDPService)
				}
			})
		}
	})

	t.Run("when_ntlm_challenge_has_empty_or_exact_target_info_strips_server_target_name", func(t *testing.T) {
		neg := buildNTLMNegotiate()
		if _, _, err := buildNTLMAuthenticate(neg, make([]byte, 47), "admin", "p", "", "h", nil); err == nil {
			t.Errorf("buildNTLMAuthenticate(len=47) error = nil, want non-nil error")
		}
		badSig := make([]byte, 48)
		binary.LittleEndian.PutUint32(badSig[8:12], 2)
		if _, _, err := buildNTLMAuthenticate(neg, badSig, "admin", "p", "", "h", nil); err == nil {
			t.Errorf("buildNTLMAuthenticate(badSig) error = nil, want non-nil error")
		}
		badType := make([]byte, 48)
		copy(badType[0:8], ntlmSignature)
		binary.LittleEndian.PutUint32(badType[8:12], 3)
		if _, _, err := buildNTLMAuthenticate(neg, badType, "admin", "p", "", "h", nil); err == nil {
			t.Errorf("buildNTLMAuthenticate(type=3) error = nil, want non-nil error")
		}
		oobTI := make([]byte, 48)
		copy(oobTI[0:8], ntlmSignature)
		binary.LittleEndian.PutUint32(oobTI[8:12], 2)
		binary.LittleEndian.PutUint16(oobTI[40:42], 16)
		binary.LittleEndian.PutUint32(oobTI[44:48], 40)
		if _, _, err := buildNTLMAuthenticate(neg, oobTI, "admin", "p", "", "h", nil); err == nil {
			t.Errorf("buildNTLMAuthenticate(oobTI) error = nil, want non-nil error")
		}

		// Case A: tiLen == 0 with targetHost == "" must omit MsvAvTargetName.
		chalEmptyTI := make([]byte, 56)
		copy(chalEmptyTI[0:8], ntlmSignature)
		binary.LittleEndian.PutUint32(chalEmptyTI[8:12], 2)
		binary.LittleEndian.PutUint16(chalEmptyTI[40:42], 0)
		binary.LittleEndian.PutUint32(chalEmptyTI[44:48], 9999)
		authEmptyHost, _, err := buildNTLMAuthenticate(neg, chalEmptyTI, "admin", "pass", "", "", nil)
		if err != nil {
			t.Fatalf("buildNTLMAuthenticate(tiLen=0, targetHost=\"\") error = %v, want nil", err)
		}
		ntLenA := binary.LittleEndian.Uint16(authEmptyHost[20:22])
		ntOffA := binary.LittleEndian.Uint32(authEmptyHost[24:28])
		ntFieldA := authEmptyHost[ntOffA : ntOffA+uint32(ntLenA)]
		if got := countAVPairs(ntFieldA, avIDTargetName); got != 0 {
			t.Errorf("countAVPairs(buildNTLMAuthenticate(targetHost=\"\"), avIDTargetName) = %d, want 0", got)
		}
		if got := countAVPairs(ntFieldA, avIDChannelBindings); got != 0 {
			t.Errorf("countAVPairs(buildNTLMAuthenticate(cbt=nil), avIDChannelBindings) = %d, want 0", got)
		}
		authShortCBT, _, err := buildNTLMAuthenticate(neg, chalEmptyTI, "admin", "pass", "", "", []byte{1, 2, 3})
		if err != nil {
			t.Fatalf("buildNTLMAuthenticate(cbtLen=3) error = %v, want nil", err)
		}
		ntLenShort := binary.LittleEndian.Uint16(authShortCBT[20:22])
		ntOffShort := binary.LittleEndian.Uint32(authShortCBT[24:28])
		if got := countAVPairs(authShortCBT[ntOffShort:ntOffShort+uint32(ntLenShort)], avIDChannelBindings); got != 0 {
			t.Errorf("countAVPairs(buildNTLMAuthenticate(cbtLen=3), avIDChannelBindings) = %d, want 0", got)
		}

		// Case B (C02): server TI supplies untrusted MsvAvTargetName ("TERMSRV/existing.local") +
		// placeholder MsvAvChannelBindings + 4-byte timestamp + MsvAvNbComputerName ("SRVR").
		// Client must strip server MsvAvTargetName and assert "TERMSRV/other.local".
		nbVal := encodeUTF16LE("SRVR")
		existingSPN := encodeUTF16LE("TERMSRV/existing.local")
		wantClientSPN := encodeUTF16LE("TERMSRV/other.local")
		var tiExact []byte
		tiExact = append(tiExact, 0x09, 0x00, byte(len(existingSPN)), 0x00)
		tiExact = append(tiExact, existingSPN...)
		tiExact = append(tiExact, 0x0a, 0x00, 16, 0x00)
		tiExact = append(tiExact, make([]byte, 16)...)
		tiExact = append(tiExact, 0x07, 0x00, 0x04, 0x00, 0x11, 0x22, 0x33, 0x44)
		tiExact = append(tiExact, 0x01, 0x00, byte(len(nbVal)), 0x00)
		tiExact = append(tiExact, nbVal...)

		chalExact := make([]byte, 56+len(tiExact))
		copy(chalExact[0:8], ntlmSignature)
		binary.LittleEndian.PutUint32(chalExact[8:12], 2)
		binary.LittleEndian.PutUint16(chalExact[40:42], uint16(len(tiExact)))
		binary.LittleEndian.PutUint32(chalExact[44:48], 56)
		copy(chalExact[56:], tiExact)

		cbt := bytes.Repeat([]byte{0xab}, 16)
		auth, _, err := buildNTLMAuthenticate(neg, chalExact, "admin", "pass", "", "other.local", cbt)
		if err != nil {
			t.Fatalf("buildNTLMAuthenticate(exactTI, targetHost=\"other.local\") error = %v, want nil", err)
		}
		ntLen := binary.LittleEndian.Uint16(auth[20:22])
		ntOff := binary.LittleEndian.Uint32(auth[24:28])
		ntField := auth[ntOff : ntOff+uint32(ntLen)]
		if !ntRespContainsAVPair(ntField, 0x0001, nbVal) {
			t.Errorf("ntRespContainsAVPair(ntField, 0x0001, \"SRVR\") = false, want true")
		}
		if gotTS := binary.LittleEndian.Uint64(ntField[24:32]); gotTS < 130000000000000000 {
			t.Errorf("buildNTLMAuthenticate(exactTI) timestamp = %d, want >= 130000000000000000", gotTS)
		}
		if got := countAVPairs(ntField, avIDTargetName); got != 1 {
			t.Errorf("countAVPairs(ntField, avIDTargetName) = %d, want 1", got)
		}
		if ntRespContainsAVPair(ntField, avIDTargetName, existingSPN) {
			t.Errorf("ntRespContainsAVPair(ntField, avIDTargetName, \"TERMSRV/existing.local\") = true, want false")
		}
		if !ntRespContainsAVPair(ntField, avIDTargetName, wantClientSPN) {
			t.Errorf("ntRespContainsAVPair(ntField, avIDTargetName, \"TERMSRV/other.local\") = false, want true")
		}
		if got := countAVPairs(ntField, avIDChannelBindings); got != 1 || !ntRespContainsAVPair(ntField, avIDChannelBindings, cbt) {
			t.Errorf("countAVPairs/contains(ntField, avIDChannelBindings) = %d, want 1 matching client CBT", got)
		}
		if !validateNTLMv2ClientBlob(ntField[16:]) {
			t.Errorf("validateNTLMv2ClientBlob(ntField[16:]) = false, want true")
		}
	})

	t.Run("when_rdp_per_and_mcs_pdu_builders_encode_frames_preserve_structural_invariants", func(t *testing.T) {
		for _, tc := range []struct {
			n    int
			want []byte
		}{
			{n: 0x7f, want: []byte{0x7f}},
			{n: 0x80, want: []byte{0x80, 0x80}},
			{n: 0x0105, want: []byte{0x81, 0x05}},
		} {
			got, err := encodePERLength(tc.n)
			if err != nil || !bytes.Equal(got, tc.want) {
				t.Errorf("encodePERLength(0x%x) = (%x, %v), want (%x, nil)", tc.n, got, err, tc.want)
			}
		}

		// Structural checks on buildMCSConnectInitial (replacing SHA-256 hash).
		// Note: parse all outer BER/MCS/T.124/GCC layers sequentially so Mutants
		// cannot delete rdptls.go:215 (T.124 header) or :233/:234 (domain selectors).
		mcsCI := buildMCSConnectInitial(protocolSSL)
		if len(mcsCI) < 16 || mcsCI[0] != 0x7f || mcsCI[1] != 0x65 {
			t.Fatalf("buildMCSConnectInitial(protocolSSL) prefix = %x, want BER APPLICATION 101 (7f65)", mcsCI[:min(4, len(mcsCI))])
		}
		outerTag, mcsBody, outerNext, err := derReadTLV(mcsCI, 1)
		if err != nil || outerTag != 0x65 || outerNext != len(mcsCI) {
			t.Fatalf("derReadTLV(mcsCI, 1) = (0x%02x, len=%d, next=%d, %v), want (0x65, next=%d, nil)", outerTag, len(mcsBody), outerNext, err, len(mcsCI))
		}

		// callingDomainSelector (rdptls.go:233)
		tag, val, mcsOff, err := derReadTLV(mcsBody, 0)
		if err != nil || tag != 0x04 || !bytes.Equal(val, []byte{0x01}) {
			t.Fatalf("callingDomainSelector = (0x%02x, %x, %v), want (0x04, 01, nil)", tag, val, err)
		}
		// calledDomainSelector (rdptls.go:234)
		tag, val, mcsOff, err = derReadTLV(mcsBody, mcsOff)
		if err != nil || tag != 0x04 || !bytes.Equal(val, []byte{0x01}) {
			t.Fatalf("calledDomainSelector = (0x%02x, %x, %v), want (0x04, 01, nil)", tag, val, err)
		}
		// upwardFlag
		tag, val, mcsOff, err = derReadTLV(mcsBody, mcsOff)
		if err != nil || tag != 0x01 || !bytes.Equal(val, []byte{0xff}) {
			t.Fatalf("upwardFlag = (0x%02x, %x, %v), want (0x01, ff, nil)", tag, val, err)
		}
		// targetParameters, minimumParameters, maximumParameters (each BER 0x30 with 8 DER INTEGERs)
		wantDomainParams := [][]int{
			{34, 2, 0, 1, 0, 1, 65535, 2},
			{1, 1, 1, 1, 0, 1, 1056, 2},
			{65535, 64535, 65535, 1, 0, 1, 65535, 2},
		}
		for i, wantInts := range wantDomainParams {
			seqTag, seqVal, nextOff, seqErr := derReadTLV(mcsBody, mcsOff)
			if seqErr != nil || seqTag != 0x30 {
				t.Fatalf("domainParams[%d] = (0x%02x, %v), want (0x30, nil)", i, seqTag, seqErr)
			}
			mcsOff = nextOff
			sOff := 0
			for j, wantInt := range wantInts {
				iTag, iVal, sNext, iErr := derReadTLV(seqVal, sOff)
				if iErr != nil || iTag != 0x02 {
					t.Fatalf("domainParams[%d][%d] = (0x%02x, %v), want (0x02, nil)", i, j, iTag, iErr)
				}
				gotInt := 0
				for _, b := range iVal {
					gotInt = (gotInt << 8) | int(b)
				}
				if gotInt != wantInt {
					t.Errorf("domainParams[%d][%d] = %d, want %d", i, j, gotInt, wantInt)
				}
				sOff = sNext
			}
			if sOff != len(seqVal) {
				t.Errorf("domainParams[%d] trailing bytes: parsed %d of %d", i, sOff, len(seqVal))
			}
		}
		// userData OCTET STRING containing T.124 GCC Conference Create Request
		tag, gccReq, mcsOff, err := derReadTLV(mcsBody, mcsOff)
		if err != nil || tag != 0x04 || mcsOff != len(mcsBody) {
			t.Fatalf("userData = (0x%02x, off=%d/%d, %v), want (0x04, full, nil)", tag, mcsOff, len(mcsBody), err)
		}

		// T.124 GCC Conference Create Request header (rdptls.go:215)
		wantGCCHdr := []byte{0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01}
		if len(gccReq) < len(wantGCCHdr)+2 || !bytes.Equal(gccReq[:len(wantGCCHdr)], wantGCCHdr) {
			t.Fatalf("gccReq header = %x, want %x", gccReq[:min(len(wantGCCHdr), len(gccReq))], wantGCCHdr)
		}
		decodePERLen := func(b []byte, off int) (int, int) {
			if off >= len(b) {
				t.Fatalf("PER length truncated at %d/%d", off, len(b))
			}
			if b[off]&0x80 == 0 {
				return int(b[off]), off + 1
			}
			if off+1 >= len(b) {
				t.Fatalf("2-byte PER length truncated at %d/%d", off, len(b))
			}
			return ((int(b[off]) << 8) | int(b[off+1])) & 0x3fff, off + 2
		}
		gccInnerLen, gccInnerOff := decodePERLen(gccReq, len(wantGCCHdr))
		if gccInnerOff+gccInnerLen != len(gccReq) {
			t.Fatalf("gccInner end = %d, want %d", gccInnerOff+gccInnerLen, len(gccReq))
		}
		gccInner := gccReq[gccInnerOff:]
		wantInnerHdr := []byte{0x00, 0x08, 0x00, 0x10, 0x00, 0x01, 0xc0, 0x00, 0x44, 0x75, 0x63, 0x61} // ends with "Duca"
		if len(gccInner) < len(wantInnerHdr)+2 || !bytes.Equal(gccInner[:len(wantInnerHdr)], wantInnerHdr) {
			t.Fatalf("gccInner header = %x, want %x", gccInner[:min(len(wantInnerHdr), len(gccInner))], wantInnerHdr)
		}
		udLen, udOff := decodePERLen(gccInner, len(wantInnerHdr))
		if udOff+udLen != len(gccInner) {
			t.Fatalf("userData end = %d, want %d", udOff+udLen, len(gccInner))
		}
		ud := gccInner[udOff:]
		var seenBlocks []uint16
		for bOff := 0; bOff+4 <= len(ud); {
			bType := binary.LittleEndian.Uint16(ud[bOff : bOff+2])
			bLen := int(binary.LittleEndian.Uint16(ud[bOff+2 : bOff+4]))
			if bLen < 4 || bOff+bLen > len(ud) {
				t.Fatalf("buildMCSConnectInitial(protocolSSL) invalid GCC block 0x%04x len=%d at %d", bType, bLen, bOff)
			}
			seenBlocks = append(seenBlocks, bType)
			if bType == 0xc001 {
				core := ud[bOff+4 : bOff+bLen]
				if len(core) != 212 {
					t.Fatalf("buildMCSConnectInitial(protocolSSL) CS_CORE body len = %d, want 212", len(core))
				}
				if gotVer := binary.LittleEndian.Uint32(core[0:4]); gotVer != 0x00080004 {
					t.Errorf("buildMCSConnectInitial(protocolSSL) CS_CORE version = 0x%08x, want 0x00080004", gotVer)
				}
				if w, h := binary.LittleEndian.Uint16(core[4:6]), binary.LittleEndian.Uint16(core[6:8]); w != 800 || h != 600 {
					t.Errorf("buildMCSConnectInitial(protocolSSL) desktop = %dx%d, want 800x600", w, h)
				}
				if gotDepth := binary.LittleEndian.Uint16(core[8:10]); gotDepth != 0xca01 {
					t.Errorf("buildMCSConnectInitial(protocolSSL) colorDepth = 0x%04x, want 0xca01", gotDepth)
				}
				if gotSAS := binary.LittleEndian.Uint16(core[10:12]); gotSAS != 0xaa03 {
					t.Errorf("buildMCSConnectInitial(protocolSSL) SASSequence = 0x%04x, want 0xaa03", gotSAS)
				}
				wantName := make([]byte, 32)
				copy(wantName, encodeUTF16LE("goonami"))
				if !bytes.Equal(core[20:52], wantName) {
					t.Errorf("buildMCSConnectInitial(protocolSSL) clientName = %x, want %x", core[20:52], wantName)
				}
				if gotProto := binary.LittleEndian.Uint32(core[208:212]); gotProto != protocolSSL {
					t.Errorf("buildMCSConnectInitial(protocolSSL) CS_CORE selectedProtocol = 0x%x, want 0x%x", gotProto, protocolSSL)
				}
			}
			bOff += bLen
		}
		if len(seenBlocks) != 3 || seenBlocks[0] != 0xc001 || seenBlocks[1] != 0xc002 || seenBlocks[2] != 0xc003 {
			t.Errorf("buildMCSConnectInitial(protocolSSL) GCC blocks = %x, want [c001 c002 c003]", seenBlocks)
		}

		// Structural checks on buildClientInfoPDU(auth) and buildClientInfoPDU(empty).
		ciAuth, err := buildClientInfoPDU("admin", "password", "CORP")
		if err != nil {
			t.Fatalf("buildClientInfoPDU(\"admin\", \"password\", \"CORP\") error = %v, want nil", err)
		}
		if gotSec := binary.LittleEndian.Uint16(ciAuth[0:2]); gotSec != secInfoPkt {
			t.Errorf("buildClientInfoPDU(auth) secFlags = 0x%04x, want 0x%04x", gotSec, secInfoPkt)
		}
		gotAuthFlags := binary.LittleEndian.Uint32(ciAuth[8:12])
		wantBaseFlags := infoMouse | infoDisableCtrlAltDel | infoUnicode | infoMaximizeShell | infoLogonNotify
		if gotAuthFlags != wantBaseFlags|infoAutoLogon {
			t.Errorf("buildClientInfoPDU(auth) flags = 0x%08x, want 0x%08x", gotAuthFlags, wantBaseFlags|infoAutoLogon)
		}
		cbDom := int(binary.LittleEndian.Uint16(ciAuth[12:14]))
		cbUsr := int(binary.LittleEndian.Uint16(ciAuth[14:16]))
		cbPwd := int(binary.LittleEndian.Uint16(ciAuth[16:18]))
		if cbDom != len(encodeUTF16LE("CORP")) || cbUsr != len(encodeUTF16LE("admin")) || cbPwd != len(encodeUTF16LE("password")) {
			t.Errorf("buildClientInfoPDU(auth) lengths = (%d, %d, %d), want (8, 10, 16)", cbDom, cbUsr, cbPwd)
		}
		if gotDom := decodeUTF16LE(ciAuth[22 : 22+cbDom]); gotDom != "CORP" {
			t.Errorf("buildClientInfoPDU(auth) domain = %q, want %q", gotDom, "CORP")
		}
		if gotUsr := decodeUTF16LE(ciAuth[22+cbDom+2 : 22+cbDom+2+cbUsr]); gotUsr != "admin" {
			t.Errorf("buildClientInfoPDU(auth) user = %q, want %q", gotUsr, "admin")
		}
		if gotPwd := decodeUTF16LE(ciAuth[22+cbDom+2+cbUsr+2 : 22+cbDom+2+cbUsr+2+cbPwd]); gotPwd != "password" {
			t.Errorf("buildClientInfoPDU(auth) password = %q, want %q", gotPwd, "password")
		}
		pwdEnd := 22 + cbDom + 2 + cbUsr + 2 + cbPwd
		if len(ciAuth) < pwdEnd+6 || !bytes.Equal(ciAuth[pwdEnd:pwdEnd+6], make([]byte, 6)) {
			t.Fatalf("buildClientInfoPDU(auth) null terminators (pwd/altShell/workDir) = %x, want 6 zero bytes", ciAuth[pwdEnd:min(pwdEnd+6, len(ciAuth))])
		}
		extOff := pwdEnd + 6
		if gotAF := binary.LittleEndian.Uint16(ciAuth[extOff : extOff+2]); gotAF != 0x0002 {
			t.Errorf("buildClientInfoPDU(auth) clientAddressFamily = 0x%04x, want 0x0002 (AF_INET)", gotAF)
		}
		wantClientAddr := encodeUTF16LE("127.0.0.1\x00")
		cbClientAddr := int(binary.LittleEndian.Uint16(ciAuth[extOff+2 : extOff+4]))
		if cbClientAddr != len(wantClientAddr) || len(ciAuth) < extOff+4+cbClientAddr+4 {
			t.Fatalf("buildClientInfoPDU(auth) cbClientAddress = %d (total=%d), want %d", cbClientAddr, len(ciAuth), len(wantClientAddr))
		}
		if !bytes.Equal(ciAuth[extOff+4:extOff+4+cbClientAddr], wantClientAddr) {
			t.Errorf("buildClientInfoPDU(auth) clientAddress = %x, want %x", ciAuth[extOff+4:extOff+4+cbClientAddr], wantClientAddr)
		}
		dirOff := extOff + 4 + cbClientAddr
		cbClientDir := int(binary.LittleEndian.Uint16(ciAuth[dirOff : dirOff+2]))
		if cbClientDir != 2 || !bytes.Equal(ciAuth[dirOff+2:dirOff+4], []byte{0, 0}) {
			t.Fatalf("buildClientInfoPDU(auth) clientDir = (len=%d, %x), want (2, 0000)", cbClientDir, ciAuth[dirOff+2:dirOff+4])
		}
		ciTail := ciAuth[dirOff+4:]
		if len(ciTail) != 180 || !bytes.Equal(ciTail, make([]byte, 180)) {
			t.Errorf("buildClientInfoPDU(auth) extended trailer len = %d (allZero=%v), want 180 zero bytes (172B TZ + sessionId + perfFlags)", len(ciTail), bytes.Equal(ciTail, make([]byte, len(ciTail))))
		}

		ciEmpty, err := buildClientInfoPDU("", "", "")
		if err != nil {
			t.Fatalf("buildClientInfoPDU(\"\", \"\", \"\") error = %v, want nil", err)
		}
		if gotEmptyFlags := binary.LittleEndian.Uint32(ciEmpty[8:12]); gotEmptyFlags != wantBaseFlags {
			t.Errorf("buildClientInfoPDU(empty) flags = 0x%08x, want 0x%08x (infoAutoLogon clear)", gotEmptyFlags, wantBaseFlags)
		}
		if binary.LittleEndian.Uint16(ciEmpty[12:14]) != 0 || binary.LittleEndian.Uint16(ciEmpty[14:16]) != 0 || binary.LittleEndian.Uint16(ciEmpty[16:18]) != 0 {
			t.Errorf("buildClientInfoPDU(empty) credential lengths = (%d, %d, %d), want (0, 0, 0)",
				binary.LittleEndian.Uint16(ciEmpty[12:14]), binary.LittleEndian.Uint16(ciEmpty[14:16]), binary.LittleEndian.Uint16(ciEmpty[16:18]))
		}
		ciUserOnly, _ := buildClientInfoPDU("admin", "", "")
		ciPassOnly, _ := buildClientInfoPDU("", "password", "")
		if binary.LittleEndian.Uint32(ciUserOnly[8:12])&infoAutoLogon == 0 || binary.LittleEndian.Uint32(ciPassOnly[8:12])&infoAutoLogon == 0 {
			t.Errorf("buildClientInfoPDU(userOnly/passOnly) missing infoAutoLogon flag")
		}

		// Structural checks on buildConfirmActivePDU (replacing SHA-256 hash).
		ca := buildConfirmActivePDU(1004, 0x103ec)
		if gotTotal := int(binary.LittleEndian.Uint16(ca[0:2])); gotTotal != len(ca) {
			t.Fatalf("buildConfirmActivePDU(1004, 0x103ec) totalLength = %d, want %d", gotTotal, len(ca))
		}
		if gotType := binary.LittleEndian.Uint16(ca[2:4]) & 0x000f; gotType != pduTypeConfirmActive {
			t.Errorf("buildConfirmActivePDU(1004, 0x103ec) pduType = 0x%x, want 0x%x", gotType, pduTypeConfirmActive)
		}
		if gotUID := binary.LittleEndian.Uint16(ca[4:6]); gotUID != 1004 {
			t.Errorf("buildConfirmActivePDU(1004, 0x103ec) userID = %d, want 1004", gotUID)
		}
		if gotShare := binary.LittleEndian.Uint32(ca[6:10]); gotShare != 0x103ec {
			t.Errorf("buildConfirmActivePDU(1004, 0x103ec) shareID = 0x%x, want 0x103ec", gotShare)
		}
		srcLen := int(binary.LittleEndian.Uint16(ca[12:14]))
		capsLen := int(binary.LittleEndian.Uint16(ca[14:16]))
		if string(ca[16:16+srcLen]) != "MSTSC\x00" {
			t.Errorf("buildConfirmActivePDU(1004, 0x103ec) sourceDescriptor = %q, want %q", ca[16:16+srcLen], "MSTSC\x00")
		}
		caps := ca[16+srcLen:]
		if len(caps) != capsLen || capsLen != 56 || binary.LittleEndian.Uint16(caps[0:2]) != 2 ||
			binary.LittleEndian.Uint16(caps[4:6]) != 0x0001 || binary.LittleEndian.Uint16(caps[6:8]) != 24 ||
			binary.LittleEndian.Uint16(caps[28:30]) != 0x0002 {
			t.Fatalf("buildConfirmActivePDU(1004, 0x103ec) capabilities header mismatch: len=%d capsLen=%d", len(caps), capsLen)
		}
		capBmp := caps[28:56]
		wantBmpU16 := []uint16{0x0002, 28, 16, 1, 1, 1, 800, 600, 0, 1, 1, 0, 1, 0}
		for i, wantField := range wantBmpU16 {
			if gotField := binary.LittleEndian.Uint16(capBmp[i*2 : i*2+2]); gotField != wantField {
				t.Errorf("buildConfirmActivePDU(1004, 0x103ec) capBitmap[%d] = 0x%04x, want 0x%04x", i, gotField, wantField)
			}
		}

		var shareBuf bytes.Buffer
		if err := sendShareDataPDU(&shareBuf, 1004, 1007, 0x103ec, pduType2Synchronize, []byte{0x01, 0x00, 0xea, 0x03}); err != nil {
			t.Fatalf("sendShareDataPDU() error = %v, want nil", err)
		}
		wantShare := []byte{
			0x03, 0x00, 0x00, 0x24, 0x02, 0xf0, 0x80,
			0x64, 0x00, 0x03, 0x03, 0xef, 0x70, 0x16,
			0x16, 0x00, 0x17, 0x00, 0xec, 0x03, 0xec, 0x03, 0x01, 0x00,
			0x00, 0x01, 0x08, 0x00, 0x1f, 0x00, 0x00, 0x00,
			0x01, 0x00, 0xea, 0x03,
		}
		if !bytes.Equal(shareBuf.Bytes(), wantShare) {
			t.Errorf("sendShareDataPDU() = %x, want %x", shareBuf.Bytes(), wantShare)
		}
	})
}

func TestIsLogonSaveSessionInfo(t *testing.T) {
	makeSSI := func(length int, infoType, fieldsPresent uint32) []byte {
		b := make([]byte, length)
		if length >= 22 {
			binary.LittleEndian.PutUint32(b[18:22], infoType)
		}
		if length >= 28 {
			binary.LittleEndian.PutUint32(b[24:28], fieldsPresent)
		}
		return b
	}
	tests := []struct {
		name string
		pdu  []byte
		want bool
	}{
		{name: "truncated_under_22_bytes", pdu: make([]byte, 21), want: false},
		{name: "logon_v1", pdu: makeSSI(22, infoTypeLogon, 0), want: true},
		{name: "logon_long", pdu: makeSSI(22, infoTypeLogonLong, 0), want: true},
		{name: "logon_plain_notify", pdu: makeSSI(22, infoTypeLogonPlainNotify, 0), want: true},
		{name: "extended_truncated_under_28_bytes", pdu: makeSSI(27, infoTypeLogonExtendedInf, 0x01), want: false},
		{name: "extended_autoreconnect_cookie_only", pdu: makeSSI(28, infoTypeLogonExtendedInf, 0x01), want: true},
		{name: "extended_logon_errors_notification", pdu: makeSSI(28, infoTypeLogonExtendedInf, 0x02), want: false},
		{name: "extended_both_cookie_and_errors_set", pdu: makeSSI(28, infoTypeLogonExtendedInf, 0x03), want: false},
		{name: "extended_zero_fields_present", pdu: makeSSI(28, infoTypeLogonExtendedInf, 0x00), want: false},
		{name: "unknown_info_type_4", pdu: makeSSI(28, 4, 0x01), want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isLogonSaveSessionInfo(tc.pdu); got != tc.want {
				t.Errorf("isLogonSaveSessionInfo(%x) = %v, want %v", tc.pdu, got, tc.want)
			}
		})
	}
}

func TestParseMCSIOChannel(t *testing.T) {
	scNet1007 := []byte{0x03, 0x0c, 0x08, 0x00, 0xef, 0x03, 0x00, 0x00}
	paddingBlock := make([]byte, 136)
	binary.LittleEndian.PutUint16(paddingBlock[0:2], 0x0c01)
	binary.LittleEndian.PutUint16(paddingBlock[2:4], 136)
	twoBytePER := buildTestMCSConnectResponse(nil, append(paddingBlock, scNet1007...))

	tests := []struct {
		name string
		cr   []byte
		want uint16
	}{
		{
			name: "missing_mcdn_defaults_to_1003",
			cr:   []byte{0x02, 0xf0, 0x80, 0x7f, 0x66, 0x08, 0x03, 0x0c, 0x08, 0x00, 0xef, 0x03, 0x00, 0x00},
			want: 1003,
		},
		{
			name: "ber_decoy_before_mcdn_ignored",
			cr:   buildTestMCSConnectResponse([]byte{0x03, 0x0c, 0x08, 0x00, 0x99, 0x99, 0x00, 0x00}, scNet1007),
			want: 1007,
		},
		{
			name: "two_byte_per_user_data_length",
			cr:   twoBytePER,
			want: 1007,
		},
		{
			name: "zero_block_length_aborts_walk",
			cr:   buildTestMCSConnectResponse(nil, append([]byte{0x01, 0x0c, 0x00, 0x00}, scNet1007...)),
			want: 1003,
		},
		{
			name: "short_sc_net_block_defaults_to_1003",
			cr:   buildTestMCSConnectResponse(nil, []byte{0x03, 0x0c, 0x06, 0x00, 0xef, 0x03}),
			want: 1003,
		},
		{
			name: "truncated_per_length_defaults_to_1003",
			cr:   []byte{'M', 'c', 'D', 'n', 0x80},
			want: 1003,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseMCSIOChannel(tc.cr); got != tc.want {
				t.Errorf("parseMCSIOChannel(%x) = %d, want %d", tc.cr, got, tc.want)
			}
		})
	}
}

func TestDERReadTLV_InvalidLengths(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		off  int
	}{
		{name: "negative_offset", data: []byte{0x04, 0x00}, off: -1},
		{name: "truncated_header", data: []byte{0x04}, off: 0},
		{name: "indefinite_length_0x80", data: []byte{0x04, 0x80}, off: 0},
		{name: "over_four_octets_0x85", data: []byte{0x04, 0x85, 0, 0, 0, 0, 1}, off: 0},
		{name: "truncated_multibyte_length", data: []byte{0x04, 0x82, 0x01}, off: 0},
		{name: "four_byte_high_bit_overflow", data: []byte{0x04, 0x84, 0x80, 0x00, 0x00, 0x00}, off: 0},
		{name: "value_exceeds_buffer", data: []byte{0x04, 0x04, 0xaa, 0xbb}, off: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, err := derReadTLV(tc.data, tc.off); err == nil {
				t.Errorf("derReadTLV(%x, %d) error = nil, want non-nil error", tc.data, tc.off)
			}
		})
	}
}

func TestWireBoundsChecks(t *testing.T) {
	if got, err := encodePERLength(-1); err == nil {
		t.Errorf("encodePERLength(-1) = (%x, nil), want error", got)
	}
	if got, err := encodePERLength(0x4000); err == nil {
		t.Errorf("encodePERLength(0x4000) = (%x, nil), want error", got)
	}

	var buf bytes.Buffer
	if err := writeTPKT(&buf, make([]byte, 65530)); !errors.Is(err, ErrNotRDPService) {
		t.Errorf("writeTPKT(len=65530) error = %v, want %v", err, ErrNotRDPService)
	}
	if err := sendShareDataPDU(&buf, 1004, 1003, 1, pduType2Synchronize, make([]byte, 65520)); err == nil {
		t.Errorf("sendShareDataPDU(len=65520) error = nil, want non-nil error")
	}
	longStr := strings.Repeat("a", 32768)
	if _, err := buildClientInfoPDU(longStr, "p", ""); !errors.Is(err, ErrInvalidCredential) {
		t.Errorf("buildClientInfoPDU(len(user)=32768) error = %v, want %v", err, ErrInvalidCredential)
	}
	if _, err := buildClientInfoPDU("u", longStr, ""); !errors.Is(err, ErrInvalidCredential) {
		t.Errorf("buildClientInfoPDU(len(pass)=32768) error = %v, want %v", err, ErrInvalidCredential)
	}
	if _, err := buildClientInfoPDU("u", "p", longStr); !errors.Is(err, ErrInvalidCredential) {
		t.Errorf("buildClientInfoPDU(len(domain)=32768) error = %v, want %v", err, ErrInvalidCredential)
	}
	if pduMax, err := buildClientInfoPDU(strings.Repeat("a", 8071), "", ""); err != nil || len(pduMax) != 16382 {
		t.Errorf("buildClientInfoPDU(len(user)=8071) = (len=%d, %v), want (len=16382, nil)", len(pduMax), err)
	}
	if _, err := buildClientInfoPDU(strings.Repeat("a", 8072), "", ""); !errors.Is(err, ErrInvalidCredential) {
		t.Errorf("buildClientInfoPDU(len(user)=8072, pdu=16384B) error = %v, want %v", err, ErrInvalidCredential)
	}
	if _, err := buildClientInfoPDU(strings.Repeat("a", 8200), "", ""); !errors.Is(err, ErrInvalidCredential) {
		t.Errorf("buildClientInfoPDU(len(user)=8200) error = %v, want %v", err, ErrInvalidCredential)
	}
	if _, err := buildClientInfoPDU(strings.Repeat("a", 4100), strings.Repeat("b", 4100), ""); !errors.Is(err, ErrInvalidCredential) {
		t.Errorf("buildClientInfoPDU(combined > 16383B) error = %v, want %v", err, ErrInvalidCredential)
	}

	// Build a valid 65,500-byte TargetInfo challenge whose appended client AV pairs +
	// NTLMv2 framing push ntResponse past 65,535 bytes (C18).
	neg := buildNTLMNegotiate()
	bigAVVal := make([]byte, 65490)
	var bigTI []byte
	bigTI = append(bigTI, 0x01, 0x00, byte(len(bigAVVal)), byte(len(bigAVVal)>>8))
	bigTI = append(bigTI, bigAVVal...)
	bigTI = append(bigTI, 0, 0, 0, 0)
	bigChal := make([]byte, 56+len(bigTI))
	copy(bigChal[0:8], ntlmSignature)
	binary.LittleEndian.PutUint32(bigChal[8:12], 2)
	binary.LittleEndian.PutUint16(bigChal[40:42], uint16(len(bigTI)))
	binary.LittleEndian.PutUint32(bigChal[44:48], 56)
	copy(bigChal[56:], bigTI)
	if _, _, err := buildNTLMAuthenticate(neg, bigChal, "admin", "pass", "", "host.local", nil); !errors.Is(err, ErrInvalidCredential) || !strings.Contains(err.Error(), "ntResponse") {
		t.Errorf("buildNTLMAuthenticate(ntResponse > 65535) error = %v, want %v mentioning \"ntResponse\"", err, ErrInvalidCredential)
	}

	validChal := make([]byte, 56)
	copy(validChal[0:8], ntlmSignature)
	binary.LittleEndian.PutUint32(validChal[8:12], 2)
	if _, _, err := buildNTLMAuthenticate(neg, validChal, longStr, "pass", "", "host.local", nil); !errors.Is(err, ErrInvalidCredential) || !strings.Contains(err.Error(), "username") {
		t.Errorf("buildNTLMAuthenticate(len(user)=32768) error = %v, want %v mentioning \"username\"", err, ErrInvalidCredential)
	}
	if _, _, err := buildNTLMAuthenticate(neg, validChal, "admin", "pass", longStr, "host.local", nil); !errors.Is(err, ErrInvalidCredential) || !strings.Contains(err.Error(), "domain") {
		t.Errorf("buildNTLMAuthenticate(len(domain)=32768) error = %v, want %v mentioning \"domain\"", err, ErrInvalidCredential)
	}
	longHost := strings.Repeat("h", 32765)
	if _, _, err := buildNTLMAuthenticate(neg, validChal, "admin", "pass", "", longHost, nil); !errors.Is(err, ErrInvalidCredential) || !strings.Contains(err.Error(), "0x0009") {
		t.Errorf("buildNTLMAuthenticate(len(targetHost)=32765) error = %v, want %v mentioning \"0x0009\"", err, ErrInvalidCredential)
	}

	c := fastClient()
	credSSPAddr := startFakeCredSSPServer(t, fakeCredSSPOpts{version: 6, validCreds: map[string]string{"admin": "password"}})
	if err := c.Authenticate(t.Context(), credSSPAddr, AuthModeCredSSP, longStr, "pass"); !errors.Is(err, ErrInvalidCredential) || errors.Is(err, ErrAuthUnsupported) {
		t.Errorf("Client.Authenticate(AuthModeCredSSP, oversized user) = %v, want %v (not ErrAuthUnsupported)", err, ErrInvalidCredential)
	}
	tlsAddr := startFakeNonNLATLSServer(t, fakeTLSInlineAuth, map[string]string{"admin": "password"})
	if err := c.Authenticate(t.Context(), tlsAddr, AuthModeTLSInline, strings.Repeat("a", 8200), "pass"); !errors.Is(err, ErrInvalidCredential) || errors.Is(err, ErrAuthUnsupported) || errors.Is(err, ErrNotRDPService) {
		t.Errorf("Client.Authenticate(AuthModeTLSInline, >16383B PDU) = %v, want %v (not ErrAuthUnsupported/ErrNotRDPService)", err, ErrInvalidCredential)
	}
	if err := c.Authenticate(t.Context(), tlsAddr, AuthModeTLSInline, longStr, "pass"); !errors.Is(err, ErrInvalidCredential) || errors.Is(err, ErrAuthUnsupported) {
		t.Errorf("Client.Authenticate(AuthModeTLSInline, >65535B user) = %v, want %v (not ErrAuthUnsupported)", err, ErrInvalidCredential)
	}
}

func TestCredSSPProbeAndAuthenticate(t *testing.T) {
	tests := []struct {
		name     string
		opts     fakeCredSSPOpts
		user     string
		pass     string
		wantMode AuthMode
		wantErr  error
	}{
		{
			name:     "when_credssp_v6_weak_password_valid_returns_nil",
			opts:     fakeCredSSPOpts{version: 6, validCreds: map[string]string{"admin": "password"}},
			user:     "admin",
			pass:     "password",
			wantMode: AuthModeCredSSP,
		},
		{
			name:     "when_credssp_v6_empty_password_valid_returns_nil",
			opts:     fakeCredSSPOpts{version: 6, validCreds: map[string]string{"admin": ""}},
			user:     "admin",
			pass:     "",
			wantMode: AuthModeCredSSP,
		},
		{
			name:     "when_credssp_step2_and_step4_serialize_zero_error_code_succeeds",
			opts:     fakeCredSSPOpts{version: 6, step2ZeroErrorCode: true, step4ZeroErrorCode: true, validCreds: map[string]string{"admin": "password"}},
			user:     "admin",
			pass:     "password",
			wantMode: AuthModeCredSSP,
		},
		{
			name:     "when_credssp_local_dot_domain_shorthand_and_epa_cbt_returns_nil",
			opts:     fakeCredSSPOpts{version: 6, requireEPA: true, validCreds: map[string]string{"admin": "password"}},
			user:     ".\\admin",
			pass:     "password",
			wantMode: AuthModeCredSSP,
		},
		{
			name:     "when_credssp_requires_spnego_and_epa_falls_back_and_returns_nil",
			opts:     fakeCredSSPOpts{version: 6, requireSPNEGO: true, requireEPA: true, errorCodes: map[string]uint32{"canary-user": ntStatusAccountLockedOut}, validCreds: map[string]string{"admin": "password"}},
			user:     "admin",
			pass:     "password",
			wantMode: AuthModeCredSSPSPNEGO,
		},
		{
			name:     "when_credssp_step2_returns_negotiate_error_on_raw_ntlm_falls_back_to_spnego",
			opts:     fakeCredSSPOpts{version: 6, requireSPNEGO: true, challengeErrorCode: 0x80090308, validCreds: map[string]string{"admin": "password"}},
			user:     "admin",
			pass:     "password",
			wantMode: AuthModeCredSSPSPNEGO,
		},
		{
			name:     "when_credssp_spnego_fallback_canary_succeeds_returns_spnego_mode",
			opts:     fakeCredSSPOpts{version: 6, requireSPNEGO: true, validCreds: map[string]string{"canary-user": "canary-invalid-pass", "admin": "password"}},
			user:     "admin",
			pass:     "password",
			wantMode: AuthModeCredSSPSPNEGO,
		},
		{
			name:     "when_credssp_spnego_fallback_canary_rejected_returns_spnego_mode",
			opts:     fakeCredSSPOpts{version: 6, requireSPNEGO: true, validCreds: map[string]string{"admin": "password"}},
			user:     "admin",
			pass:     "password",
			wantMode: AuthModeCredSSPSPNEGO,
		},
		{
			name:     "when_credssp_wraps_only_challenge_in_spnego_and_canary_valid_returns_nil",
			opts:     fakeCredSSPOpts{version: 6, spnegoChallengeOnly: true, noRequestTarget: true, validCreds: map[string]string{"canary-user": "canary-invalid-pass", "admin": "password"}},
			user:     "admin",
			pass:     "password",
			wantMode: AuthModeCredSSP,
		},
		{
			name:     "when_credssp_v3_legacy_valid_keeps_v6_tsrequest_header_and_returns_nil",
			opts:     fakeCredSSPOpts{version: 2, omitServerVersion: true, omitChallengeTimestamp: true, validCreds: map[string]string{"Administrator": "Password1"}},
			user:     "CORP\\Administrator",
			pass:     "Password1",
			wantMode: AuthModeCredSSP,
		},
		{
			name:     "when_credssp_v4_boundary_valid_keeps_v6_tsrequest_header_and_returns_nil",
			opts:     fakeCredSSPOpts{version: 4, validCreds: map[string]string{"admin": "password"}},
			user:     "admin",
			pass:     "password",
			wantMode: AuthModeCredSSP,
		},
		{
			name:     "when_credssp_v5_exact_boundary_valid_returns_nil",
			opts:     fakeCredSSPOpts{version: 5, validCreds: map[string]string{"admin": "password"}},
			user:     "admin",
			pass:     "password",
			wantMode: AuthModeCredSSP,
		},
		{
			name:     "when_credssp_hybrid_ex_without_key_exch_valid_returns_nil",
			opts:     fakeCredSSPOpts{version: 6, protocol: protocolHybridEx, noKeyExch: true, truncateChallengeTI: true, validCreds: map[string]string{"admin": "password"}},
			user:     "admin",
			pass:     "password",
			wantMode: AuthModeCredSSP,
		},
		{
			name:     "when_credssp_password_wrong_error_code_returns_err_auth_failed",
			opts:     fakeCredSSPOpts{version: 6, validCreds: map[string]string{"admin": "secret"}},
			user:     "admin",
			pass:     "wrong",
			wantMode: AuthModeCredSSP,
			wantErr:  ErrAuthFailed,
		},
		{
			name:     "when_credssp_password_wrong_tls_drop_returns_err_auth_failed",
			opts:     fakeCredSSPOpts{version: 6, dropOnFail: true, validCreds: map[string]string{"admin": "secret"}},
			user:     "admin",
			pass:     "wrong",
			wantMode: AuthModeCredSSP,
			wantErr:  ErrAuthFailed,
		},
		{
			name:     "when_credssp_account_locked_returns_err_account_unavailable",
			opts:     fakeCredSSPOpts{version: 6, errorCodes: map[string]uint32{"canary-user": ntStatusAccountLockedOut, "locked": ntStatusAccountLockedOut}},
			user:     "locked",
			pass:     "password",
			wantMode: AuthModeCredSSP,
			wantErr:  ErrAccountUnavailable,
		},
		{
			name:     "when_credssp_account_disabled_returns_err_account_unavailable",
			opts:     fakeCredSSPOpts{version: 6, errorCodes: map[string]uint32{"guest": ntStatusAccountDisabled}},
			user:     "guest",
			pass:     "",
			wantMode: AuthModeCredSSP,
			wantErr:  ErrAccountUnavailable,
		},
		{
			name:     "when_credssp_pubkey_binding_tampered_returns_err_auth_failed",
			opts:     fakeCredSSPOpts{version: 6, tamperPubKey: true, validCreds: map[string]string{"admin": "password"}},
			user:     "admin",
			pass:     "password",
			wantMode: AuthModeCredSSP,
			wantErr:  ErrAuthFailed,
		},
		{
			name:     "when_credssp_mac_tampered_returns_err_auth_failed",
			opts:     fakeCredSSPOpts{version: 6, tamperMAC: true, validCreds: map[string]string{"admin": "password"}},
			user:     "admin",
			pass:     "password",
			wantMode: AuthModeCredSSP,
			wantErr:  ErrAuthFailed,
		},
		{
			name:     "when_credssp_step4_pubkey_auth_under_16_bytes_returns_err_auth_failed",
			opts:     fakeCredSSPOpts{version: 6, shortPubKeyAuth: true, validCreds: map[string]string{"admin": "password"}},
			user:     "admin",
			pass:     "password",
			wantMode: AuthModeCredSSP,
			wantErr:  ErrAuthFailed,
		},
	}

	c := fastClient()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr := startFakeCredSSPServer(t, tc.opts)
			probe, err := c.Probe(t.Context(), addr, "canary-user", "canary-invalid-pass")
			if err != nil {
				t.Fatalf("Client.Probe(%q) error = %v, want nil", addr, err)
			}
			if probe.Mode != tc.wantMode {
				t.Fatalf("Client.Probe(%q).Mode = %v, want %v", addr, probe.Mode, tc.wantMode)
			}

			err = c.Authenticate(t.Context(), addr, probe.Mode, tc.user, tc.pass)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("Client.Authenticate(%q, %q, %q) error = %v, want %v", addr, tc.user, tc.pass, err, tc.wantErr)
			}
		})
	}
}

func TestCredSSP_SPNEGOFallbackFreshTimeoutAfterRawNTLMStall(t *testing.T) {
	addr := startFakeCredSSPServer(t, fakeCredSSPOpts{
		version:       6,
		requireSPNEGO: true,
		stallRawNTLM:  true,
		validCreds:    map[string]string{"admin": "password"},
	})
	shortClient := &Client{timeout: 200 * time.Millisecond}
	probe, err := shortClient.Probe(t.Context(), addr, "canary-user", "canary-invalid-pass")
	if err != nil {
		t.Fatalf("Client.Probe(%q) after raw-NTLM stall error = %v, want nil", addr, err)
	}
	if probe.Mode != AuthModeCredSSPSPNEGO {
		t.Errorf("Client.Probe(%q).Mode = %v, want %v", addr, probe.Mode, AuthModeCredSSPSPNEGO)
	}
}

func TestNonNLATLSProbeAndAuthenticate(t *testing.T) {
	c := fastClient()

	t.Run("when_tls_inline_auth_accepts_weak_and_rejects_wrong_password", func(t *testing.T) {
		addr := startFakeNonNLATLSServer(t, fakeTLSInlineAuth, map[string]string{"admin": "password"})
		probe, err := c.Probe(t.Context(), addr, "canary-user", "canary-invalid-pass")
		if err != nil {
			t.Fatalf("Client.Probe(%q) error = %v, want nil", addr, err)
		}
		if probe.Mode != AuthModeTLSInline {
			t.Fatalf("Client.Probe(%q).Mode = %v, want %v", addr, probe.Mode, AuthModeTLSInline)
		}
		if err := c.Authenticate(t.Context(), addr, probe.Mode, "admin", "wrong"); !errors.Is(err, ErrAuthFailed) {
			t.Errorf("Client.Authenticate(%q, \"admin\", \"wrong\") = %v, want %v", addr, err, ErrAuthFailed)
		}
		if err := c.Authenticate(t.Context(), addr, probe.Mode, "admin", "password"); err != nil {
			t.Errorf("Client.Authenticate(%q, \"admin\", \"password\") = %v, want nil", addr, err)
		}
	})

	t.Run("when_tls_noauth_emits_save_session_info_returns_auth_mode_no_auth", func(t *testing.T) {
		addr := startFakeNonNLATLSServer(t, fakeTLSNoAuthSaveSessionInfo, nil)
		probe, err := c.Probe(t.Context(), addr, "canary-user", "canary-invalid-pass")
		if err != nil {
			t.Fatalf("Client.Probe(%q) error = %v, want nil", addr, err)
		}
		if probe.Mode != AuthModeNoAuth {
			t.Fatalf("Client.Probe(%q).Mode = %v, want %v", addr, probe.Mode, AuthModeNoAuth)
		}
		if err := c.Authenticate(t.Context(), addr, probe.Mode, "", ""); err != nil {
			t.Errorf("Client.Authenticate(%q, AuthModeNoAuth, \"\", \"\") = %v, want nil", addr, err)
		}
		if err := c.Authenticate(t.Context(), addr, AuthModeTLSInline, "admin", "password"); err != nil {
			t.Errorf("Client.Authenticate(%q, AuthModeTLSInline, \"admin\", \"password\") = %v, want nil", addr, err)
		}
	})

	t.Run("when_tls_login_screen_greeter_returns_err_auth_unsupported", func(t *testing.T) {
		addr := startFakeNonNLATLSServer(t, fakeTLSLoginScreenGreeter, nil)
		_, err := c.Probe(t.Context(), addr, "canary-user", "canary-invalid-pass")
		if !errors.Is(err, ErrAuthUnsupported) {
			t.Errorf("Client.Probe(%q) error = %v, want %v", addr, err, ErrAuthUnsupported)
		}
	})

	t.Run("when_xrdp_license_request_greeter_returns_err_auth_unsupported", func(t *testing.T) {
		addr := startFakeNonNLATLSServer(t, fakeTLSXrdpLicenseRequest, nil)
		_, err := c.Probe(t.Context(), addr, "canary-user", "canary-invalid-pass")
		if !errors.Is(err, ErrAuthUnsupported) {
			t.Errorf("Client.Probe(%q) error = %v, want %v", addr, err, ErrAuthUnsupported)
		}
		if err := c.Authenticate(t.Context(), addr, AuthModeTLSInline, "admin", "password"); !errors.Is(err, ErrAuthUnsupported) {
			t.Errorf("Client.Authenticate(%q, AuthModeTLSInline) = %v, want %v", addr, err, ErrAuthUnsupported)
		}
	})

	t.Run("when_fastpath_followed_by_save_session_info_returns_auth_mode_no_auth", func(t *testing.T) {
		addr := startFakeNonNLATLSServer(t, fakeTLSFastPathThenSaveSessionInfo, nil)
		probe, err := c.Probe(t.Context(), addr, "canary-user", "canary-invalid-pass")
		if err != nil {
			t.Fatalf("Client.Probe(%q) error = %v, want nil", addr, err)
		}
		if probe.Mode != AuthModeNoAuth {
			t.Fatalf("Client.Probe(%q).Mode = %v, want %v", addr, probe.Mode, AuthModeNoAuth)
		}
	})

	t.Run("when_fastpath_followed_by_set_error_info_rejects_wrong_password", func(t *testing.T) {
		addr := startFakeNonNLATLSServer(t, fakeTLSFastPathThenLogonError, map[string]string{"admin": "password"})
		probe, err := c.Probe(t.Context(), addr, "canary-user", "canary-invalid-pass")
		if err != nil {
			t.Fatalf("Client.Probe(%q) error = %v, want nil", addr, err)
		}
		if probe.Mode != AuthModeTLSInline {
			t.Fatalf("Client.Probe(%q).Mode = %v, want %v", addr, probe.Mode, AuthModeTLSInline)
		}
		if err := c.Authenticate(t.Context(), addr, probe.Mode, "admin", "wrong"); !errors.Is(err, ErrAuthFailed) {
			t.Errorf("Client.Authenticate(%q, \"admin\", \"wrong\") = %v, want %v", addr, err, ErrAuthFailed)
		}
		if err := c.Authenticate(t.Context(), addr, probe.Mode, "admin", "password"); err != nil {
			t.Errorf("Client.Authenticate(%q, \"admin\", \"password\") = %v, want nil", addr, err)
		}
	})
}

func TestProbe_NonRDPAndFailureCases(t *testing.T) {
	c := fastClient()

	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() failed: %v", err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	t.Run("port_closed", func(t *testing.T) {
		if _, err := c.Probe(t.Context(), closedAddr, "canary", "canary-pass"); !errors.Is(err, ErrNotRDPService) {
			t.Errorf("Client.Probe(%q) error = %v, want %v", closedAddr, err, ErrNotRDPService)
		}
	})

	t.Run("http_banner", func(t *testing.T) {
		addr := startFakeTCPServer(t, func(conn net.Conn) {
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		})
		if _, err := c.Probe(t.Context(), addr, "canary", "canary-pass"); !errors.Is(err, ErrNotRDPService) {
			t.Errorf("Client.Probe(%q) error = %v, want %v", addr, err, ErrNotRDPService)
		}
	})

	t.Run("x224_negotiation_failure", func(t *testing.T) {
		addr := startFakeTCPServer(t, func(conn net.Conn) {
			_, _ = readTPKT(conn)
			_ = sendX224Confirm(conn, rdpNegFailure, 0x00000002)
		})
		if _, err := c.Probe(t.Context(), addr, "canary", "canary-pass"); !errors.Is(err, ErrAuthUnsupported) {
			t.Errorf("Client.Probe(%q) error = %v, want %v", addr, err, ErrAuthUnsupported)
		}
	})

	t.Run("standard_rdp_protocol_only", func(t *testing.T) {
		addr := startFakeTCPServer(t, func(conn net.Conn) {
			_, _ = readTPKT(conn)
			_ = sendX224Confirm(conn, rdpNegRsp, protocolRDP)
		})
		if _, err := c.Probe(t.Context(), addr, "canary", "canary-pass"); !errors.Is(err, ErrAuthUnsupported) {
			t.Errorf("Client.Probe(%q) error = %v, want %v", addr, err, ErrAuthUnsupported)
		}
	})

	t.Run("legacy_short_x224_confirm_without_neg_data", func(t *testing.T) {
		addr := startFakeTCPServer(t, func(conn net.Conn) {
			_, _ = readTPKT(conn)
			_, _ = conn.Write([]byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0, 0, 0, 0, 0})
		})
		if _, err := c.Probe(t.Context(), addr, "canary", "canary-pass"); !errors.Is(err, ErrAuthUnsupported) {
			t.Errorf("Client.Probe(%q) error = %v, want %v", addr, err, ErrAuthUnsupported)
		}
	})

	t.Run("tls_handshake_fails_after_x224_confirm", func(t *testing.T) {
		addr := startFakeTCPServer(t, func(conn net.Conn) {
			_, _ = readTPKT(conn)
			_ = sendX224Confirm(conn, rdpNegRsp, protocolHybrid)
			_, _ = conn.Write([]byte("PLAIN-NOT-TLS\r\n"))
		})
		if _, err := c.Probe(t.Context(), addr, "canary", "canary-pass"); !errors.Is(err, ErrNotRDPService) {
			t.Errorf("Client.Probe(%q) error = %v, want %v", addr, err, ErrNotRDPService)
		}
	})

	t.Run("tls_handshake_timeout_wraps_err_not_rdp_service", func(t *testing.T) {
		subCtx := t.Context()
		addr := startFakeTCPServer(t, func(conn net.Conn) {
			_, _ = readTPKT(conn)
			_ = sendX224Confirm(conn, rdpNegRsp, protocolHybrid)
			<-subCtx.Done()
		})
		shortClient := &Client{timeout: 150 * time.Millisecond}
		_, err := shortClient.Probe(subCtx, addr, "canary", "canary-pass")
		if !errors.Is(err, ErrNotRDPService) {
			t.Errorf("Client.Probe(%q, tlsHandshakeTimeout) error = %v, want %v", addr, err, ErrNotRDPService)
		}
	})

	t.Run("credssp_empty_challenge", func(t *testing.T) {
		addr := startFakeCredSSPServer(t, fakeCredSSPOpts{emptyChallenge: true})
		if _, err := c.Probe(t.Context(), addr, "canary", "canary-pass"); !errors.Is(err, ErrAuthUnsupported) {
			t.Errorf("Client.Probe(%q) error = %v, want %v", addr, err, ErrAuthUnsupported)
		}
	})

	t.Run("credssp_step2_negotiate_error_code_returns_err_auth_unsupported", func(t *testing.T) {
		addr := startFakeCredSSPServer(t, fakeCredSSPOpts{challengeErrorCode: ntStatusLogonFailure})
		if _, err := c.Probe(t.Context(), addr, "canary", "canary-pass"); !errors.Is(err, ErrAuthUnsupported) {
			t.Errorf("Client.Probe(%q, step2ErrorCode) error = %v, want %v", addr, err, ErrAuthUnsupported)
		}
	})

	t.Run("tcp_echo_server_reflects_x224_request", func(t *testing.T) {
		addr := startFakeTCPServer(t, func(conn net.Conn) {
			buf := make([]byte, 512)
			n, err := conn.Read(buf)
			if err == nil && n > 0 {
				_, _ = conn.Write(buf[:n])
			}
		})
		if _, err := c.Probe(t.Context(), addr, "canary", "canary-pass"); !errors.Is(err, ErrNotRDPService) {
			t.Errorf("Client.Probe(%q) error = %v, want %v", addr, err, ErrNotRDPService)
		}
	})

	t.Run("tls_echo_server_reflects_credssp_negotiate", func(t *testing.T) {
		tlsCfg, _ := selfSignedTLSConfig(t)
		addr := startFakeTCPServer(t, func(conn net.Conn) {
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = readTPKT(conn)
			_ = sendX224Confirm(conn, rdpNegRsp, protocolHybrid)
			tlsConn := tls.Server(conn, tlsCfg)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			if msg, err := readDERMessage(tlsConn); err == nil {
				_, _ = tlsConn.Write(msg)
			}
		})
		if _, err := c.Probe(t.Context(), addr, "canary", "canary-pass"); !errors.Is(err, ErrAuthUnsupported) {
			t.Errorf("Client.Probe(%q) error = %v, want %v", addr, err, ErrAuthUnsupported)
		}
	})
}

func TestContextCancellationAndOversizedDER(t *testing.T) {
	c := fastClient()

	t.Run("when_context_canceled_before_probe_returns_context_canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := c.Probe(ctx, "127.0.0.1:1", "u", "p")
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Client.Probe(canceledCtx) error = %v, want %v", err, context.Canceled)
		}
	})

	t.Run("when_context_canceled_before_authenticate_returns_context_canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		err := c.Authenticate(ctx, "127.0.0.1:1", AuthModeCredSSP, "u", "p")
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Client.Authenticate(canceledCtx) error = %v, want %v", err, context.Canceled)
		}
	})

	t.Run("when_der_message_exceeds_max_length_or_pubkey_auth_short", func(t *testing.T) {
		for _, badDER := range [][]byte{
			{0x30, 0x80},                   // indefinite length nBytes == 0
			{0x30, 0x85, 0, 0, 0, 0, 1},    // nBytes == 5 (> 4)
			{0x30, 0x00},                   // length == 0 (<= 0)
			{0x30, 0x83, 0x10, 0x00, 0x00}, // 1 MiB > maxDERMessageBytes
		} {
			if _, err := readDERMessage(bytes.NewReader(badDER)); !errors.Is(err, ErrNotRDPService) {
				t.Errorf("readDERMessage(%x) error = %v, want %v", badDER, err, ErrNotRDPService)
			}
		}

		// Unit test for verifyAndUnseal on sealed pubKeyAuth < 16 bytes (C29).
		keyCipher, err := rc4.NewCipher(make([]byte, 16))
		if err != nil {
			t.Fatalf("rc4.NewCipher() error = %v, want nil", err)
		}
		sess := &ntlmSession{serverSignKey: make([]byte, 16), serverSeal: keyCipher}
		if plain, ok := sess.verifyAndUnseal(make([]byte, 15)); ok || plain != nil {
			t.Errorf("ntlmSession.verifyAndUnseal(15B) = (%x, %v), want (nil, false)", plain, ok)
		}

		neg := buildNTLMNegotiate()
		depth8SPNEGO := wrapSPNEGONegTokenInit(neg)
		for range 4 {
			depth8SPNEGO = derTLV(0x30, depth8SPNEGO)
		}
		gotNeg, wrapped, ok := extractNTLMFromNegoToken(depth8SPNEGO)
		if !ok || !wrapped || !bytes.Equal(gotNeg, neg) {
			t.Errorf("extractNTLMFromNegoToken(depth8) = (%x, %v, %v), want (neg, true, true)", gotNeg, wrapped, ok)
		}
		if _, _, ok := extractNTLMFromNegoToken(derTLV(0x30, depth8SPNEGO)); ok {
			t.Errorf("extractNTLMFromNegoToken(depth9) ok = true, want false")
		}
		if _, _, ok := extractNTLMFromNegoToken(derTLV(0x04, []byte("KERBEROS"))); ok {
			t.Errorf("extractNTLMFromNegoToken(nonNTLM 0x04) ok = true, want false")
		}
		if _, _, ok := extractNTLMFromNegoToken(derTLV(0x30, append([]byte("NTLMSSP\x00"), 1, 2))); ok {
			t.Errorf("extractNTLMFromNegoToken(0x30 NTLMSSP) ok = true, want false")
		}
		if _, _, ok := extractNTLMFromNegoToken(derTLV(0xa0, derTLV(0x0a, derTLV(0x04, neg)))); ok {
			t.Errorf("extractNTLMFromNegoToken(primitive 0x0a) ok = true, want false")
		}

		// Verify Step 2 EOF and Step 3 write error wrap ErrNotRDPService (C12).
		tlsCfg, _ := selfSignedTLSConfig(t)
		pClient, pServer := net.Pipe()
		var pipeWG sync.WaitGroup
		pipeWG.Add(1)
		go func() {
			defer pipeWG.Done()
			sTLS := tls.Server(pServer, tlsCfg)
			if sTLS.Handshake() == nil {
				var reqBuf [128]byte
				_, _ = sTLS.Read(reqBuf[:])
			}
			_ = sTLS.Close()
		}()
		cTLS := tls.Client(pClient, &tls.Config{
			InsecureSkipVerify: true, // NOLINT
			MaxVersion:         tls.VersionTLS12,
		})
		if err := cTLS.Handshake(); err != nil {
			t.Fatalf("cTLS.Handshake() error = %v, want nil", err)
		}
		step2Err := authenticateCredSSP(cTLS, "127.0.0.1", "u", "p", "", false)
		_ = cTLS.Close()
		pipeWG.Wait()
		if !errors.Is(step2Err, ErrNotRDPService) || !errors.Is(step2Err, io.EOF) {
			t.Errorf("authenticateCredSSP(step2 EOF) = %v, want %v + %v", step2Err, ErrNotRDPService, io.EOF)
		}

		// Verify Step 3 write failure returns ErrNotRDPService rather than ErrAuthFailed (C12).
		pClient3, pServer3 := net.Pipe()
		pipeWG.Add(1)
		go func() {
			defer pipeWG.Done()
			defer pServer3.Close()
			sTLS := tls.Server(pServer3, tlsCfg)
			if sTLS.Handshake() != nil {
				return
			}
			if _, err := readDERMessage(sTLS); err != nil {
				return
			}
			chal := make([]byte, 56)
			copy(chal[0:8], ntlmSignature)
			binary.LittleEndian.PutUint32(chal[8:12], 2)
			binary.LittleEndian.PutUint32(chal[20:24], ntlmNegotiateUnicode|ntlmNegotiateNTLM|ntlmNegotiateExtendedSessionSecurity)
			_, _ = sTLS.Write(buildTSRequest(6, chal, nil, nil))
			_ = pServer3.Close()
		}()
		cTLS3 := tls.Client(pClient3, &tls.Config{
			InsecureSkipVerify: true, // NOLINT
			MaxVersion:         tls.VersionTLS12,
		})
		if err := cTLS3.Handshake(); err != nil {
			t.Fatalf("cTLS3.Handshake() error = %v, want nil", err)
		}
		step3Err := authenticateCredSSP(cTLS3, "127.0.0.1", "u", "p", "", false)
		_ = cTLS3.Close()
		pipeWG.Wait()
		if !errors.Is(step3Err, ErrNotRDPService) || errors.Is(step3Err, ErrAuthFailed) {
			t.Errorf("authenticateCredSSP(step3 write closed) = %v, want %v (not ErrAuthFailed)", step3Err, ErrNotRDPService)
		}

		if _, ok := extractMCSIndicationPayload([]byte{1, 2, 3}); ok {
			t.Errorf("extractMCSIndicationPayload([010203]) ok = true, want false")
		}
		if _, ok := extractMCSIndicationPayload([]byte{0x02, 0xf0, 0x80, 0x68, 0, 1, 0x03, 0xeb, 0x70, 0x80}); ok {
			t.Errorf("extractMCSIndicationPayload(truncated 2B PER) ok = true, want false")
		}
		if isDisconnectError(nil) || isDisconnectError(net.ErrClosed) || isDisconnectError(ErrNotRDPService) ||
			!isDisconnectError(io.EOF) || !isDisconnectError(io.ErrUnexpectedEOF) ||
			isDisconnectError(&net.DNSError{IsTimeout: true}) || !isDisconnectError(errors.New("reset")) {
			t.Errorf("isDisconnectError() classification mismatch on sentinel/timeout/EOF inputs")
		}
	})

	t.Run("when_authenticate_unknown_mode_or_step4_read_timeout_tested", func(t *testing.T) {
		credSSPAddr := startFakeCredSSPServer(t, fakeCredSSPOpts{})
		tlsAddr := startFakeNonNLATLSServer(t, fakeTLSInlineAuth, nil)
		if err := c.Authenticate(t.Context(), credSSPAddr, AuthModeUnknown, "admin", "password"); !errors.Is(err, ErrAuthUnsupported) {
			t.Errorf("Client.Authenticate(%q, AuthModeUnknown) = %v, want %v", credSSPAddr, err, ErrAuthUnsupported)
		}
		if err := c.Authenticate(t.Context(), tlsAddr, AuthModeCredSSP, "admin", "password"); !errors.Is(err, ErrAuthUnsupported) {
			t.Errorf("Client.Authenticate(%q, AuthModeCredSSP) = %v, want %v", tlsAddr, err, ErrAuthUnsupported)
		}
		if err := c.Authenticate(t.Context(), credSSPAddr, AuthModeTLSInline, "admin", "password"); !errors.Is(err, ErrAuthUnsupported) {
			t.Errorf("Client.Authenticate(%q, AuthModeTLSInline) = %v, want %v", credSSPAddr, err, ErrAuthUnsupported)
		}
		if err := c.Authenticate(t.Context(), credSSPAddr, AuthModeNoAuth, "", ""); !errors.Is(err, ErrAuthUnsupported) {
			t.Errorf("Client.Authenticate(%q, AuthModeNoAuth) = %v, want %v", credSSPAddr, err, ErrAuthUnsupported)
		}
		if err := c.Authenticate(t.Context(), tlsAddr, AuthModeNoAuth, "", ""); !errors.Is(err, ErrAuthFailed) {
			t.Errorf("Client.Authenticate(%q, AuthModeNoAuth) = %v, want %v", tlsAddr, err, ErrAuthFailed)
		}
		xrdpAddr := startFakeNonNLATLSServer(t, fakeTLSXrdpLicenseRequest, nil)
		if err := c.Authenticate(t.Context(), xrdpAddr, AuthModeTLSInline, "admin", "password"); !errors.Is(err, ErrAuthUnsupported) {
			t.Errorf("Client.Authenticate(%q, AuthModeTLSInline) = %v, want %v", xrdpAddr, err, ErrAuthUnsupported)
		}

		// C23: Exercise Step 4 read timeout deterministically after TLS handshake + Steps 1-3 complete.
		var reachedStep4 atomic.Bool
		stallClient := &Client{timeout: 500 * time.Millisecond}
		stallAddr := startFakeCredSSPServer(t, fakeCredSSPOpts{
			stallBeforeStep4: true,
			reachedStep4:     &reachedStep4,
		})
		if err := stallClient.Authenticate(t.Context(), stallAddr, AuthModeCredSSP, "admin", "pass"); !errors.Is(err, ErrNotRDPService) {
			t.Errorf("Client.Authenticate(%q, stallBeforeStep4) = %v, want %v", stallAddr, err, ErrNotRDPService)
		}
		if !reachedStep4.Load() {
			t.Errorf("Client.Authenticate(%q, stallBeforeStep4) did not reach post-TLS CredSSP Step 4 before timing out", stallAddr)
		}
	})
}

func TestReadDERMessage_EOF(t *testing.T) {
	_, err := readDERMessage(bytes.NewReader(nil))
	if !errors.Is(err, io.EOF) {
		t.Errorf("readDERMessage(empty) error = %v, want %v", err, io.EOF)
	}
}

func TestParseTSRequestAndRunTLSExchangeBranches(t *testing.T) {
	c := fastClient()

	t.Run("when_credssp_step2_or_step4_returns_non_sequence_der_returns_err_not_rdp_service", func(t *testing.T) {
		step2Addr := startFakeCredSSPServer(t, fakeCredSSPOpts{corruptStep2DER: true})
		if _, err := c.Probe(t.Context(), step2Addr, "canary", "pass"); !errors.Is(err, ErrNotRDPService) {
			t.Errorf("Client.Probe(%q, corruptStep2DER) error = %v, want %v", step2Addr, err, ErrNotRDPService)
		}
		step4Addr := startFakeCredSSPServer(t, fakeCredSSPOpts{corruptStep4DER: true})
		if _, err := c.Probe(t.Context(), step4Addr, "canary", "pass"); !errors.Is(err, ErrNotRDPService) {
			t.Errorf("Client.Probe(%q, corruptStep4DER) error = %v, want %v", step4Addr, err, ErrNotRDPService)
		}
	})

	t.Run("when_extract_spki_or_parse_ts_request_receives_malformed_der_returns_error", func(t *testing.T) {
		for _, badSPKI := range [][]byte{
			{0x04, 0x02, 0xaa, 0xbb},
			derTLV(0x30, []byte{0x30}),
			derTLV(0x30, append(derTLV(0x30, nil), derTLV(0x04, []byte{0, 1, 2})...)),
			derTLV(0x30, append(derTLV(0x30, nil), derTLV(0x03, []byte{0})...)),
		} {
			if _, err := extractSubjectPublicKey(badSPKI); err == nil {
				t.Errorf("extractSubjectPublicKey(%x) error = nil, want non-nil error", badSPKI)
			}
		}

		for _, badTS := range [][]byte{
			{0x04, 0x01, 0x00},
			{0x30, 0x02, 0xa0, 0x05},
			derTLV(0x30, derTLV(0xa0, derTLV(0x04, []byte{6}))),
			derTLV(0x30, derTLV(0xa0, []byte{0x02, 0x00})),
			derTLV(0x30, derTLV(0xa1, derTLV(0x04, []byte{1}))),
			derTLV(0x30, derTLV(0xa1, derTLV(0x30, derTLV(0x04, []byte{1})))),
			derTLV(0x30, derTLV(0xa1, derTLV(0x30, derTLV(0x30, derTLV(0xa1, []byte{1}))))),
			derTLV(0x30, derTLV(0xa1, derTLV(0x30, derTLV(0x30, derTLV(0xa0, derTLV(0x02, []byte{1})))))),
			derTLV(0x30, derTLV(0xa3, derTLV(0x02, []byte{1}))),
			derTLV(0x30, derTLV(0xa4, derTLV(0x04, []byte{1}))),
			derTLV(0x30, derTLV(0xa4, []byte{0x02, 0x00})),
			derTLV(0x30, derTLV(0xa5, derTLV(0x02, []byte{1}))),
		} {
			if _, err := parseTSRequest(badTS); err == nil {
				t.Errorf("parseTSRequest(%x) error = nil, want non-nil error", badTS)
			}
		}
	})

	runCustomTLSPostClientInfo := func(t *testing.T, clientTimeout time.Duration, serverAfterClientInfo func(conn net.Conn)) (tlsExchangeOutcome, error) {
		t.Helper()
		cConn, sConn := net.Pipe()
		var pipeWG sync.WaitGroup
		pipeWG.Add(1)
		go func() {
			defer pipeWG.Done()
			defer sConn.Close()
			_ = sConn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := readTPKT(sConn); err != nil {
				return
			}
			if err := writeTPKT(sConn, []byte{0x7f, 0x66, 0x01, 0x00}); err != nil {
				return
			}
			_, _ = readTPKT(sConn) // Erect Domain
			_, _ = readTPKT(sConn) // Attach User
			_ = writeTPKT(sConn, []byte{0x2e, 0x00, 0x00, 0x03})
			for range 2 {
				_, _ = readTPKT(sConn)
				_ = writeTPKT(sConn, []byte{0x3e, 0x00, 0x00, 0x03, 0x03, 0xeb, 0x03, 0xeb})
			}
			_, _ = readTPKT(sConn) // Client Info PDU
			serverAfterClientInfo(sConn)
		}()
		_ = cConn.SetDeadline(time.Now().Add(clientTimeout))
		outcome, err := runTLSExchange(cConn, "admin", "password", "")
		_ = cConn.Close()
		pipeWG.Wait()
		return outcome, err
	}

	sendDemandAndReadFinalization := func(conn net.Conn) {
		demandActive := make([]byte, 10)
		binary.LittleEndian.PutUint16(demandActive[0:2], 10)
		binary.LittleEndian.PutUint16(demandActive[2:4], pduTypeDemandActive|(1<<4))
		binary.LittleEndian.PutUint16(demandActive[4:6], 1002)
		binary.LittleEndian.PutUint32(demandActive[6:10], 0x103ec)
		_ = sendMCSIndication(conn, demandActive)
		for range 5 {
			_, _ = readTPKT(conn)
		}
	}

	tests := []struct {
		name    string
		timeout time.Duration
		fn      func(conn net.Conn)
		want    tlsExchangeOutcome
		wantErr error
	}{
		{
			name:    "pre_activation_eof_returns_rejected",
			timeout: 2 * time.Second,
			fn:      func(_ net.Conn) {},
			want:    tlsOutcomeRejected,
		},
		{
			name:    "pre_activation_read_timeout_returns_err_not_rdp_service",
			timeout: 120 * time.Millisecond,
			fn: func(conn net.Conn) {
				_, _ = io.Copy(io.Discard, conn)
			},
			want:    tlsOutcomeUnsupported,
			wantErr: ErrNotRDPService,
		},
		{
			name:    "post_activation_read_timeout_without_desktop_output_returns_err_not_rdp_service",
			timeout: 120 * time.Millisecond,
			fn: func(conn net.Conn) {
				sendDemandAndReadFinalization(conn)
				_, _ = io.Copy(io.Discard, conn)
			},
			want:    tlsOutcomeUnsupported,
			wantErr: ErrNotRDPService,
		},
		{
			name:    "post_activation_mid_frame_timeout_after_desktop_output_returns_desktop_active",
			timeout: 2 * time.Second,
			fn: func(conn net.Conn) {
				sendDemandAndReadFinalization(conn)
				_, _ = conn.Write([]byte{0x00, 0x06, 0x01, 0x00, 0x00, 0x00})
				_, _ = conn.Write([]byte{0x00, 0x80}) // stalls reading FastPath l2 during 150ms drain
				_, _ = io.Copy(io.Discard, conn)
			},
			want: tlsOutcomeDesktopActive,
		},
		{
			name:    "post_activation_immediate_eof_after_desktop_output_returns_rejected",
			timeout: 2 * time.Second,
			fn: func(conn net.Conn) {
				sendDemandAndReadFinalization(conn)
				_, _ = conn.Write([]byte{0x00, 0x06, 0x01, 0x00, 0x00, 0x00})
				// Closes immediately after FastPath frame -> EOF on PDU boundary (C10).
			},
			want: tlsOutcomeRejected,
		},
		{
			name:    "post_activation_short_fastpath_2byte_header_returns_unsupported",
			timeout: 2 * time.Second,
			fn: func(conn net.Conn) {
				sendDemandAndReadFinalization(conn)
				_, _ = conn.Write([]byte{0x00, 0x01}) // fpLen=1 < hdrLen=2 (C13)
			},
			want: tlsOutcomeUnsupported,
		},
		{
			name:    "post_activation_short_fastpath_3byte_header_returns_unsupported",
			timeout: 2 * time.Second,
			fn: func(conn net.Conn) {
				sendDemandAndReadFinalization(conn)
				_, _ = conn.Write([]byte{0x00, 0x80, 0x02}) // fpLen=2 < hdrLen=3 (C13)
			},
			want: tlsOutcomeUnsupported,
		},
		{
			name:    "pre_demand_active_disconnect_ultimatum_after_short_frames_returns_rejected",
			timeout: 2 * time.Second,
			fn: func(conn net.Conn) {
				_ = writeTPKT(conn, nil)
				_ = sendMCSIndication(conn, []byte{1, 2, 3, 4, 5})
				_ = sendMCSIndication(conn, []byte{0, 0, 0, 0, 0, 0})
				truncDA := make([]byte, 9)
				binary.LittleEndian.PutUint16(truncDA[0:2], 9)
				binary.LittleEndian.PutUint16(truncDA[2:4], pduTypeDemandActive|(1<<4))
				_ = sendMCSIndication(conn, truncDA)
				_ = writeTPKT(conn, []byte{0x21})
			},
			want: tlsOutcomeRejected,
		},
		{
			name:    "no_demand_active_within_six_pdus_returns_unsupported",
			timeout: 2 * time.Second,
			fn: func(conn net.Conn) {
				for range 6 {
					truncDA := make([]byte, 8)
					binary.LittleEndian.PutUint16(truncDA[0:2], 8)
					binary.LittleEndian.PutUint16(truncDA[2:4], pduTypeDemandActive|(1<<4))
					_ = sendMCSIndication(conn, truncDA)
				}
			},
			want: tlsOutcomeUnsupported,
		},
		{
			name:    "post_activation_reserved_action_0x01_returns_unsupported",
			timeout: 2 * time.Second,
			fn: func(conn net.Conn) {
				sendDemandAndReadFinalization(conn)
				_, _ = conn.Write([]byte{0x01, 0x04, 0xaa, 0xbb})
			},
			want: tlsOutcomeUnsupported,
		},
		{
			name:    "post_activation_reserved_action_0x02_returns_unsupported",
			timeout: 2 * time.Second,
			fn: func(conn net.Conn) {
				sendDemandAndReadFinalization(conn)
				_, _ = conn.Write([]byte{0x02, 0x04, 0xaa, 0xbb})
			},
			want: tlsOutcomeUnsupported,
		},
		{
			name:    "post_activation_short_tpkt_length_after_desktop_output_returns_unsupported",
			timeout: 2 * time.Second,
			fn: func(conn net.Conn) {
				sendDemandAndReadFinalization(conn)
				_, _ = conn.Write([]byte{0x00, 0x06, 0x01, 0x00, 0x00, 0x00})
				_, _ = conn.Write([]byte{0x03, 0x00, 0x00, 0x03})
			},
			want: tlsOutcomeUnsupported,
		},
		{
			name:    "post_activation_disconnect_ultimatum_returns_rejected",
			timeout: 2 * time.Second,
			fn: func(conn net.Conn) {
				sendDemandAndReadFinalization(conn)
				_ = writeTPKT(conn, nil)
				_ = sendMCSIndication(conn, []byte{1, 2, 3, 4, 5})
				shortData := make([]byte, 14)
				binary.LittleEndian.PutUint16(shortData[0:2], 14)
				binary.LittleEndian.PutUint16(shortData[2:4], pduTypeData|(1<<4))
				_ = sendMCSIndication(conn, shortData)
				shortErr := make([]byte, 21)
				binary.LittleEndian.PutUint16(shortErr[0:2], 21)
				binary.LittleEndian.PutUint16(shortErr[2:4], pduTypeData|(1<<4))
				shortErr[14] = pduType2SetErrorInfo
				_ = sendMCSIndication(conn, shortErr)
				_, _ = conn.Write([]byte{0x00, 0x02})
				_ = writeTPKT(conn, []byte{0x21})
			},
			want: tlsOutcomeRejected,
		},
		{
			name:    "post_activation_deactivate_all_returns_rejected",
			timeout: 2 * time.Second,
			fn: func(conn net.Conn) {
				sendDemandAndReadFinalization(conn)
				deact := make([]byte, 6)
				binary.LittleEndian.PutUint16(deact[0:2], 6)
				binary.LittleEndian.PutUint16(deact[2:4], pduTypeDeactivateAll|(1<<4))
				_ = sendMCSIndication(conn, deact)
			},
			want: tlsOutcomeRejected,
		},
		{
			name:    "post_activation_share_data_update_pdu_returns_desktop_active",
			timeout: 2 * time.Second,
			fn: func(conn net.Conn) {
				sendDemandAndReadFinalization(conn)
				upd := make([]byte, 15)
				binary.LittleEndian.PutUint16(upd[0:2], 15)
				binary.LittleEndian.PutUint16(upd[2:4], pduTypeData|(1<<4))
				binary.LittleEndian.PutUint16(upd[4:6], 1002)
				binary.LittleEndian.PutUint32(upd[6:10], 0x103ec)
				upd[14] = pduType2Update
				_ = sendMCSIndication(conn, upd)
				_, _ = io.Copy(io.Discard, conn)
			},
			want: tlsOutcomeDesktopActive,
		},
		{
			name:    "twelve_post_activation_fontmap_pdus_without_desktop_output_returns_unsupported",
			timeout: 2 * time.Second,
			fn: func(conn net.Conn) {
				sendDemandAndReadFinalization(conn)
				for range 12 {
					_ = writeTPKT(conn, []byte{0x00})
				}
			},
			want: tlsOutcomeUnsupported,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := runCustomTLSPostClientInfo(t, tc.timeout, tc.fn)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("runTLSExchange(%s) error = %v, want %v", tc.name, err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("runTLSExchange(%s) outcome = %v, want %v", tc.name, got, tc.want)
			}
		})
	}

	t.Run("when_attach_user_confirm_eof_or_truncated_reports_underlying_error_or_length", func(t *testing.T) {
		if _, ok := extractMCSIndicationPayload([]byte{0x02, 0xf0, 0x80, 0x68, 0, 1, 0x03, 0xeb, 0x70}); ok {
			t.Errorf("extractMCSIndicationPayload(len=9) ok = true, want false")
		}
		if _, ok := extractMCSIndicationPayload([]byte{0x02, 0xf0, 0x80, 0x64, 0, 1, 0x03, 0xeb, 0x70, 0x00}); ok {
			t.Errorf("extractMCSIndicationPayload(tag=0x64) ok = true, want false")
		}
		if empty, ok := extractMCSIndicationPayload([]byte{0x02, 0xf0, 0x80, 0x68, 0, 1, 0x03, 0xeb, 0x70, 0x00}); !ok || len(empty) != 0 {
			t.Errorf("extractMCSIndicationPayload(len=10, empty) = (%x, %v), want (empty, true)", empty, ok)
		}

		// Short Attach User Confirm (6 bytes) -> reports byte count (C20).
		cConn, sConn := net.Pipe()
		var pipeWG sync.WaitGroup
		pipeWG.Add(1)
		go func() {
			defer pipeWG.Done()
			defer sConn.Close()
			_, _ = readTPKT(sConn)
			_ = writeTPKT(sConn, buildTestMCSConnectResponse(nil, []byte{0x03, 0x0c, 0x08, 0x00, 0xee, 0x03, 0x00, 0x00}))
			_, _ = readTPKT(sConn)
			_, _ = readTPKT(sConn)
			_ = writeTPKT(sConn, []byte{0x2e, 0x00, 0x00}) // len(auc) == 6 (< 7)
		}()
		_, err := runTLSExchange(cConn, "u", "p", "")
		_ = cConn.Close()
		pipeWG.Wait()
		if !errors.Is(err, ErrNotRDPService) || !strings.Contains(err.Error(), "6 bytes") {
			t.Errorf("runTLSExchange(len(auc)==6) error = %v, want %v mentioning \"6 bytes\"", err, ErrNotRDPService)
		}

		// Attach User Confirm read EOF -> wraps io.EOF alongside ErrNotRDPService (C20).
		cConn2, sConn2 := net.Pipe()
		pipeWG.Add(1)
		go func() {
			defer pipeWG.Done()
			defer sConn2.Close()
			_, _ = readTPKT(sConn2)
			_ = writeTPKT(sConn2, buildTestMCSConnectResponse(nil, nil))
			_, _ = readTPKT(sConn2)
			_, _ = readTPKT(sConn2)
		}()
		_, err2 := runTLSExchange(cConn2, "u", "p", "")
		_ = cConn2.Close()
		pipeWG.Wait()
		if !errors.Is(err2, ErrNotRDPService) || !errors.Is(err2, io.EOF) {
			t.Errorf("runTLSExchange(auc EOF) error = %v, want %v + %v", err2, ErrNotRDPService, io.EOF)
		}
	})
}
