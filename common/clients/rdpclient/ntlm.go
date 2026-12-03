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

// Package rdpclient provides a reusable pure-Go RDP client supporting
// NLA/CredSSP (NTLMv2) and non-NLA TLS authentication probing with canonical
// sentinel error classification.
package rdpclient

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

const (
	ntlmNegotiateUnicode                 uint32 = 0x00000001
	ntlmRequestTarget                    uint32 = 0x00000004
	ntlmNegotiateSign                    uint32 = 0x00000010
	ntlmNegotiateSeal                    uint32 = 0x00000020
	ntlmNegotiateNTLM                    uint32 = 0x00000200
	ntlmNegotiateAlwaysSign              uint32 = 0x00008000
	ntlmNegotiateExtendedSessionSecurity uint32 = 0x00080000
	ntlmNegotiateVersion                 uint32 = 0x02000000
	ntlmNegotiate128                     uint32 = 0x20000000
	ntlmNegotiateKeyExch                 uint32 = 0x40000000
	ntlmNegotiate56                      uint32 = 0x80000000

	avIDEOL             uint16 = 0x0000
	avIDFlags           uint16 = 0x0006
	avIDTimestamp       uint16 = 0x0007
	avIDTargetName      uint16 = 0x0009
	avIDChannelBindings uint16 = 0x000a

	avFlagMICPresent uint32 = 0x00000002

	// Windows FILETIME epoch offset (1601-01-01 to 1970-01-01) in seconds.
	filetimeEpochOffsetSec = 11644473600
)

var (
	ntlmSignature = []byte("NTLMSSP\x00")
	ntlmVersion   = []byte{10, 0, 0x61, 0x4a, 0, 0, 0, 15} // Windows 10 build 19041, NTLMSSP_REVISION_W2K3

	clientSignMagic = []byte("session key to client-to-server signing key magic constant\x00")
	serverSignMagic = []byte("session key to server-to-client signing key magic constant\x00")
	clientSealMagic = []byte("session key to client-to-server sealing key magic constant\x00")
	serverSealMagic = []byte("session key to server-to-client sealing key magic constant\x00")
)

// encodeUTF16LE encodes s as little-endian UTF-16 bytes.
func encodeUTF16LE(s string) []byte {
	runes := utf16.Encode([]rune(s))
	out := make([]byte, len(runes)*2)
	for i, r := range runes {
		binary.LittleEndian.PutUint16(out[i*2:], r)
	}
	return out
}

// md4Sum computes the RFC 1320 MD4 digest required for NTLMv2 NT hashes.
func md4Sum(data []byte) [16]byte {
	h := md4.New()
	_, _ = h.Write(data)
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

// md5Sum computes the RFC 1321 MD5 digest required by MS-NLMP key derivation
// and channel-binding hashes.
func md5Sum(parts ...[]byte) [16]byte {
	h := md5.New()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

// hmacMD5 computes RFC 2104 HMAC-MD5 required by MS-NLMP (NTLMv2).
func hmacMD5(key []byte, parts ...[]byte) [16]byte {
	mac := hmac.New(md5.New, key)
	for _, p := range parts {
		_, _ = mac.Write(p)
	}
	var out [16]byte
	copy(out[:], mac.Sum(nil))
	return out
}

type ntlmSession struct {
	clientSignKey []byte
	serverSignKey []byte
	clientSeal    *rc4.Cipher
	serverSeal    *rc4.Cipher
	keyExch       bool
}

func buildNTLMNegotiate() []byte {
	flags := ntlmNegotiateUnicode |
		ntlmRequestTarget |
		ntlmNegotiateSign |
		ntlmNegotiateSeal |
		ntlmNegotiateNTLM |
		ntlmNegotiateAlwaysSign |
		ntlmNegotiateExtendedSessionSecurity |
		ntlmNegotiateVersion |
		ntlmNegotiate128 |
		ntlmNegotiateKeyExch |
		ntlmNegotiate56

	msg := make([]byte, 40)
	copy(msg[0:8], ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:12], 1) // NtLmNegotiate
	binary.LittleEndian.PutUint32(msg[12:16], flags)
	// DomainNameFields (16..24) and WorkstationFields (24..32) left zero.
	copy(msg[32:40], ntlmVersion)
	return msg
}

type avPair struct {
	id  uint16
	val []byte
}

func buildNTLMAuthenticate(negotiateMsg, challengeMsg []byte, username, password, domain, targetHost string, channelBindingsHash []byte) ([]byte, *ntlmSession, error) {
	if len(challengeMsg) < 48 {
		return nil, nil, errors.New("ntlm: challenge message truncated")
	}
	if subtle.ConstantTimeCompare(challengeMsg[0:8], ntlmSignature) != 1 || binary.LittleEndian.Uint32(challengeMsg[8:12]) != 2 {
		return nil, nil, errors.New("ntlm: invalid challenge header")
	}

	serverFlags := binary.LittleEndian.Uint32(challengeMsg[20:24])
	serverChallenge := challengeMsg[24:32]

	tiLen := uint64(binary.LittleEndian.Uint16(challengeMsg[40:42]))
	tiOff := uint64(binary.LittleEndian.Uint32(challengeMsg[44:48]))
	var targetInfo []byte
	if tiLen > 0 {
		if tiOff+tiLen > uint64(len(challengeMsg)) {
			return nil, nil, errors.New("ntlm: target info out of bounds")
		}
		targetInfo = challengeMsg[tiOff : tiOff+tiLen]
	}

	var (
		timestamp  []byte
		pairs      []avPair
		hasAVFlags bool
	)
	for off := 0; off+4 <= len(targetInfo); {
		id := binary.LittleEndian.Uint16(targetInfo[off:])
		avLen := int(binary.LittleEndian.Uint16(targetInfo[off+2:]))
		off += 4
		if off+avLen > len(targetInfo) {
			break
		}
		val := append([]byte(nil), targetInfo[off:off+avLen]...)
		off += avLen
		if id == avIDEOL {
			break
		}
		if id == avIDChannelBindings || id == avIDTargetName {
			continue
		}
		if id == avIDTimestamp && avLen == 8 {
			timestamp = val
		}
		if id == avIDFlags && avLen == 4 {
			hasAVFlags = true
			flagsVal := binary.LittleEndian.Uint32(val) | avFlagMICPresent
			binary.LittleEndian.PutUint32(val, flagsVal)
		}
		pairs = append(pairs, avPair{id: id, val: val})
	}

	if !hasAVFlags {
		f := make([]byte, 4)
		binary.LittleEndian.PutUint32(f, avFlagMICPresent)
		pairs = append(pairs, avPair{id: avIDFlags, val: f})
	}
	if timestamp == nil {
		ft := uint64(time.Now().Unix()+filetimeEpochOffsetSec) * 10000000
		timestamp = make([]byte, 8)
		binary.LittleEndian.PutUint64(timestamp, ft)
		pairs = append(pairs, avPair{id: avIDTimestamp, val: timestamp})
	}
	if targetHost != "" {
		pairs = append(pairs, avPair{id: avIDTargetName, val: encodeUTF16LE("TERMSRV/" + targetHost)})
	}
	if len(channelBindingsHash) == 16 {
		pairs = append(pairs, avPair{id: avIDChannelBindings, val: channelBindingsHash})
	}

	var encodedTI []byte
	for _, p := range pairs {
		if len(p.val) > math.MaxUint16 {
			return nil, nil, fmt.Errorf("%w: ntlm: AV pair 0x%04x length %d exceeds uint16 wire limit", ErrInvalidCredential, p.id, len(p.val))
		}
		hdr := make([]byte, 4)
		binary.LittleEndian.PutUint16(hdr[0:2], p.id)
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(p.val)))
		encodedTI = append(encodedTI, hdr...)
		encodedTI = append(encodedTI, p.val...)
	}
	encodedTI = append(encodedTI, 0, 0, 0, 0) // MsvAvEOL

	ntHash := md4Sum(encodeUTF16LE(password))
	userDom := encodeUTF16LE(strings.ToUpper(username) + domain)
	responseKeyNT := hmacMD5(ntHash[:], userDom)

	clientChallenge := make([]byte, 8)
	if _, err := rand.Read(clientChallenge); err != nil { // NOMUTANTS -- CSPRNG entropy cannot be distinguished from fixed bytes by peers
		return nil, nil, fmt.Errorf("ntlm: generating client challenge: %w", err)
	}

	temp := make([]byte, 0, 28+len(encodedTI)+4)
	temp = append(temp, 0x01, 0x01, 0, 0, 0, 0, 0, 0)
	temp = append(temp, timestamp...)
	temp = append(temp, clientChallenge...)
	temp = append(temp, 0, 0, 0, 0)
	temp = append(temp, encodedTI...)
	temp = append(temp, 0, 0, 0, 0)

	ntProofStr := hmacMD5(responseKeyNT[:], serverChallenge, temp)
	ntResponse := make([]byte, 0, 16+len(temp))
	ntResponse = append(ntResponse, ntProofStr[:]...)
	ntResponse = append(ntResponse, temp...)
	lmResponse := make([]byte, 24)

	sessionBaseKey := hmacMD5(responseKeyNT[:], ntProofStr[:])

	keyExch := (serverFlags & ntlmNegotiateKeyExch) != 0
	var (
		exportedSessionKey []byte
		encRandomKey       []byte
	)
	if keyExch {
		exportedSessionKey = make([]byte, 16)
		if _, err := rand.Read(exportedSessionKey); err != nil { // NOMUTANTS -- CSPRNG entropy cannot be distinguished from fixed bytes by peers
			return nil, nil, fmt.Errorf("ntlm: generating session key: %w", err)
		}
		keyCipher, err := rc4.NewCipher(sessionBaseKey[:])
		if err != nil {
			return nil, nil, fmt.Errorf("ntlm: initializing key exchange cipher: %w", err)
		}
		encRandomKey = make([]byte, len(exportedSessionKey))
		keyCipher.XORKeyStream(encRandomKey, exportedSessionKey)
	} else {
		exportedSessionKey = append([]byte(nil), sessionBaseKey[:]...)
	}

	authFlags := ntlmNegotiateUnicode |
		ntlmNegotiateSign |
		ntlmNegotiateSeal |
		ntlmNegotiateNTLM |
		ntlmNegotiateAlwaysSign |
		ntlmNegotiateExtendedSessionSecurity |
		ntlmNegotiateVersion |
		ntlmNegotiate128 |
		ntlmNegotiate56
	if keyExch {
		authFlags |= ntlmNegotiateKeyExch
	}
	if (serverFlags & ntlmRequestTarget) != 0 {
		authFlags |= ntlmRequestTarget
	}

	domBytes := encodeUTF16LE(domain)
	usrBytes := encodeUTF16LE(username)
	wsBytes := encodeUTF16LE("GOONAMI")

	const headerLen = 88 // 64 fixed + 8 version + 16 MIC
	off := headerLen
	putSecBuf := func(dst []byte, name string, field []byte) error {
		if len(field) > math.MaxUint16 {
			return fmt.Errorf("%w: ntlm: %s length %d exceeds uint16 wire limit", ErrInvalidCredential, name, len(field))
		}
		binary.LittleEndian.PutUint16(dst[0:2], uint16(len(field)))
		binary.LittleEndian.PutUint16(dst[2:4], uint16(len(field)))
		binary.LittleEndian.PutUint32(dst[4:8], uint32(off))
		off += len(field)
		return nil
	}

	totalLen := headerLen + len(lmResponse) + len(ntResponse) + len(domBytes) + len(usrBytes) + len(wsBytes) + len(encRandomKey)
	authMsg := make([]byte, totalLen)
	copy(authMsg[0:8], ntlmSignature)
	binary.LittleEndian.PutUint32(authMsg[8:12], 3) // NtLmAuthenticate
	for _, entry := range []struct {
		dst   []byte
		name  string
		field []byte
	}{
		{authMsg[12:20], "lmResponse", lmResponse},
		{authMsg[20:28], "ntResponse", ntResponse},
		{authMsg[28:36], "domain", domBytes},
		{authMsg[36:44], "username", usrBytes},
		{authMsg[44:52], "workstation", wsBytes},
		{authMsg[52:60], "encryptedRandomSessionKey", encRandomKey},
	} {
		if err := putSecBuf(entry.dst, entry.name, entry.field); err != nil {
			return nil, nil, err
		}
	}
	binary.LittleEndian.PutUint32(authMsg[60:64], authFlags)
	copy(authMsg[64:72], ntlmVersion)
	// Bytes 72..88 are zeroed for MIC calculation.

	pos := headerLen
	pos += copy(authMsg[pos:], lmResponse)
	pos += copy(authMsg[pos:], ntResponse)
	pos += copy(authMsg[pos:], domBytes)
	pos += copy(authMsg[pos:], usrBytes)
	pos += copy(authMsg[pos:], wsBytes)
	copy(authMsg[pos:], encRandomKey)

	mic := hmacMD5(exportedSessionKey, negotiateMsg, challengeMsg, authMsg)
	copy(authMsg[72:88], mic[:])

	cSign := md5Sum(exportedSessionKey, clientSignMagic)
	sSign := md5Sum(exportedSessionKey, serverSignMagic)
	cSeal := md5Sum(exportedSessionKey, clientSealMagic)
	sSeal := md5Sum(exportedSessionKey, serverSealMagic)

	clientSeal, err := rc4.NewCipher(cSeal[:])
	if err != nil {
		return nil, nil, fmt.Errorf("ntlm: initializing client seal cipher: %w", err)
	}
	serverSeal, err := rc4.NewCipher(sSeal[:])
	if err != nil {
		return nil, nil, fmt.Errorf("ntlm: initializing server seal cipher: %w", err)
	}

	sess := &ntlmSession{
		clientSignKey: append([]byte(nil), cSign[:]...),
		serverSignKey: append([]byte(nil), sSign[:]...),
		clientSeal:    clientSeal,
		serverSeal:    serverSeal,
		keyExch:       keyExch,
	}
	return authMsg, sess, nil
}

func (s *ntlmSession) seal(plaintext []byte) []byte {
	ciphertext := make([]byte, len(plaintext))
	s.clientSeal.XORKeyStream(ciphertext, plaintext)
	var seqBytes [4]byte
	mac := hmacMD5(s.clientSignKey, seqBytes[:], plaintext)
	checksum := make([]byte, 8)
	if s.keyExch {
		s.clientSeal.XORKeyStream(checksum, mac[:8])
	} else {
		copy(checksum, mac[:8])
	}
	out := make([]byte, 16+len(ciphertext)) // out[12:16] = seqNum 0
	binary.LittleEndian.PutUint32(out[0:4], 1)
	copy(out[4:12], checksum)
	copy(out[16:], ciphertext)
	return out
}

func (s *ntlmSession) verifyAndUnseal(sealed []byte) ([]byte, bool) {
	if len(sealed) < 16 {
		return nil, false
	}
	sig := sealed[:16]
	plaintext := make([]byte, len(sealed)-16)
	s.serverSeal.XORKeyStream(plaintext, sealed[16:])
	var seqBytes [4]byte
	mac := hmacMD5(s.serverSignKey, seqBytes[:], plaintext)
	checksum := make([]byte, 8)
	if s.keyExch {
		s.serverSeal.XORKeyStream(checksum, mac[:8])
	} else {
		copy(checksum, mac[:8])
	}
	var expectedSig [16]byte // expectedSig[12:16] = seqNum 0
	binary.LittleEndian.PutUint32(expectedSig[0:4], 1)
	copy(expectedSig[4:12], checksum)
	return plaintext, subtle.ConstantTimeCompare(sig, expectedSig[:]) == 1
}
