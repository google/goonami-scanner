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

// Package postgresclient provides a shared PostgreSQL client wrapper around database/sql and lib/pq.
package postgresclient

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	pgcfgpb "github.com/google/goonami-scanner/common/clients/postgresclient/postgres_client_config_go_proto"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/log"
	"github.com/lib/pq"
)

const (
	// DefaultDatabase is the default PostgreSQL database used when none is specified.
	DefaultDatabase = "postgres"

	defaultTimeoutSeconds = 5

	// maxBackendMessageBytes bounds PostgreSQL v3 backend frame sizes read before handing
	// bytes to lib/pq so non-PostgreSQL banners or hostile length prefixes cannot trigger
	// multi-hundred-MiB allocations in pq.recvMessage.
	maxBackendMessageBytes = 1024 * 1024
)

// sslRequestPacket is the PostgreSQL v3.0 8-byte SSLRequest message (length=8, code=80877103).
var sslRequestPacket = [8]byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}

var (
	// ErrAuthFailed indicates the PostgreSQL server rejected the provided credentials.
	ErrAuthFailed = errors.New("PostgreSQL authentication failed")

	// ErrPasswordAuthUnsupported indicates the PostgreSQL server does not support password
	// authentication for the connection or requested an unsupported authentication mechanism.
	ErrPasswordAuthUnsupported = errors.New("PostgreSQL server does not support password authentication for this connection")

	// ErrNotPostgresService indicates the target did not respond as a valid PostgreSQL service
	// or could not be reached.
	ErrNotPostgresService = errors.New("target is not a reachable PostgreSQL service")
)

// Client is a PostgreSQL client configured from Goonami's configuration.
type Client struct {
	cfg *pgcfgpb.PostgresClientConfig
}

// New creates a new PostgreSQL client using settings from cfg.
func New(cfg *config.Config) *Client {
	clientCfg := pgcfgpb.PostgresClientConfig_builder{}.Build()
	if cfg != nil && cfg.ClientsConfig() != nil && cfg.ClientsConfig().HasPostgres() {
		clientCfg = cfg.ClientsConfig().GetPostgres()
	}
	return &Client{
		cfg: clientCfg,
	}
}

// Timeout returns the configured connection and authentication timeout.
func (c *Client) Timeout() time.Duration {
	secs := c.cfg.GetTimeoutSeconds()
	if secs <= 0 {
		secs = defaultTimeoutSeconds
	}
	return time.Duration(secs) * time.Second
}

// Connect opens and verifies a PostgreSQL connection to addr ("host:port") using the given
// credentials and database name (defaulting to DefaultDatabase when database is empty).
// On success, the caller is responsible for closing the returned *sql.DB.
func (c *Client) Connect(ctx context.Context, addr, username, password, database string) (db *sql.DB, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	defer func() {
		if r := recover(); r != nil {
			db = nil
			err = fmt.Errorf("%w: driver panic: %v", ErrNotPostgresService, r)
		}
	}()

	host, port, splitErr := net.SplitHostPort(addr)
	if splitErr != nil || host == "" || port == "" {
		return nil, fmt.Errorf("%w: invalid address %q", ErrNotPostgresService, addr)
	}

	if database == "" {
		database = DefaultDatabase
	}

	timeout := c.Timeout()
	timeoutSec := int(timeout.Seconds())
	if timeoutSec < 1 {
		timeoutSec = 1
	}

	connCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Delegate PostgreSQL v3 SSLRequest negotiation, optional TLS upgrade, and frame-size
	// validation to boundedFrameDialer (with sslmode=disable in the DSN) so both plaintext
	// and TLS connections reject non-Postgres banners and oversized frames before lib/pq
	// allocates memory in pq.recvMessage.
	dsn := fmt.Sprintf(
		"host=%s port=%s user=%s password=%s dbname=%s sslmode=disable connect_timeout=%d",
		quoteDSNValue(host),
		quoteDSNValue(port),
		quoteDSNValue(username),
		quoteDSNValue(password),
		quoteDSNValue(database),
		timeoutSec,
	)

	connector, connErr := pq.NewConnector(dsn)
	if connErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotPostgresService, connErr)
	}
	connector.Dialer(&boundedFrameDialer{
		serverName: host,
		timeout:    timeout,
	})

	rawDB := sql.OpenDB(connector)
	rawDB.SetMaxOpenConns(1)
	rawDB.SetMaxIdleConns(1)

	log.DebugContextf(connCtx, log.DebugLevelRequest, "Connecting to PostgreSQL at %s as %q (db=%q)", addr, username, database)

	if pingErr := rawDB.PingContext(connCtx); pingErr != nil {
		_ = rawDB.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(pingErr, context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w: %w", ErrNotPostgresService, pingErr)
		}
		return nil, ClassifyError(pingErr)
	}

	return rawDB, nil
}

// boundedFrameDialer implements pq.Dialer and pq.DialerContext. It negotiates PostgreSQL v3
// SSLRequest (upgrading to TLS on 'S', falling back to a fresh plaintext TCP connection on 'N',
// and rejecting any other response byte) and wraps the resulting connection in boundedPGConn
// so both plaintext and TLS backend frames are size-bounded before reaching lib/pq.
type boundedFrameDialer struct {
	dialer     net.Dialer
	serverName string
	timeout    time.Duration
}

func (d *boundedFrameDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *boundedFrameDialer) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	ctx := context.Background()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return d.DialContext(ctx, network, address)
}

func (d *boundedFrameDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	timeout := d.timeout
	if timeout <= 0 {
		timeout = defaultTimeoutSeconds * time.Second
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	dialCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	rawConn, err := d.dialer.DialContext(dialCtx, network, address)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotPostgresService, err)
	}

	if err := rawConn.SetDeadline(deadline); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("%w: %w", ErrNotPostgresService, err)
	}

	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = rawConn.SetDeadline(time.Now())
	})
	_, writeErr := rawConn.Write(sslRequestPacket[:])
	var resp [1]byte
	var readErr error
	if writeErr == nil {
		_, readErr = io.ReadFull(rawConn, resp[:])
	}
	if !stopCancel() && dialCtx.Err() != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("%w: %w", ErrNotPostgresService, dialCtx.Err())
	}
	if writeErr != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("%w: %w", ErrNotPostgresService, writeErr)
	}
	if readErr != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("%w: %w", ErrNotPostgresService, readErr)
	}

	switch resp[0] {
	case 'S':
		tlsConn := tls.Client(rawConn, &tls.Config{
			// Matches lib/pq sslmode=prefer/require for scanning arbitrary targets with self-signed certs.
			InsecureSkipVerify: true, // NOLINT
			ServerName:         d.serverName,
		})
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("%w: TLS handshake failed: %w", ErrNotPostgresService, err)
		}
		_ = tlsConn.SetDeadline(time.Time{})
		return &boundedPGConn{Conn: tlsConn}, nil
	case 'N':
		// Close the SSLRequest probe connection and open a fresh plaintext connection,
		// matching lib/pq's sslmode=prefer fallback behavior.
		_ = rawConn.Close()
		plainConn, err := d.dialer.DialContext(dialCtx, network, address)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrNotPostgresService, err)
		}
		return &boundedPGConn{Conn: plainConn}, nil
	default:
		_ = rawConn.Close()
		return nil, fmt.Errorf("%w: unexpected SSLRequest response byte 0x%02x", ErrNotPostgresService, resp[0])
	}
}

// boundedPGConn validates PostgreSQL v3 backend message frame lengths (1-byte type + 4-byte
// big-endian length) as bytes arrive from the peer.
type boundedPGConn struct {
	net.Conn
	header           [5]byte
	headerLen        int
	payloadRemaining int64
}

func (c *boundedPGConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if frameErr := c.validateFrames(p[:n]); frameErr != nil {
			_ = c.Conn.Close()
			return 0, frameErr
		}
	}
	return n, err
}

func (c *boundedPGConn) validateFrames(data []byte) error {
	for len(data) > 0 {
		if c.payloadRemaining > 0 {
			skip := min(int64(len(data)), c.payloadRemaining)
			c.payloadRemaining -= skip
			data = data[skip:]
			continue
		}
		need := len(c.header) - c.headerLen
		take := min(len(data), need)
		copy(c.header[c.headerLen:], data[:take])
		c.headerLen += take
		data = data[take:]
		if c.headerLen < len(c.header) {
			return nil
		}
		msgLen := binary.BigEndian.Uint32(c.header[1:5])
		if msgLen < 4 || msgLen > maxBackendMessageBytes {
			return fmt.Errorf("%w: backend frame length %d out of bounds", ErrNotPostgresService, msgLen)
		}
		c.payloadRemaining = int64(msgLen) - 4
		c.headerLen = 0
	}
	return nil
}

// quoteDSNValue escapes single quotes and backslashes for a lib/pq keyword=value connection string.
func quoteDSNValue(v string) string {
	escaped := strings.ReplaceAll(v, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `'`, `\'`)
	return "'" + escaped + "'"
}

// ClassifyError maps a PostgreSQL driver or network error to a sentinel error when applicable.
func ClassifyError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, ErrAuthFailed) || errors.Is(err, ErrPasswordAuthUnsupported) || errors.Is(err, ErrNotPostgresService) {
		return err
	}

	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "28P01":
			return fmt.Errorf("%w: %w", ErrAuthFailed, err)
		case "28000":
			if strings.Contains(strings.ToLower(pqErr.Message), "no pg_hba.conf entry") {
				return fmt.Errorf("%w: %w", ErrPasswordAuthUnsupported, err)
			}
			return fmt.Errorf("%w: %w", ErrAuthFailed, err)
		case "08P01":
			return fmt.Errorf("%w: %w", ErrNotPostgresService, err)
		case "0A000":
			return fmt.Errorf("%w: %w", ErrPasswordAuthUnsupported, err)
		}
	}

	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%w: %w", ErrNotPostgresService, err)
	}

	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "unsupported authentication"),
		strings.Contains(msg, "kerberos error"),
		strings.Contains(msg, "no pg_hba.conf entry"):
		return fmt.Errorf("%w: %w", ErrPasswordAuthUnsupported, err)
	case strings.Contains(msg, "password authentication failed"),
		strings.Contains(msg, "scram-sha-256 error"):
		return fmt.Errorf("%w: %w", ErrAuthFailed, err)
	case isNetworkOrProtocolError(msg):
		return fmt.Errorf("%w: %w", ErrNotPostgresService, err)
	}

	return err
}

func isNetworkOrProtocolError(lowerMsg string) bool {
	indicators := []string{
		"connection refused",
		"no route to host",
		"network is unreachable",
		"connection reset",
		"broken pipe",
		"i/o timeout",
		"eof",
		"unknown response for sslrequest",
		"unknown response for startup",
		"unexpected password response",
		"unexpected authentication response",
		"protocol version",
		"server error:",
		"ssl is not enabled",
		"tls:",
		"bad connection",
		"invalid connection",
	}
	for _, ind := range indicators {
		if strings.Contains(lowerMsg, ind) {
			return true
		}
	}
	return false
}
