//go:build with_utls

package tls

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	stdTLS "crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
	"github.com/xtls/reality"
)

func TestRealityClientVersionAgainstXrayMin(t *testing.T) {
	serverPrivateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)

	var shortID [8]byte
	_, err = io.ReadFull(rand.Reader, shortID[:])
	require.NoError(t, err)

	fallback := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("fallback"))
	}))
	fallback.TLS = &stdTLS.Config{
		MinVersion: stdTLS.VersionTLS13,
		MaxVersion: stdTLS.VersionTLS13,
	}
	fallback.StartTLS()
	defer fallback.Close()
	fallbackAddr := strings.TrimPrefix(fallback.URL, "https://")

	serverConfig := &reality.Config{
		DialContext: (&net.Dialer{}).DialContext,
		Type:         "tcp",
		Dest:         fallbackAddr,
		ServerNames:  map[string]bool{"example.com": true},
		PrivateKey:   serverPrivateKey.Bytes(),
		MinClientVer: []byte{26, 3, 27},
		ShortIds:     map[[8]byte]bool{shortID: true},
	}
	reality.DetectPostHandshakeRecordsLens(serverConfig)

	realityListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer realityListener.Close()

	clientRaw, err := net.Dial("tcp", realityListener.Addr().String())
	require.NoError(t, err)
	defer clientRaw.Close()

	serverRaw, err := realityListener.Accept()
	require.NoError(t, err)
	defer serverRaw.Close()

	deadline := time.Now().Add(5 * time.Second)
	require.NoError(t, clientRaw.SetDeadline(deadline))
	require.NoError(t, serverRaw.SetDeadline(deadline))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverResult := make(chan struct {
		conn *reality.Conn
		err  error
	}, 1)
	go func() {
		conn, err := reality.Server(ctx, serverRaw, serverConfig)
		serverResult <- struct {
			conn *reality.Conn
			err  error
		}{conn: conn, err: err}
	}()

	clientConfig, err := NewRealityClient(ctx, nil, "example.com", option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: "example.com",
		UTLS: &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: "chrome",
		},
		Reality: &option.OutboundRealityOptions{
			Enabled:   true,
			PublicKey: base64.RawURLEncoding.EncodeToString(serverPrivateKey.PublicKey().Bytes()),
			ShortID:   hex.EncodeToString(shortID[:]),
		},
	})
	require.NoError(t, err)

	realityConfig, ok := clientConfig.(*RealityClientConfig)
	require.True(t, ok)
	clientConn, err := realityConfig.ClientHandshake(ctx, clientRaw)
	require.NoError(t, err)
	clientRealityConn, ok := clientConn.(*realityClientConnWrapper)
	require.True(t, ok)
	defer clientConn.Close()

	serverResultValue := <-serverResult
	require.NoError(t, serverResultValue.err)
	serverConn := serverResultValue.conn
	require.NotNil(t, serverConn)
	defer serverConn.Close()

	require.NoError(t, clientRealityConn.Handshake())
	require.NoError(t, serverConn.Handshake())

	const payload = "reality-client-ok"
	_, err = clientConn.Write([]byte(payload))
	require.NoError(t, err)
	received := make([]byte, len(payload))
	_, err = io.ReadFull(serverConn, received)
	require.NoError(t, err)
	require.Equal(t, payload, string(received))
}
