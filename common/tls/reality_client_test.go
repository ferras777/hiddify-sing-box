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

	clientConfig, err := NewRealityClient(context.Background(), nil, "example.com", option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: "example.com",
		UTLS: &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: "firefox", // REALITY must override to chrome: Xray 26.9.8+ requires X25519MLKEM768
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

	probeConfig := &reality.Config{
		DialContext: (&net.Dialer{}).DialContext,
		Type:        "tcp",
		Dest:        fallbackAddr,
		ServerNames: map[string]bool{"example.com": true},
		PrivateKey:  serverPrivateKey.Bytes(),
		ShortIds:    map[[8]byte]bool{shortID: true},
	}
	reality.DetectPostHandshakeRecordsLens(probeConfig)

	realityListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	clientRaw, err := net.Dial("tcp", realityListener.Addr().String())
	require.NoError(t, err)
	serverRaw, err := realityListener.Accept()
	require.NoError(t, err)
	defer realityListener.Close()
	defer clientRaw.Close()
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
		conn, err := reality.Server(ctx, serverRaw, probeConfig)
		serverResult <- struct {
			conn *reality.Conn
			err  error
		}{conn: conn, err: err}
	}()

	clientResult := make(chan struct {
		conn any
		err  error
	}, 1)
	go func() {
		conn, err := realityConfig.ClientHandshake(ctx, clientRaw)
		clientResult <- struct {
			conn any
			err  error
		}{conn: conn, err: err}
	}()

	serverResultValue := <-serverResult
	require.NoError(t, serverResultValue.err)
	serverConn := serverResultValue.conn
	require.NotNil(t, serverConn)
	require.GreaterOrEqual(t, reality.Value(serverConn.ClientVer[:]...), reality.Value(26, 3, 27))
	defer serverConn.Close()

	clientResultValue := <-clientResult
	require.NoError(t, clientResultValue.err)
	clientRealityConn, ok := clientResultValue.conn.(*realityClientConnWrapper)
	require.True(t, ok)
	defer clientRealityConn.Close()
	require.NoError(t, clientRealityConn.Handshake())
	require.NoError(t, serverConn.Handshake())

	secondServerConfig := &reality.Config{
		DialContext:  (&net.Dialer{}).DialContext,
		Type:         "tcp",
		Dest:         fallbackAddr,
		ServerNames:  map[string]bool{"example.com": true},
		PrivateKey:   serverPrivateKey.Bytes(),
		MinClientVer: []byte{26, 3, 27},
		ShortIds:     map[[8]byte]bool{shortID: true},
	}
	reality.DetectPostHandshakeRecordsLens(secondServerConfig)

	secondRealityListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	secondClientRaw, err := net.Dial("tcp", secondRealityListener.Addr().String())
	require.NoError(t, err)
	secondServerRaw, err := secondRealityListener.Accept()
	require.NoError(t, err)
	defer secondRealityListener.Close()
	defer secondClientRaw.Close()
	defer secondServerRaw.Close()

	secondDeadline := time.Now().Add(5 * time.Second)
	require.NoError(t, secondClientRaw.SetDeadline(secondDeadline))
	require.NoError(t, secondServerRaw.SetDeadline(secondDeadline))

	secondCtx, secondCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer secondCancel()

	secondServerResult := make(chan struct {
		conn *reality.Conn
		err  error
	}, 1)
	go func() {
		conn, err := reality.Server(secondCtx, secondServerRaw, secondServerConfig)
		secondServerResult <- struct {
			conn *reality.Conn
			err  error
		}{conn: conn, err: err}
	}()

	secondClientResult := make(chan struct {
		conn any
		err  error
	}, 1)
	go func() {
		conn, err := realityConfig.ClientHandshake(secondCtx, secondClientRaw)
		secondClientResult <- struct {
			conn any
			err  error
		}{conn: conn, err: err}
	}()

	secondServerResultValue := <-secondServerResult
	require.NoError(t, secondServerResultValue.err)
	secondServerConn := secondServerResultValue.conn
	require.NotNil(t, secondServerConn)
	defer secondServerConn.Close()

	secondClientResultValue := <-secondClientResult
	require.NoError(t, secondClientResultValue.err)
	secondClientRealityConn, ok := secondClientResultValue.conn.(*realityClientConnWrapper)
	require.True(t, ok)
	defer secondClientRealityConn.Close()
	require.NoError(t, secondClientRealityConn.Handshake())
	require.NoError(t, secondServerConn.Handshake())

	const payload = "reality-client-ok"
	_, err = secondClientRealityConn.Write([]byte(payload))
	require.NoError(t, err)
	received := make([]byte, len(payload))
	_, err = io.ReadFull(secondServerConn, received)
	require.NoError(t, err)
	require.Equal(t, payload, string(received))
}
