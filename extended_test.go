package ldap

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	ber "github.com/nmcclain/asn1-ber"
)

const (
	testWhoAmIOID = "1.3.6.1.4.1.4203.1.11.3"
	testAliceDN   = "cn=alice,ou=users,dc=example,dc=com"
	testBobDN     = "cn=bob,ou=users,dc=example,dc=com"
	testSASLDN    = "cn=sasl,ou=users,dc=example,dc=com"
)

type whoAmIHandler struct{}

func (whoAmIHandler) Extended(boundDN string, req ExtendedRequest, _ net.Conn) (ExtendedResponse, error) {
	if req.RequestName != testWhoAmIOID || req.HasRequestValue {
		return ExtendedResponse{ResultCode: LDAPResultProtocolError}, nil
	}
	value := []byte{}
	if boundDN != "" {
		value = []byte("dn:" + boundDN)
	}
	return ExtendedResponse{
		ResultCode:       LDAPResultSuccess,
		ResponseValue:    value,
		HasResponseValue: true,
	}, nil
}

type extendedTestBinder struct{}

func (extendedTestBinder) Bind(req BindRequest, _ net.Conn) (LDAPResultCode, error) {
	switch {
	case req.BindDN == "" && req.Password == "":
		return LDAPResultSuccess, nil
	case req.BindDN == testAliceDN && req.Password == "alice-password":
		return LDAPResultSuccess, nil
	case req.BindDN == testBobDN && req.Password == "bob-password":
		return LDAPResultSuccess, nil
	case req.Type == BindTypeSASLExternal && req.BindDN == testSASLDN &&
		req.TLS != nil && len(req.TLS.PeerCertificates) > 0 &&
		req.TLS.PeerCertificates[0].Subject.CommonName == "client":
		return LDAPResultSuccess, nil
	default:
		return LDAPResultInvalidCredentials, nil
	}
}

type recordingExtender struct {
	got      ExtendedRequest
	response ExtendedResponse
	err      error
	calls    int
}

func (r *recordingExtender) Extended(boundDN string, req ExtendedRequest, _ net.Conn) (ExtendedResponse, error) {
	r.calls++
	r.got = req
	return r.response, r.err
}

type extResult struct {
	resultCode       LDAPResultCode
	hasResponseName  bool
	responseName     []byte
	hasResponseValue bool
	responseValue    []byte
}

func encodeMessage(messageID uint64, operation *ber.Packet) *ber.Packet {
	packet := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Message")
	packet.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, messageID, "Message ID"))
	packet.AppendChild(operation)
	return packet
}

func bindPacket(messageID uint64, bindDN, password string) *ber.Packet {
	bind := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindRequest, nil, "Bind Request")
	bind.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "Version"))
	bind.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, bindDN, "Name"))
	bind.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, password, "Password"))
	return encodeMessage(messageID, bind)
}

func saslExternalBindPacket(messageID uint64, bindDN, credential string) *ber.Packet {
	bind := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindRequest, nil, "Bind Request")
	bind.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "Version"))
	bind.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, bindDN, "Name"))
	sasl := ber.Encode(ber.ClassContext, ber.TypeConstructed, LDAPBindAuthSASL, nil, "SASL")
	sasl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "EXTERNAL", "Mechanism"))
	sasl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, credential, "Credentials"))
	bind.AppendChild(sasl)
	return encodeMessage(messageID, bind)
}

func extendedRequestPacket(messageID uint64, oid string, value []byte, includeValue bool) *ber.Packet {
	extended := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationExtendedRequest, nil, "Extended Request")
	extended.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, oid, "Request Name"))
	if includeValue {
		extended.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 1, string(value), "Request Value"))
	}
	return encodeMessage(messageID, extended)
}

func exchange(conn net.Conn, packet *ber.Packet) (*ber.Packet, error) {
	if _, err := conn.Write(packet.Bytes()); err != nil {
		return nil, err
	}
	return ber.ReadPacket(conn)
}

func parseBindResult(t *testing.T, packet *ber.Packet) LDAPResultCode {
	t.Helper()
	if len(packet.Children) < 2 || len(packet.Children[1].Children) < 1 {
		t.Fatalf("malformed Bind response: %#v", packet)
	}
	code, ok := packet.Children[1].Children[0].Value.(uint64)
	if !ok {
		t.Fatalf("malformed Bind result code: %#v", packet.Children[1].Children[0].Value)
	}
	return LDAPResultCode(code)
}

func parseExtendedResult(t *testing.T, packet *ber.Packet) extResult {
	t.Helper()
	if len(packet.Children) < 2 || packet.Children[1].Tag != ApplicationExtendedResponse {
		t.Fatalf("malformed Extended response: %#v", packet)
	}
	children := packet.Children[1].Children
	if len(children) < 3 {
		t.Fatalf("malformed Extended response result: %#v", children)
	}
	code, ok := children[0].Value.(uint64)
	if !ok {
		t.Fatalf("malformed Extended result code: %#v", children[0].Value)
	}
	result := extResult{resultCode: LDAPResultCode(code)}
	for _, child := range children[3:] {
		if child.ClassType != ber.ClassContext {
			continue
		}
		switch child.Tag {
		case 10:
			result.hasResponseName = true
			result.responseName = append([]byte(nil), child.Data.Bytes()...)
		case TagResponseValue:
			result.hasResponseValue = true
			result.responseValue = append([]byte(nil), child.Data.Bytes()...)
		}
	}
	return result
}

func startTestServerWithListener(t *testing.T, listener net.Listener) {
	t.Helper()

	server := NewServer()
	server.BindFunc("", extendedTestBinder{})
	server.ExtendedFunc("", whoAmIHandler{})

	done := make(chan error, 1)
	go func() {
		done <- server.Serve(listener)
	}()
	t.Cleanup(func() {
		close(server.Quit)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("LDAP server returned an error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("timed out waiting for the LDAP server to stop")
		}
	})
}

func startTestServer(t *testing.T) string {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	startTestServerWithListener(t, listener)
	return listener.Addr().String()
}

func dialTestServer(t *testing.T, address string) net.Conn {
	t.Helper()

	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatalf("failed to dial LDAP server: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("failed to set connection deadline: %v", err)
	}
	return conn
}

func exchangeWhoAmI(conn net.Conn) (extResult, error) {
	response, err := exchange(conn, extendedRequestPacket(2, testWhoAmIOID, nil, false))
	if err != nil {
		return extResult{}, err
	}
	if len(response.Children) < 2 || response.Children[1].Tag != ApplicationExtendedResponse {
		return extResult{}, fmt.Errorf("unexpected Extended response: %#v", response)
	}
	children := response.Children[1].Children
	if len(children) < 3 {
		return extResult{}, fmt.Errorf("malformed Extended response: %#v", response)
	}
	code, ok := children[0].Value.(uint64)
	if !ok {
		return extResult{}, fmt.Errorf("malformed Extended result code: %#v", children[0].Value)
	}
	result := extResult{resultCode: LDAPResultCode(code)}
	for _, child := range children[3:] {
		if child.ClassType != ber.ClassContext {
			continue
		}
		switch child.Tag {
		case 10:
			result.hasResponseName = true
			result.responseName = append([]byte(nil), child.Data.Bytes()...)
		case TagResponseValue:
			result.hasResponseValue = true
			result.responseValue = append([]byte(nil), child.Data.Bytes()...)
		}
	}
	return result, nil
}

func TestHandleExtendedRequestPreservesValue(t *testing.T) {
	tests := []struct {
		name         string
		includeValue bool
		value        []byte
	}{
		{name: "absent value", includeValue: false},
		{name: "empty value present", includeValue: true, value: []byte{}},
		{name: "non-empty value present", includeValue: true, value: []byte{0x00, 0x01, 'a', 'b'}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			recorder := &recordingExtender{
				response: ExtendedResponse{
					ResultCode:       LDAPResultSuccess,
					ResponseValue:    []byte("reply"),
					HasResponseValue: true,
				},
			}
			request := extendedRequestPacket(7, testWhoAmIOID, tc.value, tc.includeValue)
			response := HandleExtendedRequest(request.Children[1], testAliceDN, map[string]Extender{"": recorder}, nil)

			if recorder.calls != 1 {
				t.Fatalf("handler calls = %d, want 1", recorder.calls)
			}
			if recorder.got.RequestName != testWhoAmIOID {
				t.Errorf("RequestName = %q, want %q", recorder.got.RequestName, testWhoAmIOID)
			}
			if recorder.got.HasRequestValue != tc.includeValue {
				t.Errorf("HasRequestValue = %v, want %v", recorder.got.HasRequestValue, tc.includeValue)
			}
			if tc.includeValue && !bytes.Equal(recorder.got.RequestValue, tc.value) {
				t.Errorf("RequestValue = %v, want %v", recorder.got.RequestValue, tc.value)
			}
			if !tc.includeValue && len(recorder.got.RequestValue) != 0 {
				t.Errorf("RequestValue = %v, want no bytes", recorder.got.RequestValue)
			}
			if response.ResultCode != LDAPResultSuccess || !bytes.Equal(response.ResponseValue, []byte("reply")) || !response.HasResponseValue {
				t.Errorf("unexpected response: %#v", response)
			}
		})
	}
}

func TestHandleExtendedRequestMalformedOrHandlerError(t *testing.T) {
	t.Run("missing request name", func(t *testing.T) {
		recorder := &recordingExtender{response: ExtendedResponse{ResultCode: LDAPResultSuccess}}
		request := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationExtendedRequest, nil, "Extended Request")
		response := HandleExtendedRequest(request, "", map[string]Extender{"": recorder}, nil)
		if response.ResultCode != LDAPResultProtocolError || response.HasResponseValue {
			t.Errorf("unexpected response: %#v", response)
		}
		if recorder.calls != 0 {
			t.Errorf("handler calls = %d, want 0", recorder.calls)
		}
	})

	t.Run("too many request fields", func(t *testing.T) {
		recorder := &recordingExtender{response: ExtendedResponse{ResultCode: LDAPResultSuccess}}
		request := extendedRequestPacket(8, testWhoAmIOID, nil, false).Children[1]
		request.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 2, "extra", "Extra"))
		request.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 3, "extra2", "Extra2"))
		response := HandleExtendedRequest(request, "", map[string]Extender{"": recorder}, nil)
		if response.ResultCode != LDAPResultProtocolError || response.HasResponseValue {
			t.Errorf("unexpected response: %#v", response)
		}
		if recorder.calls != 0 {
			t.Errorf("handler calls = %d, want 0", recorder.calls)
		}
	})

	t.Run("handler error", func(t *testing.T) {
		recorder := &recordingExtender{
			response: ExtendedResponse{ResultCode: LDAPResultSuccess, ResponseValue: []byte("ignored"), HasResponseValue: true},
			err:      fmt.Errorf("handler failed"),
		}
		request := extendedRequestPacket(9, testWhoAmIOID, nil, false)
		response := HandleExtendedRequest(request.Children[1], "", map[string]Extender{"": recorder}, nil)
		if response.ResultCode != LDAPResultOperationsError || response.HasResponseValue {
			t.Errorf("unexpected response: %#v", response)
		}
	})
}

func TestEncodeExtendedResponse(t *testing.T) {
	tests := []struct {
		name      string
		response  ExtendedResponse
		wantCode  LDAPResultCode
		wantValue []byte
		hasValue  bool
	}{
		{
			name:      "success with value",
			response:  ExtendedResponse{ResultCode: LDAPResultSuccess, ResponseValue: []byte("dn:" + testAliceDN), HasResponseValue: true},
			wantCode:  LDAPResultSuccess,
			wantValue: []byte("dn:" + testAliceDN),
			hasValue:  true,
		},
		{
			name:      "success with empty value",
			response:  ExtendedResponse{ResultCode: LDAPResultSuccess, ResponseValue: []byte{}, HasResponseValue: true},
			wantCode:  LDAPResultSuccess,
			wantValue: []byte{},
			hasValue:  true,
		},
		{
			name:     "success without value",
			response: ExtendedResponse{ResultCode: LDAPResultSuccess},
			wantCode: LDAPResultSuccess,
		},
		{
			name:     "error suppresses value",
			response: ExtendedResponse{ResultCode: LDAPResultProtocolError, ResponseValue: []byte("must-not-leak"), HasResponseValue: true},
			wantCode: LDAPResultProtocolError,
			hasValue: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			encoded := encodeExtendedResponse(42, tc.response)
			decoded, err := ber.ReadPacket(bytes.NewReader(encoded.Bytes()))
			if err != nil {
				t.Fatalf("failed to decode encoded response: %v", err)
			}
			if id := decoded.Children[0].Value.(uint64); id != 42 {
				t.Errorf("message ID = %d, want 42", id)
			}
			result := parseExtendedResult(t, decoded)
			if result.resultCode != tc.wantCode {
				t.Errorf("resultCode = %d, want %d", result.resultCode, tc.wantCode)
			}
			if result.hasResponseName {
				t.Errorf("responseName must be absent, got %q", result.responseName)
			}
			if result.hasResponseValue != tc.hasValue {
				t.Errorf("hasResponseValue = %v, want %v", result.hasResponseValue, tc.hasValue)
			}
			if tc.hasValue && !bytes.Equal(result.responseValue, tc.wantValue) {
				t.Errorf("responseValue = %v, want %v", result.responseValue, tc.wantValue)
			}
		})
	}
}

func TestBindFailureClearsBoundDN(t *testing.T) {
	address := startTestServer(t)
	conn := dialTestServer(t, address)

	checkWhoAmI := func(want string) {
		t.Helper()
		response, err := exchange(conn, extendedRequestPacket(2, testWhoAmIOID, nil, false))
		if err != nil {
			t.Fatalf("WhoAmI failed: %v", err)
		}
		result := parseExtendedResult(t, response)
		if result.resultCode != LDAPResultSuccess {
			t.Fatalf("WhoAmI resultCode = %d, want success", result.resultCode)
		}
		if result.hasResponseName {
			t.Errorf("WhoAmI responseName must be absent, got %q", result.responseName)
		}
		if !result.hasResponseValue {
			t.Fatalf("WhoAmI responseValue must be present, including when empty")
		}
		if got := string(result.responseValue); got != want {
			t.Errorf("WhoAmI responseValue = %q, want %q", got, want)
		}
	}

	checkWhoAmI("")

	bindAndCheck := func(id uint64, dn, password string, wantCode LDAPResultCode) {
		t.Helper()
		response, err := exchange(conn, bindPacket(id, dn, password))
		if err != nil {
			t.Fatalf("Bind failed: %v", err)
		}
		if got := parseBindResult(t, response); got != wantCode {
			t.Fatalf("Bind resultCode = %d, want %d", got, wantCode)
		}
	}

	bindAndCheck(3, testAliceDN, "alice-password", LDAPResultSuccess)
	checkWhoAmI("dn:" + testAliceDN)

	bindAndCheck(4, testAliceDN, "wrong-password", LDAPResultInvalidCredentials)
	checkWhoAmI("")

	bindAndCheck(5, testBobDN, "bob-password", LDAPResultSuccess)
	checkWhoAmI("dn:" + testBobDN)

	bindAndCheck(6, "", "", LDAPResultSuccess)
	checkWhoAmI("")
}

func TestExtendedConcurrentConnections(t *testing.T) {
	address := startTestServer(t)

	const pairs = 10
	type client struct {
		conn net.Conn
		dn   string
	}
	clients := make([]client, 0, pairs*2)
	for i := 0; i < pairs; i++ {
		for _, tc := range []struct {
			dn       string
			password string
		}{
			{dn: testAliceDN, password: "alice-password"},
			{dn: testBobDN, password: "bob-password"},
		} {
			conn := dialTestServer(t, address)
			response, err := exchange(conn, bindPacket(1, tc.dn, tc.password))
			if err != nil {
				t.Fatalf("Bind failed: %v", err)
			}
			if got := parseBindResult(t, response); got != LDAPResultSuccess {
				t.Fatalf("Bind resultCode = %d, want success", got)
			}
			clients = append(clients, client{conn: conn, dn: tc.dn})
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, len(clients))
	for _, c := range clients {
		wg.Add(1)
		go func(c client) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				result, err := exchangeWhoAmI(c.conn)
				if err != nil {
					errCh <- err
					return
				}
				if result.resultCode != LDAPResultSuccess {
					errCh <- fmt.Errorf("WhoAmI resultCode = %d, want success", result.resultCode)
					return
				}
				if !result.hasResponseValue || result.hasResponseName {
					errCh <- fmt.Errorf("unexpected WhoAmI response fields: %#v", result)
					return
				}
				if got, want := string(result.responseValue), "dn:"+c.dn; got != want {
					errCh <- fmt.Errorf("WhoAmI responseValue = %q, want %q", got, want)
					return
				}
			}
		}(c)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

func TestSASLExternalWhoAmI(t *testing.T) {
	serverCert, err := tls.LoadX509KeyPair("tests/cert_server.pem", "tests/cert_server.key")
	if err != nil {
		t.Fatalf("failed to load server certificate: %v", err)
	}
	clientCert, err := tls.LoadX509KeyPair("tests/cert_client.pem", "tests/cert_client.key")
	if err != nil {
		t.Fatalf("failed to load client certificate: %v", err)
	}
	caPEM, err := os.ReadFile("tests/ca.pem")
	if err != nil {
		t.Fatalf("failed to read CA certificate: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatalf("failed to parse CA certificate")
	}

	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequestClientCert,
	})
	if err != nil {
		t.Fatalf("failed to listen with TLS: %v", err)
	}
	startTestServerWithListener(t, listener)

	conn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
		RootCAs:      roots,
		ServerName:   "server",
		Certificates: []tls.Certificate{clientCert},
	})
	if err != nil {
		t.Fatalf("failed to dial TLS server: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("failed to set connection deadline: %v", err)
	}

	credential := "dn:" + testSASLDN
	response, err := exchange(conn, saslExternalBindPacket(1, "", credential))
	if err != nil {
		t.Fatalf("SASL EXTERNAL Bind failed: %v", err)
	}
	if got := parseBindResult(t, response); got != LDAPResultSuccess {
		t.Fatalf("SASL EXTERNAL Bind resultCode = %d, want success", got)
	}

	whoAmIResponse, err := exchange(conn, extendedRequestPacket(2, testWhoAmIOID, nil, false))
	if err != nil {
		t.Fatalf("WhoAmI failed: %v", err)
	}
	result := parseExtendedResult(t, whoAmIResponse)
	if result.resultCode != LDAPResultSuccess {
		t.Fatalf("WhoAmI resultCode = %d, want success", result.resultCode)
	}
	if !result.hasResponseValue || result.hasResponseName {
		t.Fatalf("unexpected WhoAmI response fields: %#v", result)
	}
	if got, want := string(result.responseValue), "dn:"+testSASLDN; got != want {
		t.Errorf("WhoAmI responseValue = %q, want %q", got, want)
	}
}
