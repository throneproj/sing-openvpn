package test

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	. "github.com/sagernet/sing-openvpn"
)

func TestTLSClientQueryCredentialsWithNoCache(t *testing.T) {
	t.Parallel()
	listenAddress := reserveListenAddressForProtocol(t, "udp")
	credentialEvents := make(chan observedAuthCredentials, 16)

	serverContext, cancelServerContext := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancelServerContext()
	server, err := NewServer(ServerOptions{
		NewOutboundQueue: newTestOutboundQueue,
		Context:          serverContext,
		Mode:             ModeTLS,
		Transport:        ServerTransportOptions{ListenAddress: listenAddress, Protocol: "udp"},
		TLS: ServerTLSOptions{
			CertificateAuthority: Material{Path: filepath.Join("testdata", "openvpn", "pki", "ca.crt")},
			Certificate:          Material{Path: filepath.Join("testdata", "openvpn", "pki", "server.crt")},
			Key:                  Material{Path: filepath.Join("testdata", "openvpn", "pki", "server.key")},
		},
		Authentication: ServerAuthenticationOptions{Authenticator: func(_ context.Context, username string, password string) error {
			select {
			case credentialEvents <- observedAuthCredentials{username: username, password: password}:
			default:
			}
			if username == "test-user" && (password == "code-1" || password == "code-2") {
				return nil
			}
			return ErrAuthenticationFailed
		}},
		Timing: ServerTimingOptions{RenegotiationInterval: 2 * time.Second},
		Tunnel: ServerTunnelOptions{
			AddressPools: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")},
			Topology:     "subnet",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	err = server.Start()
	if err != nil {
		t.Fatal(err)
	}

	clientContext, cancelClientContext := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancelClientContext()
	client, err := NewClient(ClientOptions{
		Context:   clientContext,
		Mode:      ModeTLS,
		Transport: clientTransportOptions(t, listenAddress, "udp"),
		TLS: ClientTLSOptions{
			CertificateAuthority: Material{Path: filepath.Join("testdata", "openvpn", "pki", "ca.crt")},
			Certificate:          Material{Path: filepath.Join("testdata", "openvpn", "pki", "client.crt")},
			Key:                  Material{Path: filepath.Join("testdata", "openvpn", "pki", "client.key")},
		},
		Authentication: ClientAuthenticationOptions{
			Username:         "test-user",
			NoCache:          true,
			QueryCredentials: true,
		},
		Pull: ClientPullOptions{Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	err = client.Start()
	if err != nil {
		t.Fatal(err)
	}

	initial := waitForChallengeMatching(t, client, "initial credentials", 10*time.Second, func(candidate Challenge) bool {
		return candidate.Kind == ChallengeCredentials
	})
	if initial.Username != "test-user" || initial.PreviousError != "" {
		t.Fatalf("unexpected initial credentials challenge: %+v", initial)
	}
	err = client.CompleteChallenge(initial.ID, ChallengeResponse{Password: "rejected"})
	if err != nil {
		t.Fatal(err)
	}
	waitForObservedCredentials(t, credentialEvents, "test-user", "rejected", 10*time.Second)

	retry := waitForChallengeMatching(t, client, "rejected credentials retry", 20*time.Second, func(candidate Challenge) bool {
		return candidate.Kind == ChallengeCredentials && candidate.ID != initial.ID
	})
	if retry.Username != "test-user" || retry.PreviousError == "" {
		t.Fatalf("unexpected retried credentials challenge: %+v", retry)
	}
	err = client.CompleteChallenge(retry.ID, ChallengeResponse{Password: "code-1"})
	if err != nil {
		t.Fatal(err)
	}
	waitForObservedCredentials(t, credentialEvents, "test-user", "code-1", 10*time.Second)
	waitForClientReady(t, client, 10*time.Second)

	renegotiation := waitForChallengeMatching(t, client, "renegotiation credentials", 30*time.Second, func(candidate Challenge) bool {
		return candidate.Kind == ChallengeCredentials && candidate.ID != retry.ID
	})
	if renegotiation.PreviousError != "" {
		t.Fatalf("unexpected renegotiation credentials challenge: %+v", renegotiation)
	}
	err = client.CompleteChallenge(renegotiation.ID, ChallengeResponse{Username: "test-user", Password: "code-2"})
	if err != nil {
		t.Fatal(err)
	}
	waitForObservedCredentials(t, credentialEvents, "test-user", "code-2", 10*time.Second)
	err = tryEchoClientThroughServer(client, server, []byte("post-reneg"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
}
