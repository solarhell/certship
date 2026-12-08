package acme

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/miekg/dns"
)

// 两个阶段都会改写 lego 的进程级 DNS client，放在同一个测试里串行执行。
func TestResolverLeases(t *testing.T) {
	t.Parallel()
	original := dns01.DefaultClient()
	t.Cleanup(func() { dns01.SetDefaultClient(original) })

	synctest.Test(t, func(t *testing.T) {
		checkLeaseSerialization(t)
	})
	checkLeaseUsesConfiguredResolver(t)
}

// checkLeaseSerialization：相同配置可并发持有；切换配置必须等旧租约全部归还。
func checkLeaseSerialization(t *testing.T) {
	t.Helper()
	first := []string{"192.0.2.1:53"}
	second := []string{"192.0.2.2:53"}
	var leases resolverLeases
	releaseFirst, err := leases.acquire(t.Context(), first)
	if err != nil {
		t.Fatal(err)
	}
	client := dns01.DefaultClient()
	releaseConcurrent, err := leases.acquire(t.Context(), first)
	if err != nil {
		t.Fatalf("same resolver configuration must allow concurrent issuance: %v", err)
	}
	if dns01.DefaultClient() != client {
		t.Error("concurrent issuance replaced the active DNS client")
	}
	releaseFirst()

	waitCtx, stopWaiting := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stopWaiting()
	if release, waitErr := leases.acquire(waitCtx, second); waitErr == nil {
		release()
		t.Error("resolver switched while an issuance was still active")
	} else if !errors.Is(waitErr, context.DeadlineExceeded) {
		t.Errorf("unexpected resolver wait error: %v", waitErr)
	}
	if dns01.DefaultClient() != client {
		t.Error("canceled configuration switch changed the active DNS client")
	}

	// A waiter for the new configuration must wake after the final old lease ends.
	type result struct {
		release func()
		err     error
	}
	ready := make(chan result, 1)
	go func() {
		release, acquireErr := leases.acquire(t.Context(), second)
		ready <- result{release: release, err: acquireErr}
	}()
	synctest.Wait()
	select {
	case <-ready:
		t.Fatal("new configuration acquired before the old lease was released")
	default:
	}
	releaseConcurrent()
	r := <-ready
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.release()
	if dns01.DefaultClient() == client {
		t.Error("new configuration did not replace the DNS client")
	}
}

// checkLeaseUsesConfiguredResolver：持有租约期间，全局 DNS client 确实查询该配置的解析器。
func checkLeaseUsesConfiguredResolver(t *testing.T) {
	t.Helper()
	var leases resolverLeases
	for _, zone := range []string{"first.invalid.", "second.invalid."} {
		addr := startSOAResolver(t, zone)
		release, err := leases.acquire(t.Context(), []string{addr})
		if err != nil {
			t.Fatal(err)
		}
		got, err := dns01.DefaultClient().FindZoneByFqdn(t.Context(), "host."+zone)
		release()
		if err != nil || got != zone {
			t.Fatalf("issuance did not use its configured resolver: %q, %v", got, err)
		}
	}
}

func startSOAResolver(t *testing.T, zone string) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	server := new(dns.Server)
	server.PacketConn = conn
	server.NotifyStartedFunc = func() { close(started) }
	server.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg).SetReply(req)
		if req.Question[0].Qtype == dns.TypeSOA {
			resp.Answer = []dns.RR{&dns.SOA{
				Hdr:     dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 0, Rdlength: 0},
				Ns:      "ns." + zone,
				Mbox:    "hostmaster." + zone,
				Serial:  1,
				Refresh: 0,
				Retry:   0,
				Expire:  0,
				Minttl:  0,
			}}
		}
		_ = w.WriteMsg(resp)
	})
	go func() {
		if serveErr := server.ActivateAndServe(); serveErr != nil {
			t.Errorf("DNS server failed: %v", serveErr)
		}
	}()
	<-started
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String()
}
