package alidns_test

import (
	"context"
	"net"
	"slices"
	"testing"

	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/miekg/dns"

	"github.com/solarhell/certship/internal/alidns"
)

// startDNSServer 在本机 UDP 端口上启动一个权威 DNS fixture，返回其地址。
func startDNSServer(t *testing.T, soaNS string, nameservers ...string) string {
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
		switch req.Question[0].Qtype {
		case dns.TypeSOA:
			resp.Answer = []dns.RR{&dns.SOA{
				Hdr:     header(dns.TypeSOA),
				Ns:      soaNS,
				Mbox:    "hostmaster.example.invalid.",
				Serial:  1,
				Refresh: 0,
				Retry:   0,
				Expire:  0,
				Minttl:  0,
			}}
		case dns.TypeNS:
			for _, ns := range nameservers {
				resp.Answer = append(resp.Answer, &dns.NS{Hdr: header(dns.TypeNS), Ns: ns})
			}
		default:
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

func header(rrtype uint16) dns.RR_Header {
	return dns.RR_Header{Name: "example.invalid.", Rrtype: rrtype, Class: dns.ClassINET, Ttl: 0, Rdlength: 0}
}

func TestInspectZoneUsesConfiguredResolver(t *testing.T) {
	t.Parallel()
	addr := startDNSServer(t, "dns1.hichina.com.", "dns1.hichina.com.")
	original := dns01.DefaultClient()
	zone, aliyun, err := alidns.InspectZone(t.Context(), "host.example.invalid", []string{addr})
	if err != nil || zone != "example.invalid" || !aliyun {
		t.Fatalf("InspectZone() = %q, %v, %v", zone, aliyun, err)
	}
	if dns01.DefaultClient() != original {
		t.Fatal("zone inspection changed the global issuance DNS client")
	}
}

func TestInspectZoneDetailsNormalizesAndDetectsExternalNS(t *testing.T) {
	t.Parallel()
	addr := startDNSServer(t, "dana.ns.cloudflare.com.",
		"Zed.NS.Cloudflare.COM.", "aria.ns.cloudflare.com.", "aria.ns.cloudflare.com.")

	info, err := alidns.InspectZoneDetails(t.Context(), "Sub.Example.Invalid", []string{addr})
	if err != nil {
		t.Fatalf("InspectZoneDetails() error = %v", err)
	}
	if info.Zone != "example.invalid" || info.AliyunNS {
		t.Fatalf("unexpected zone info: %+v", info)
	}
	wantNS := []string{"aria.ns.cloudflare.com", "zed.ns.cloudflare.com"}
	if !slices.Equal(info.Nameservers, wantNS) {
		t.Fatalf("Nameservers = %v, want %v", info.Nameservers, wantNS)
	}
}

func TestInspectZoneDetailsDetectsPaidAliyunNS(t *testing.T) {
	t.Parallel()
	addr := startDNSServer(t, "ns1.alidns.com.", "ns1.alidns.com.", "ns2.alidns.com.")
	info, err := alidns.InspectZoneDetails(t.Context(), "host.example.invalid", []string{addr})
	if err != nil || !info.AliyunNS {
		t.Fatalf("InspectZoneDetails() = %+v, %v", info, err)
	}
}

func TestInspectZoneDetailsWithoutNSRecords(t *testing.T) {
	t.Parallel()
	addr := startDNSServer(t, "dns1.hichina.com.")
	info, err := alidns.InspectZoneDetails(t.Context(), "host.example.invalid", []string{addr})
	if err == nil || info.Zone != "example.invalid" {
		t.Fatalf("missing NS records must be an error with zone kept: %+v, %v", info, err)
	}
}

func TestInspectZoneCanceled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := alidns.InspectZone(ctx, "host.example.invalid", []string{"127.0.0.1:1"}); err == nil {
		t.Fatal("expected canceled DNS lookup to fail")
	}
}
