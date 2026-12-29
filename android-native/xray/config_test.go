package umirayxray

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"

	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
)

const managed = `{
  "inbounds": [{"tag":"tun-in","protocol":"tun","settings":{"name":"tun0","mtu":1500}},
               {"tag":"mixed-in","protocol":"mixed","port":19880,"listen":"127.0.0.1"}],
  "outbounds": [{"tag":"umiray.block","protocol":"blackhole"},
                {"tag":"umiray.42.node.alpha","protocol":"freedom"},
                {"tag":"umiray.42.node.beta","protocol":"freedom"},
                {"tag":"provider","protocol":"freedom"}],
  "routing": {
    "rules":[{"type":"field","inboundTag":["tun-in"],"balancerTag":"umiray.42.live"}],
    "balancers":[
      {"tag":"umiray.42.live","selector":["umiray.42.node."],"fallbackTag":"umiray.42.node.alpha"},
      {"tag":"umiray.42.probe","selector":["umiray.42.node."],"fallbackTag":"umiray.42.node.alpha"},
      {"tag":"third-party","selector":["provider"]}
    ]
  }
}`

func TestManagedConfigAndBootstrap(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(platform.AssetLocation, "original")
	compiled, plan, err := load(managed, dir, 42)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.targets) != 2 || plan.targets["node_beta"] != "umiray.42.node.beta" ||
		len(plan.groupTags) != 2 || plan.groupTags["probe"] != "umiray.42.probe" {
		t.Fatalf("unexpected session targets: %+v", plan)
	}

	instance, err := core.New(compiled)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	for _, group := range plan.groupTags {
		if err := instance.Router.SetOverrideTarget(group, plan.block); err != nil {
			t.Fatal(err)
		}
		if value, err := instance.Router.GetOverrideTarget(group); err != nil || value != "umiray.block" {
			t.Fatalf("initial override %q, err=%v", value, err)
		}
	}
	if value, err := instance.Router.GetOverrideTarget("third-party"); err != nil || value != "" {
		t.Fatalf("provider override %q, err=%v", value, err)
	}
	template := strings.ReplaceAll(managed, "umiray.42.", "umiray.SESSION.")
	if _, _, err := load(template, dir, 0); err != nil {
		t.Fatalf("template validation failed: %v", err)
	}
}

func TestRejectUnsafeSessionConfig(t *testing.T) {
	dir := t.TempDir()
	for name, config := range map[string]string{
		"environment":   strings.Replace(managed, "{", `{"Env":{"xray.tun.fd":"0"},`, 1),
		"control API":   strings.Replace(managed, "{", `{"api":{},`, 1),
		"external bind": strings.Replace(managed, "127.0.0.1", "0.0.0.0", 1),
		"other session": strings.ReplaceAll(managed, "umiray.42.", "umiray.41."),
		"bad selector":  strings.Replace(managed, `"selector":["umiray.42.node."]`, `"selector":["provider"]`, 1),
		"auto binding":  strings.Replace(managed, `"mtu":1500`, `"mtu":1500,"autoSystemRoutingTable":["0.0.0.0/0"]`, 1),
		"missing TUN":   strings.Replace(managed, `{"tag":"tun-in","protocol":"tun","settings":{"name":"tun0","mtu":1500}},`, "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := prepare(config, dir, 42); err == nil {
				t.Fatal("invalid configuration reached Xray")
			}
		})
	}
}

func TestListenerProtectionRejection(t *testing.T) {
	deny := true
	if err := internet.RegisterListenerController(func(string, string, syscall.RawConn) error {
		if deny {
			return errors.New("test rejected socket protection")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { deny = false }()
	ctx := context.Background()
	addr := net.IPv4(127, 0, 0, 1)
	if listener, err := internet.ListenSystemTCP(ctx, &net.TCPAddr{IP: addr}, nil); err == nil {
		listener.Close()
		t.Fatal("TCP listener opened after protection was rejected")
	}
	if listener, err := internet.ListenSystemUDP(ctx, &net.UDPAddr{IP: addr}, nil); err == nil {
		listener.Close()
		t.Fatal("UDP listener opened after protection was rejected")
	}
	deny = false
	listener, err := internet.ListenSystemTCP(ctx, &net.TCPAddr{IP: addr}, nil)
	if err != nil {
		t.Fatalf("TCP listener failed with protection: %v", err)
	}
	listener.Close()
	packet, err := internet.ListenSystemUDP(ctx, &net.UDPAddr{IP: addr}, nil)
	if err != nil {
		t.Fatalf("UDP listener failed with protection: %v", err)
	}
	packet.Close()
}
