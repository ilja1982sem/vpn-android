package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const sample = `{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"192.0.2.1","port":443,"users":[{"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}]}]},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"192.0.2.1","allowInsecure":false},"xhttpSettings":{"path":"/vpn/","mode":"packet-up"}}}]}`

func TestConfig(t *testing.T) {
	b, ip, e := config([]byte(sample))
	if e != nil || ip != "192.0.2.1" {
		t.Fatal(e)
	}
	var c obj
	if json.Unmarshal(b, &c) != nil {
		t.Fatal("json")
	}
	for _, o := range array(c["outbounds"]) {
		if object(o)["protocol"] == "freedom" {
			t.Fatal("direct outbound")
		}
	}
	if !strings.Contains(string(b), `"misconfigtun"`) || !strings.Contains(string(b), `"rouge-doh"`) {
		t.Fatal("protection config")
	}
}
func TestRejectInsecure(t *testing.T) {
	for _, s := range []string{strings.Replace(sample, `"allowInsecure":false`, `"allowInsecure":true`, 1), strings.Replace(sample, `"security":"tls"`, `"security":"none"`, 1), strings.Replace(sample, `"port":443`, `"port":80`, 1), `{}`} {
		if _, _, e := config([]byte(s)); e == nil {
			t.Fatal("accepted invalid profile")
		}
	}
}

func TestPrivateBuildProfile(t *testing.T) {
	b, e := os.ReadFile("profile.json")
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = config(b); e != nil {
		t.Fatal(e)
	}
}

func TestSplitIsExplicitAndFullRemainsDefault(t *testing.T) {
	full, _, e := config([]byte(sample))
	if e != nil {
		t.Fatal(e)
	}
	split, _, e := configMode([]byte(sample), false)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(full), `"freedom"`) || !strings.Contains(string(split), `"freedom"`) {
		t.Fatal("mode isolation")
	}
	var c obj
	if json.Unmarshal(split, &c) != nil {
		t.Fatal("json")
	}
	rules := array(object(c["routing"])["rules"])
	if object(rules[0])["outboundTag"] != "proxy" || object(rules[1])["outboundTag"] != "direct" || object(rules[len(rules)-1])["outboundTag"] != "proxy" {
		t.Fatal("split DNS and fallback")
	}
	if !strings.Contains(string(split), "domain:google.ru") || !strings.Contains(string(split), "domain:ru") {
		t.Fatal("domain policy")
	}
}

func TestTransportModesOnlyChangeMode(t *testing.T) {
	for _, full := range []bool{true, false} {
		baseline, _, err := configTransport([]byte(sample), full, "packet-up")
		if err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"packet-up", "stream-up", "stream-one", "invalid", ""} {
			b, ip, err := configTransport([]byte(sample), full, mode)
			if err != nil || ip != "192.0.2.1" {
				t.Fatal(err)
			}
			want := transportMode(mode)
			if !strings.Contains(string(b), `"mode": "`+want+`"`) {
				t.Fatal(mode)
			}
			if strings.Replace(string(b), `"mode": "`+want+`"`, `"mode": "packet-up"`, 1) != string(baseline) {
				t.Fatal("unrelated config change", mode)
			}
		}
	}
}

func TestActivatedProfileNeverFallsBack(t *testing.T) {
	for _, id := range []string{"", "invalid", "00000000-0000-0000-0000-000000000000"} {
		if _, e := activatedProfile([]byte(sample), id); e == nil {
			t.Fatal("missing or invalid identity accepted")
		}
	}
	id := "22222222-2222-4222-8222-222222222222"
	raw, e := activatedProfile([]byte(sample), id)
	if e != nil {
		t.Fatal(e)
	}
	b, _, e := config(raw)
	if e != nil || !strings.Contains(string(b), id) || strings.Contains(string(b), "11111111-1111-4111-8111-111111111111") {
		t.Fatal("runtime profile did not exclusively use the personal UUID", e)
	}
}
