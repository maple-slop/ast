package tools

import (
	"reflect"
	"testing"
)

func TestParseAmassLine(t *testing.T) {
	cases := map[string][]string{
		"example.com (FQDN) --> node --> api.example.com (FQDN)":          {"example.com", "api.example.com"},
		"example.com (FQDN) --> ns_record --> ns1.dnsprovider.net (FQDN)": {"example.com"},
		"api.example.com (FQDN) --> a_record --> 192.0.2.1 (IPAddress)":   {"api.example.com"},
		"15169 (ASN) --> announces --> 172.253.63.0/24 (Netblock)":        nil,
		"Dev.Example.com.": {"dev.example.com"},
		"notexample.com (FQDN) --> node --> x.notexample.com (FQDN)": nil,
	}
	for line, want := range cases {
		if got := ParseAmassLine(line, "example.com"); !reflect.DeepEqual(got, want) {
			t.Errorf("ParseAmassLine(%q) = %v, want %v", line, got, want)
		}
	}
}
