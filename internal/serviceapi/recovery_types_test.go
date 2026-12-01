package serviceapi

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPeerPathReportMarshalsObservedEndpoint(t *testing.T) {
	encoded, err := json.Marshal(PeerPathReport{PeerID: "home-nucbox5", ObservedEndpoint: "89.134.15.107:64119"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"observed_endpoint":"89.134.15.107:64119"`) {
		t.Fatalf("peer path report omitted observed endpoint: %s", encoded)
	}

	encoded, err = json.Marshal(PeerPathReport{PeerID: "home-nucbox5"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"observed_endpoint"`) {
		t.Fatalf("peer path report included an empty observed endpoint: %s", encoded)
	}
}
