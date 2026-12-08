package platform

import (
	"runtime"
	"testing"
)

func TestSelectedBackendRuntimeDescription(t *testing.T) {
	var tests []struct {
		name    string
		backend Backend
		want    BackendDescription
	}
	switch runtime.GOOS {
	case "linux":
		tests = []struct {
			name    string
			backend Backend
			want    BackendDescription
		}{
			{name: "kernel", backend: Native(), want: BackendDescription{Name: "linux-kernel", WireGuardEngine: "kernel", STUNSocket: "ephemeral-port-probe"}},
			{name: "userspace", backend: Userspace(), want: BackendDescription{Name: "linux-wireguard-go", WireGuardEngine: "userspace", STUNSocket: "shared-wireguard-socket"}},
		}
	case "darwin":
		auto, err := SelectEngine("auto", Native())
		if err != nil {
			t.Fatal(err)
		}
		userspace, err := SelectEngine("userspace", Native())
		if err != nil {
			t.Fatal(err)
		}
		tests = []struct {
			name    string
			backend Backend
			want    BackendDescription
		}{
			{name: "default", backend: auto, want: BackendDescription{Name: "macos-wireguard-go-default", WireGuardEngine: "userspace", STUNSocket: "listen-port-probe"}},
			{name: "userspace", backend: userspace, want: BackendDescription{Name: "macos-wireguard-go-stun-bind", WireGuardEngine: "userspace", STUNSocket: "shared-wireguard-socket"}},
		}
	case "windows":
		tests = []struct {
			name    string
			backend Backend
			want    BackendDescription
		}{
			{name: "kernel", backend: Native(), want: BackendDescription{Name: "windows-wireguardnt", WireGuardEngine: "kernel", STUNSocket: "ephemeral-port-probe"}},
			{name: "userspace", backend: Userspace(), want: BackendDescription{Name: "windows-wintun-wireguard-go", WireGuardEngine: "userspace", STUNSocket: "shared-wireguard-socket"}},
		}
	case "android":
		userspace, err := SelectEngine("userspace", AndroidVPN())
		if err != nil {
			t.Fatal(err)
		}
		tests = []struct {
			name    string
			backend Backend
			want    BackendDescription
		}{
			{name: "app-owned", backend: AndroidVPN(), want: BackendDescription{Name: "android-vpn-app-gobackend", WireGuardEngine: "userspace", STUNSocket: "unavailable"}},
			{name: "userspace", backend: userspace, want: BackendDescription{Name: "android-vpn-wireguard-go", WireGuardEngine: "userspace", STUNSocket: "shared-wireguard-socket"}},
		}
	default:
		t.Fatalf("unsupported test platform %q", runtime.GOOS)
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := DescribeBackend(test.backend); got != test.want {
				t.Fatalf("DescribeBackend() = %+v, want %+v", got, test.want)
			}
		})
	}
}
