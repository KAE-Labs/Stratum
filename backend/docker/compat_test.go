package docker

import (
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
)

// Rollback snapshots stored in the database outlive SDK upgrades, so a spec
// written by the previous Docker SDK (v28) must load without losing settings.
func TestRecreateSpec_LoadsV28Snapshot(t *testing.T) {
	raw, err := os.ReadFile("testdata/recreate_spec_v28.json")
	if err != nil {
		t.Fatal(err)
	}
	var spec RecreateSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("decode: %v", err)
	}
	again, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	var want, got map[string]any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(again, &got); err != nil {
		t.Fatal(err)
	}
	// The current SDK omits a null OnBuild; it carries no setting.
	delete(want["config"].(map[string]any), "OnBuild")
	if !reflect.DeepEqual(want, got) {
		t.Errorf("snapshot changed on reload:\nwant %v\ngot  %v", want, got)
	}
}

func TestMapPorts(t *testing.T) {
	got := mapPorts(container.InspectResponse{NetworkSettings: &container.NetworkSettings{
		Ports: network.PortMap{
			network.MustParsePort("80/tcp"): {
				{HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: "8080"},
				{HostPort: "8081"}, // no host IP reported
			},
			network.MustParsePort("53/udp"): nil, // exposed, not published
		},
	}})
	want := []PortBinding{
		{ContainerPort: 80, Protocol: "tcp", HostIP: "127.0.0.1", HostPort: 8080},
		{ContainerPort: 80, Protocol: "tcp", HostIP: "", HostPort: 8081},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("mapPorts = %+v, want %+v", got, want)
	}
}

func TestMapNetwork_UnsetAddressesAreEmpty(t *testing.T) {
	n := network.Inspect{Containers: map[string]network.EndpointResource{"c1": {Name: "web"}}}
	n.IPAM.Config = []network.IPAMConfig{{}}
	got := mapNetwork(n)
	if got.Subnet != "" || got.Gateway != "" || got.Endpoints[0].IPv4Address != "" {
		t.Errorf("unset addresses should be empty, got %+v", got)
	}
}
