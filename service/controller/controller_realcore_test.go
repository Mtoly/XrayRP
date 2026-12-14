package controller_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/app/mydispatcher"
	_ "github.com/Mtoly/XrayRP/cmd/distro/all"
	"github.com/Mtoly/XrayRP/service/controller"
)

type realCorePanelClient struct {
	node    api.NodeInfo
	users   []api.UserInfo
	userErr error
}

func (c *realCorePanelClient) Describe() api.ClientInfo {
	return api.ClientInfo{APIHost: "http://127.0.0.1", NodeID: c.node.NodeID, NodeType: c.node.NodeType}
}
func (c *realCorePanelClient) GetNodeInfo() (*api.NodeInfo, error) {
	node := c.node
	return &node, nil
}
func (c *realCorePanelClient) GetUserList() (*[]api.UserInfo, error) {
	if c.userErr != nil {
		return nil, c.userErr
	}
	users := append([]api.UserInfo(nil), c.users...)
	return &users, nil
}
func (*realCorePanelClient) GetNodeRule() (*[]api.DetectRule, error) {
	rules := []api.DetectRule{}
	return &rules, nil
}
func (*realCorePanelClient) ReportNodeStatus(*api.NodeStatus) error        { return nil }
func (*realCorePanelClient) ReportNodeOnlineUsers(*[]api.OnlineUser) error { return nil }
func (*realCorePanelClient) ReportUserTraffic(*[]api.UserTraffic) error    { return nil }
func (*realCorePanelClient) ReportIllegal(*[]api.DetectResult) error       { return nil }

func TestControllerRealCoreCanAddRemoveAndReAddSameNode(t *testing.T) {
	server := newRealControllerCore(t)
	port := reserveLoopbackPort(t)
	client := &realCorePanelClient{
		node: api.NodeInfo{
			NodeType:          "Socks",
			NodeID:            901,
			Port:              uint32(port),
			TransportProtocol: "tcp",
		},
		users: []api.UserInfo{{UID: 1, Email: "real-core@example.test", UUID: "real-core-user"}},
	}
	config := &controller.Config{
		ListenIP:       "127.0.0.1",
		SendIP:         "0.0.0.0",
		UpdatePeriodic: 3600,
		DisableGetRule: true,
	}

	first := controller.New(server, client, config, "test")
	if err := first.Start(); err != nil {
		t.Fatalf("first Start() error = %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("first Close() error = %v", err)
	}

	second := controller.New(server, client, config, "test")
	if err := second.Start(); err != nil {
		t.Fatalf("re-add Start() error = %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
}

func TestControllerRealCoreSuspendsEmptyHTTPAndRecovers(t *testing.T) {
	server := newRealControllerCore(t)
	port := reserveLoopbackPort(t)
	client := &realCorePanelClient{
		node: api.NodeInfo{NodeType: "HTTP", NodeID: 902, Port: uint32(port), TransportProtocol: "tcp"},
	}
	config := &controller.Config{
		ListenIP:       "127.0.0.1",
		SendIP:         "0.0.0.0",
		UpdatePeriodic: 3600,
		DisableGetRule: true,
	}
	ctrl := controller.New(server, client, config, "test")
	if err := ctrl.Start(); err != nil {
		t.Fatalf("Start() with initial empty list error = %v", err)
	}
	defer func() {
		if err := ctrl.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	}()
	waitForLoopbackPort(t, port, false)

	if err := ctrl.SyncUsersForTest(context.Background()); err != nil {
		t.Fatalf("repeated empty sync error = %v", err)
	}
	waitForLoopbackPort(t, port, false)

	client.users = []api.UserInfo{{UID: 1, Email: "http@example.test", UUID: "http-user"}}
	if err := ctrl.SyncUsersForTest(context.Background()); err != nil {
		t.Fatalf("recovery sync error = %v", err)
	}
	waitForLoopbackPort(t, port, true)

	client.userErr = errors.New("panel unavailable")
	if err := ctrl.SyncUsersForTest(context.Background()); err == nil {
		t.Fatal("sync error while listening = nil, want failure")
	}
	waitForLoopbackPort(t, port, true)

	client.userErr = nil
	client.users = nil
	if err := ctrl.SyncUsersForTest(context.Background()); err != nil {
		t.Fatalf("empty sync error = %v", err)
	}
	waitForLoopbackPort(t, port, false)

	client.userErr = errors.New("panel unavailable")
	if err := ctrl.SyncUsersForTest(context.Background()); err == nil {
		t.Fatal("sync error while suspended = nil, want failure")
	}
	waitForLoopbackPort(t, port, false)

	client.userErr = nil
	client.users = []api.UserInfo{{UID: 1, Email: "http@example.test", UUID: "http-user"}}
	if err := ctrl.SyncUsersForTest(context.Background()); err != nil {
		t.Fatalf("final recovery sync error = %v", err)
	}
	waitForLoopbackPort(t, port, true)
}

func TestControllerRealCoreSuspendsEmptySocksAndRecovers(t *testing.T) {
	server := newRealControllerCore(t)
	port := reserveLoopbackPort(t)
	client := &realCorePanelClient{
		node: api.NodeInfo{NodeType: "Socks", NodeID: 903, Port: uint32(port), TransportProtocol: "tcp"},
	}
	config := &controller.Config{
		ListenIP:       "127.0.0.1",
		SendIP:         "0.0.0.0",
		UpdatePeriodic: 3600,
		DisableGetRule: true,
	}
	ctrl := controller.New(server, client, config, "test")
	if err := ctrl.Start(); err != nil {
		t.Fatalf("Start() with initial empty list error = %v", err)
	}
	defer func() {
		if err := ctrl.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	}()
	waitForLoopbackPort(t, port, false)

	if err := ctrl.SyncUsersForTest(context.Background()); err != nil {
		t.Fatalf("repeated empty sync error = %v", err)
	}
	waitForLoopbackPort(t, port, false)

	client.users = []api.UserInfo{{UID: 1, Email: "socks@example.test", UUID: "socks-user"}}
	if err := ctrl.SyncUsersForTest(context.Background()); err != nil {
		t.Fatalf("recovery sync error = %v", err)
	}
	waitForLoopbackPort(t, port, true)
	if err := socks5PasswordAuth(port, "socks-user", "socks-user"); err != nil {
		t.Fatalf("credential auth after recovery error = %v", err)
	}
	if err := socks5PasswordAuth(port, "wrong", "wrong"); err == nil {
		t.Fatal("wrong credentials accepted")
	}

	client.users = nil
	if err := ctrl.SyncUsersForTest(context.Background()); err != nil {
		t.Fatalf("empty sync error = %v", err)
	}
	waitForLoopbackPort(t, port, false)

	client.users = []api.UserInfo{{UID: 1, Email: "socks@example.test", UUID: "socks-user"}}
	if err := ctrl.SyncUsersForTest(context.Background()); err != nil {
		t.Fatalf("final recovery sync error = %v", err)
	}
	waitForLoopbackPort(t, port, true)
	if err := socks5PasswordAuth(port, "socks-user", "socks-user"); err != nil {
		t.Fatalf("credential auth after final recovery error = %v", err)
	}
}

func socks5PasswordAuth(port int, username, password string) error {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	if _, err := conn.Write([]byte{5, 1, 2}); err != nil {
		return err
	}
	var method [2]byte
	if _, err := io.ReadFull(conn, method[:]); err != nil {
		return err
	}
	if method[0] != 5 || method[1] != 2 {
		return fmt.Errorf("socks method = %v, want password auth", method)
	}
	request := []byte{1, byte(len(username))}
	request = append(request, username...)
	request = append(request, byte(len(password)))
	request = append(request, password...)
	if _, err := conn.Write(request); err != nil {
		return err
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[0] != 1 || reply[1] != 0 {
		return fmt.Errorf("socks auth status = %v, want success", reply)
	}
	return nil
}

func waitForLoopbackPort(t *testing.T, port int, listening bool) {
	t.Helper()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(2 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		connected := err == nil
		if conn != nil {
			_ = conn.Close()
		}
		if connected == listening {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("port %d listening = %t, want %t", port, connected, listening)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func newRealControllerCore(t *testing.T) *core.Instance {
	t.Helper()
	policyConfig, err := (&conf.PolicyConfig{Levels: map[uint32]*conf.Policy{0: {
		StatsUserUplink:   true,
		StatsUserDownlink: true,
	}}}).Build()
	if err != nil {
		t.Fatal(err)
	}
	dnsConfig, err := (&conf.DNSConfig{}).Build()
	if err != nil {
		t.Fatal(err)
	}
	routeConfig, err := (&conf.RouterConfig{}).Build()
	if err != nil {
		t.Fatal(err)
	}
	server, err := core.New(&core.Config{App: []*serial.TypedMessage{
		serial.ToTypedMessage((&conf.LogConfig{LogLevel: "none"}).Build()),
		serial.ToTypedMessage(&dispatcher.Config{}),
		serial.ToTypedMessage(&mydispatcher.Config{}),
		serial.ToTypedMessage(&stats.Config{}),
		serial.ToTypedMessage(&proxyman.InboundConfig{}),
		serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		serial.ToTypedMessage(policyConfig),
		serial.ToTypedMessage(dnsConfig),
		serial.ToTypedMessage(routeConfig),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Errorf("core Close() error = %v", err)
		}
	})
	return server
}

func reserveLoopbackPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", "0"))
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}
