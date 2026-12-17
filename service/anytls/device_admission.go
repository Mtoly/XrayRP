package anytls

import "net"

// deviceConnections is a reservation shared by connections from the same IP.
// Pointer identity prevents late closes from retiring a replacement reservation.
// The service mutex protects count and the reservation map.
type deviceConnections struct {
	count int
}

func admissionHost(remote string) string {
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	if remote == "" {
		return "unknown"
	}
	return remote
}

// releaseConnection drops one local reference for the UID. Device state is
// keyed by UID so all credentials of one user share a single quota. The caller
// closes the connection's global lease separately, outside the service mutex.
func (s *AnyTLSService) releaseConnection(uid int, host string, device *deviceConnections) {
	if device == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connections[uid][host] != device {
		return
	}
	device.count--
	if device.count > 0 {
		return
	}
	delete(s.connections[uid], host)
	if len(s.connections[uid]) == 0 {
		delete(s.connections, uid)
	}
	delete(s.onlineIPs[uid], host)
	if len(s.onlineIPs[uid]) == 0 {
		delete(s.onlineIPs, uid)
	}
	delete(s.ipLastActive[uid], host)
	if len(s.ipLastActive[uid]) == 0 {
		delete(s.ipLastActive, uid)
	}
}
