//go:build !demo

package server

// demoKit is a zero-size stub in production builds (compiled without -tags demo).
type demoKit struct{}

func (s *Server) registerDemoRoutes() {}

func (s *Server) demoEnabled() bool {
	return false
}
