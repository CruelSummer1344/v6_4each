package relay

import (
	"context"
	"errors"
)

// Config defines driverless port-level IPv6->127.0.0.1 fallback relay (native Go replacement for legacy v6relay.py).
// Full TCP/UDP port-mapping implementation is scoped in GLM_HANDOFF.md.
type Config struct {
	ListenAddr string
	TargetAddr string
	PortSpecs  []string
}

func Run(_ context.Context, _ Config) error {
	return errors.New("relay fallback subcommand reserved for GLM implementation (see GLM_HANDOFF.md)")
}
