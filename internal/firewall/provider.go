// Package firewall defines the lifecycle of opt-in gateway firewall changes.
package firewall

import "context"

// Provider owns only firewall state installed by that provider. Apply must not
// delete unrelated rules. Close removes owned state, and may be retried on error.
// A provider must not report success until its complete configuration is active.
type Provider interface {
	Apply(context.Context) error
	Close() error
}
