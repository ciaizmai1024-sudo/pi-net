// Package storage defines persistence contracts independent of the storage engine.
package storage

import "context"

// Settings stores non-secret configuration. Credentials and private keys must not
// be placed here: encryption and a secrets manager are not yet implemented.
type Settings interface {
	Get(ctx context.Context, key string) (value string, found bool, err error)
	Put(ctx context.Context, key, value string) error
	Delete(ctx context.Context, key string) error
}
