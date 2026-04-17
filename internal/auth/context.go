package auth

import (
	"context"
)

type ctxKey int

const authCtxKey ctxKey = 1

// State is set on the request context after successful JWT validation (or when auth is disabled).
type State struct {
	Subject     string
	ObjectID    string
	TenantID    string
	Groups      []string
	HasInternal bool
	Anonymous   bool
}

func WithState(ctx context.Context, s *State) context.Context {
	return context.WithValue(ctx, authCtxKey, s)
}

func FromContext(ctx context.Context) *State {
	s, _ := ctx.Value(authCtxKey).(*State)
	return s
}
