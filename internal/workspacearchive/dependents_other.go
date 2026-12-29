//go:build !linux

package workspacearchive

import (
	"context"
	"errors"
)

// DependentIndex is unavailable off Linux; every archive operation refuses.
type DependentIndex struct{}

// Err reports why the index refuses every tree.
func (*DependentIndex) Err() error { return errors.New("the dependent index needs Linux") }

func BuildDependentIndex(context.Context, []string, int) *DependentIndex { return &DependentIndex{} }
