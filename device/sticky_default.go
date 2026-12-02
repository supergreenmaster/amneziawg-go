//go:build !linux

package device

import (
	"github.com/supergreenmaster/amneziawg-go/v3/conn"
	"github.com/supergreenmaster/amneziawg-go/v3/rwcancel"
)

func (device *Device) startRouteListener(_ conn.Bind) (*rwcancel.RWCancel, error) {
	return nil, nil
}
