//go:build !windows

package license

import (
	"context"
	"errors"
)

// MachineID is only available in the Windows app.
func MachineID() (string, error) {
	return "", errors.New("machine id is available on Windows")
}

func getGatewayMAC(ctx context.Context) (string, error) { return "", errRouter }
