package inventory

import (
	"fmt"
	"runtime"

	"github.com/shirou/gopsutil/v3/cpu"
)

func collectCPU(inv *Inventory) error {

	info, err := cpu.Info()
	if err != nil {
		return err
	}

	if len(info) == 0 {
		return fmt.Errorf("CPU information returned no records")
	}

	inv.CPU = CPUInfo{
		Model:   info[0].ModelName,
		Vendor:  info[0].VendorID,
		Cores:   runtime.NumCPU(),
		Threads: runtime.NumCPU(),
	}

	return nil
}
