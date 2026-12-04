package inventory

import (
	"bufio"
	"bytes"
	"os/exec"
	"strconv"
	"strings"
)

func collectServices(inv *Inventory) error {
	cmd := exec.Command(
		"systemctl",
		"list-units",
		"--type=service",
		"--all",
		"--no-legend",
		"--no-pager",
	)

	out, err := cmd.Output()
	if err != nil {
		recordServicesCollectionError(inv, err.Error())
		return nil
	}

	scanner := bufio.NewScanner(bytes.NewReader(out))

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		unit := serviceUnitName(line)
		if unit == "" {
			continue
		}

		service := ServiceInfo{
			Name: strings.TrimSuffix(unit, ".service"),
		}

		if err := fillServiceDetails(unit, &service); err != nil {
			recordServicesCollectionError(inv, err.Error())
		}

		inv.Services = append(inv.Services, service)
	}

	if err := scanner.Err(); err != nil {
		recordServicesCollectionError(inv, err.Error())
	}

	return nil
}

// serviceUnitName extracts the systemd unit name from a list-units output line.
// It ignores visual status markers such as the failed-unit symbol.
func serviceUnitName(line string) string {
	for _, field := range strings.Fields(line) {
		if strings.HasSuffix(field, ".service") {
			return field
		}
	}
	return ""
}

func fillServiceDetails(unit string, svc *ServiceInfo) error {
	cmd := exec.Command(
		"systemctl",
		"show",
		unit,
		"--no-pager",
		"--property=Description",
		"--property=ActiveState",
		"--property=SubState",
		"--property=LoadState",
		"--property=UnitFileState",
		"--property=ActiveEnterTimestamp",
		"--property=MainPID",
		"--property=MemoryCurrent",
		"--property=ExecStart",
		"--property=User",
		"--property=FragmentPath",
		"--property=Restart",
		"--property=NRestarts",
		"--property=Type",
		"--property=Result",
		"--property=WorkingDirectory",
	)

	out, err := cmd.Output()
	if err != nil {
		return err
	}

	parseServiceProperties(string(out), svc)
	return nil
}

func parseServiceProperties(output string, svc *ServiceInfo) {
	for _, line := range strings.Split(output, "\n") {
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		key := parts[0]
		val := parts[1]

		switch key {
		case "Description":
			svc.Description = val
		case "ActiveState":
			svc.State = val
		case "SubState":
			svc.SubState = val
		case "LoadState":
			svc.LoadState = val
		case "UnitFileState":
			svc.UnitFileState = val
			svc.Enabled = val == "enabled"
		case "ActiveEnterTimestamp":
			svc.ActiveSince = val
		case "MainPID":
			svc.MainPID, _ = strconv.Atoi(val)
		case "MemoryCurrent":
			svc.MemoryCurrent = val
		case "ExecStart":
			svc.ExecStart = val
		case "User":
			svc.User = val
		case "FragmentPath":
			svc.FragmentPath = val
		case "Restart":
			svc.Restart = val
		case "NRestarts":
			svc.NRestarts, _ = strconv.Atoi(val)
		case "Type":
			svc.Type = val
		case "Result":
			svc.Result = val
		case "WorkingDirectory":
			svc.WorkingDirectory = val
		}
	}
}

// recordServicesCollectionError preserves multiple collection errors.
func recordServicesCollectionError(inv *Inventory, message string) {
	if inv.ServicesCollectionError == "" {
		inv.ServicesCollectionError = message
		return
	}

	inv.ServicesCollectionError += "; " + message
}
