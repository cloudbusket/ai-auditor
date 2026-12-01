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
		"--state=running",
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

		fields := strings.Fields(line)

		if len(fields) == 0 {
			continue
		}

		unit := fields[0]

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

func fillServiceDetails(unit string, svc *ServiceInfo) error {

	cmd := exec.Command(
		"systemctl",
		"show",
		unit,
		"--property=Description",
		"--property=ActiveState",
		"--property=SubState",
		"--property=UnitFileState",
		"--property=ActiveEnterTimestamp",
		"--property=MainPID",
	)

	out, err := cmd.Output()
	if err != nil {
		return err
	}

	lines := strings.Split(string(out), "\n")

	for _, line := range lines {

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

		case "UnitFileState":
			svc.Enabled = (val == "enabled")

		case "ActiveEnterTimestamp":
			svc.ActiveSince = val

		case "MainPID":
			pid, _ := strconv.Atoi(val)
			svc.MainPID = pid
		}
	}

	return nil
}

// recordServicesCollectionError preserves multiple collection errors.
func recordServicesCollectionError(inv *Inventory, message string) {
	if inv.ServicesCollectionError == "" {
		inv.ServicesCollectionError = message
		return
	}

	inv.ServicesCollectionError += "; " + message
}
