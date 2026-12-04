package inventory

import "testing"

func TestParseServiceProperties(t *testing.T) {
	output := `Description=CloudBusket API
ActiveState=active
SubState=running
LoadState=loaded
UnitFileState=enabled
ActiveEnterTimestamp=Wed 2026-12-02 10:30:00 UTC
MainPID=2456
MemoryCurrent=104857600
ExecStart={ path=/usr/local/bin/cloudbusket-api ; argv[]=/usr/local/bin/cloudbusket-api --config /etc/cloudbusket/config.yaml ; }
User=cloudbusket
FragmentPath=/etc/systemd/system/cloudbusket-api.service
Restart=on-failure
NRestarts=3
Type=simple
Result=success
WorkingDirectory=/opt/cloudbusket
`

	var svc ServiceInfo
	parseServiceProperties(output, &svc)

	tests := []struct {
		name string
		got  any
		want any
	}{
		{"description", svc.Description, "CloudBusket API"},
		{"state", svc.State, "active"},
		{"substate", svc.SubState, "running"},
		{"load_state", svc.LoadState, "loaded"},
		{"unit_file_state", svc.UnitFileState, "enabled"},
		{"enabled", svc.Enabled, true},
		{"active_since", svc.ActiveSince, "Wed 2026-12-02 10:30:00 UTC"},
		{"main_pid", svc.MainPID, 2456},
		{"memory_current", svc.MemoryCurrent, "104857600"},
		{"exec_start", svc.ExecStart, "{ path=/usr/local/bin/cloudbusket-api ; argv[]=/usr/local/bin/cloudbusket-api --config /etc/cloudbusket/config.yaml ; }"},
		{"user", svc.User, "cloudbusket"},
		{"fragment_path", svc.FragmentPath, "/etc/systemd/system/cloudbusket-api.service"},
		{"restart", svc.Restart, "on-failure"},
		{"n_restarts", svc.NRestarts, 3},
		{"type", svc.Type, "simple"},
		{"result", svc.Result, "success"},
		{"working_directory", svc.WorkingDirectory, "/opt/cloudbusket"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("got %v, want %v", tt.got, tt.want)
			}
		})
	}
}

func TestParseServicePropertiesInvalidNumbers(t *testing.T) {
	output := `MainPID=invalid
NRestarts=unknown
`

	var svc ServiceInfo
	parseServiceProperties(output, &svc)

	if svc.MainPID != 0 {
		t.Errorf("expected invalid MainPID to remain zero, got %d", svc.MainPID)
	}
	if svc.NRestarts != 0 {
		t.Errorf("expected invalid NRestarts to remain zero, got %d", svc.NRestarts)
	}
}

func TestRecordServicesCollectionError(t *testing.T) {
	var inv Inventory

	recordServicesCollectionError(&inv, "first error")
	recordServicesCollectionError(&inv, "second error")

	want := "first error; second error"
	if inv.ServicesCollectionError != want {
		t.Errorf("got %q, want %q", inv.ServicesCollectionError, want)
	}
}

func TestServiceUnitName(t *testing.T) {
	tests := []struct {
		name string
		line string
		want string
	}{
		{
			name: "normal service",
			line: "apache2.service loaded active running The Apache HTTP Server",
			want: "apache2.service",
		},
		{
			name: "failed service with marker",
			line: "● example.service loaded failed failed Example service",
			want: "example.service",
		},
		{
			name: "no service unit",
			line: "● loaded failed failed invalid entry",
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := serviceUnitName(tt.line); got != tt.want {
				t.Errorf("serviceUnitName() = %q, want %q", got, tt.want)
			}
		})
	}
}
