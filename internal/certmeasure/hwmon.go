package certmeasure

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// amdgpuMax reports the host-wide maximum across AMD GPU sensors.
// A hwmon index does not identify the selected Vulkan or HIP device.
func amdgpuMax(root string) *float64 {
	var peak *float64
	devices, _ := filepath.Glob(filepath.Join(root, "hwmon*"))
	for _, device := range devices {
		name, err := os.ReadFile(filepath.Join(device, "name"))
		if err != nil || strings.TrimSpace(string(name)) != "amdgpu" {
			continue
		}
		sensors, _ := filepath.Glob(filepath.Join(device, "temp[0-9]*_input"))
		for _, sensor := range sensors {
			raw, err := os.ReadFile(sensor)
			if err != nil {
				continue
			}
			milli, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
			if err != nil {
				continue
			}
			c := float64(milli) / 1000
			if peak == nil || c > *peak {
				peak = &c
			}
		}
	}
	return peak
}
