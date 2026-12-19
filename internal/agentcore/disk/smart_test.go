package disk

import "testing"

func TestParseSMARTOutputNVMe(t *testing.T) {
	sample := `=== START OF INFORMATION SECTION ===
Model Number:                       SAMSUNG MZQLB960HAJR-00007
Firmware Version:                   EDA7602Q

=== START OF SMART DATA SECTION ===
SMART overall-health self-assessment test result: PASSED

SMART/Health Information (NVMe Log 0x02)
Critical Warning:                   0x00
Temperature:                        36 Celsius
Available Spare:                    100%
Percentage Used:                    4%
Power On Hours:                     12,345
`
	health, temp, hours, wear := parseSMARTOutput(sample)
	if health != "PASSED" || temp != 36 || hours != 12345 || wear != 4 {
		t.Fatalf("unexpected NVMe parse: health=%q temp=%d hours=%d wear=%d", health, temp, hours, wear)
	}
}

func TestParseSMARTOutputFailedTakesPrecedence(t *testing.T) {
	sample := `Device Model: OK-Drive
SMART overall-health self-assessment test result: FAILED!
`
	health, _, _, _ := parseSMARTOutput(sample)
	if health != "FAILED" {
		t.Fatalf("expected FAILED when both OK and FAILED appear, got %q", health)
	}
}

func TestParseSMARTOutputUnknown(t *testing.T) {
	health, temp, hours, wear := parseSMARTOutput("")
	if health != "UNKNOWN" || temp != 0 || hours != 0 || wear != 0 {
		t.Fatalf("expected UNKNOWN/zeros on empty output, got health=%q temp=%d hours=%d wear=%d", health, temp, hours, wear)
	}
}
