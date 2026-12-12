package main

import "testing"

func TestArrivalsAreCountedForDuplicatesAndOvertaking(t *testing.T) {
	for _, c := range []struct {
		name                             string
		arrivals                         []int // sequence numbers in the order their answers came
		received, duplicates, overtaking int
	}{
		{"in order", []int{0, 1, 2}, 3, 0, 0},
		{"a repeated answer", []int{0, 1, 1, 2}, 3, 1, 0},
		{"one datagram that jumped the queue", []int{0, 3, 1, 2, 4}, 5, 0, 1},
		{"two that jumped together", []int{0, 3, 4, 1, 2}, 5, 0, 2},
		{"a late duplicate overtakes nothing", []int{0, 1, 2, 0}, 3, 1, 0},
		{"a lost datagram is no reordering", []int{0, 2, 3}, 3, 0, 0},
	} {
		received, duplicates, overtaking := countArrivals(c.arrivals)
		if received != c.received || duplicates != c.duplicates || overtaking != c.overtaking {
			t.Errorf("%s: received %d, duplicates %d, overtaking %d, want %d, %d, %d",
				c.name, received, duplicates, overtaking, c.received, c.duplicates, c.overtaking)
		}
	}
}
