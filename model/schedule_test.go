// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package model

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestIsScheduleActive_NilOrDisabled(t *testing.T) {
	// Nil schedule should be active by default (always active)
	active, err := IsScheduleActive(nil, time.Now())
	assert.NoError(t, err)
	assert.True(t, active)

	// Schedule with no definitions should be active by default
	sched := &Schedule{
		ID:          "test",
		Enabled:     true,
		Definitions: []ScheduleDefinition{},
	}
	active, err = IsScheduleActive(sched, time.Now())
	assert.NoError(t, err)
	assert.True(t, active)

	// Disabled schedule should never be active
	sched.Enabled = false
	sched.Definitions = []ScheduleDefinition{
		{
			Type:   ScheduleTypeDaily,
			AllDay: true,
		},
	}
	active, err = IsScheduleActive(sched, time.Now())
	assert.NoError(t, err)
	assert.False(t, active)
}

func TestIsScheduleActive_Daily(t *testing.T) {
	// UTC schedule
	sched := &Schedule{
		ID:       "daily-standard",
		Enabled:  true,
		Timezone: "UTC",
		Definitions: []ScheduleDefinition{
			{
				Type:      ScheduleTypeDaily,
				StartTime: "08:00",
				EndTime:   "17:00",
			},
		},
	}

	// Active within standard window (08:00 - 17:00)
	t1 := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	active, err := IsScheduleActive(sched, t1)
	assert.NoError(t, err)
	assert.True(t, active)

	// Inactive before window
	t2 := time.Date(2026, 9, 14, 7, 59, 59, 0, time.UTC)
	active, err = IsScheduleActive(sched, t2)
	assert.NoError(t, err)
	assert.False(t, active)

	// Inactive after window (half-open, so 17:00 is inactive)
	t3 := time.Date(2026, 9, 14, 17, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(sched, t3)
	assert.NoError(t, err)
	assert.False(t, active)

	// Daily Overnight: 22:00 to 06:00
	schedOvernight := &Schedule{
		ID:       "daily-overnight",
		Enabled:  true,
		Timezone: "UTC",
		Definitions: []ScheduleDefinition{
			{
				Type:      ScheduleTypeDaily,
				StartTime: "22:00",
				EndTime:   "06:00",
			},
		},
	}

	// Active at 23:00 UTC
	t4 := time.Date(2026, 9, 14, 23, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(schedOvernight, t4)
	assert.NoError(t, err)
	assert.True(t, active)

	// Active at 02:00 UTC
	t5 := time.Date(2026, 9, 15, 2, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(schedOvernight, t5)
	assert.NoError(t, err)
	assert.True(t, active)

	// Inactive at 12:00 UTC
	t6 := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(schedOvernight, t6)
	assert.NoError(t, err)
	assert.False(t, active)
}

func TestIsScheduleActive_Weekly(t *testing.T) {
	// Mon-Fri 08:00 - 17:00
	sched := &Schedule{
		ID:       "weekly-workhours",
		Enabled:  true,
		Timezone: "UTC",
		Definitions: []ScheduleDefinition{
			{
				Type:       ScheduleTypeWeekly,
				DaysOfWeek: []int{1, 2, 3, 4, 5},
				StartTime:  "08:00",
				EndTime:    "17:00",
			},
		},
	}

	// Monday 12:00 (active)
	t1 := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC) // 2026-09-14 is Monday
	active, err := IsScheduleActive(sched, t1)
	assert.NoError(t, err)
	assert.True(t, active)

	// Saturday 12:00 (inactive, wrong day)
	t2 := time.Date(2026, 9, 19, 12, 0, 0, 0, time.UTC) // 2026-09-19 is Saturday
	active, err = IsScheduleActive(sched, t2)
	assert.NoError(t, err)
	assert.False(t, active)

	// Monday 06:00 (inactive, wrong time)
	t3 := time.Date(2026, 9, 14, 6, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(sched, t3)
	assert.NoError(t, err)
	assert.False(t, active)

	// Weekly Overnight crossing midnight: Mon-Fri 22:00 - 06:00
	schedOvernight := &Schedule{
		ID:       "weekly-overnight",
		Enabled:  true,
		Timezone: "UTC",
		Definitions: []ScheduleDefinition{
			{
				Type:       ScheduleTypeWeekly,
				DaysOfWeek: []int{1, 2, 3, 4, 5}, // Mon-Fri
				StartTime:  "22:00",
				EndTime:    "06:00",
			},
		},
	}

	// Monday 23:00 (active, Monday start)
	t4 := time.Date(2026, 9, 14, 23, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(schedOvernight, t4)
	assert.NoError(t, err)
	assert.True(t, active)

	// Tuesday 02:00 (active, part of Monday night)
	t5 := time.Date(2026, 9, 15, 2, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(schedOvernight, t5)
	assert.NoError(t, err)
	assert.True(t, active)

	// Monday 02:00 (inactive, because Sunday was NOT in DaysOfWeek)
	t6 := time.Date(2026, 9, 14, 2, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(schedOvernight, t6)
	assert.NoError(t, err)
	assert.False(t, active)

	// Saturday 02:00 (active, part of Friday night)
	t7 := time.Date(2026, 9, 19, 2, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(schedOvernight, t7)
	assert.NoError(t, err)
	assert.True(t, active)

	// Sunday 02:00 (inactive, part of Saturday night which is not scheduled)
	t8 := time.Date(2026, 9, 20, 2, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(schedOvernight, t8)
	assert.NoError(t, err)
	assert.False(t, active)
}

func TestIsScheduleActive_Monthly(t *testing.T) {
	// Monthly on days 1st and 15th, and last day of month (-1)
	sched := &Schedule{
		ID:       "monthly-days",
		Enabled:  true,
		Timezone: "UTC",
		Definitions: []ScheduleDefinition{
			{
				Type:        ScheduleTypeMonthly,
				DaysOfMonth: []int{1, 15, -1},
				AllDay:      true,
			},
		},
	}

	// Sep 1st (active)
	t1 := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	active, err := IsScheduleActive(sched, t1)
	assert.NoError(t, err)
	assert.True(t, active)

	// Sep 15th (active)
	t2 := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(sched, t2)
	assert.NoError(t, err)
	assert.True(t, active)

	// Sep 30th (active, last day of September)
	t3 := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(sched, t3)
	assert.NoError(t, err)
	assert.True(t, active)

	// Sep 29th (inactive)
	t4 := time.Date(2026, 9, 29, 12, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(sched, t4)
	assert.NoError(t, err)
	assert.False(t, active)

	// Monthly on 1st & 3rd Tuesday
	schedNth := &Schedule{
		ID:       "monthly-nth",
		Enabled:  true,
		Timezone: "UTC",
		Definitions: []ScheduleDefinition{
			{
				Type:        ScheduleTypeMonthly,
				WeekNumbers: []int{1, 3},
				DaysOfWeek:  []int{2}, // Tuesday
				AllDay:      true,
			},
		},
	}

	// Sep 1st, 2026 is 1st Tuesday (active)
	t5 := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(schedNth, t5)
	assert.NoError(t, err)
	assert.True(t, active)

	// Sep 8th, 2026 is 2nd Tuesday (inactive)
	t6 := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(schedNth, t6)
	assert.NoError(t, err)
	assert.False(t, active)

	// Sep 15th, 2026 is 3rd Tuesday (active)
	t7 := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(schedNth, t7)
	assert.NoError(t, err)
	assert.True(t, active)
}

func TestIsScheduleActive_Annually(t *testing.T) {
	// Christmas (Dec 25th)
	schedChristmas := &Schedule{
		ID:       "annual-christmas",
		Enabled:  true,
		Timezone: "UTC",
		Definitions: []ScheduleDefinition{
			{
				Type:        ScheduleTypeAnnually,
				Months:      []int{12},
				DaysOfMonth: []int{25},
				AllDay:      true,
			},
		},
	}

	t1 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	active, err := IsScheduleActive(schedChristmas, t1)
	assert.NoError(t, err)
	assert.True(t, active)

	t2 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(schedChristmas, t2)
	assert.NoError(t, err)
	assert.False(t, active)

	// Thanksgiving (4th Thursday in November)
	schedThanksgiving := &Schedule{
		ID:       "annual-thanksgiving",
		Enabled:  true,
		Timezone: "UTC",
		Definitions: []ScheduleDefinition{
			{
				Type:        ScheduleTypeAnnually,
				Months:      []int{11},
				WeekNumbers: []int{4},
				DaysOfWeek:  []int{4}, // Thursday
				AllDay:      true,
			},
		},
	}

	// Nov 26, 2026 is the 4th Thursday (active)
	t3 := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(schedThanksgiving, t3)
	assert.NoError(t, err)
	assert.True(t, active)

	// Nov 19, 2026 is the 3rd Thursday (inactive)
	t4 := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(schedThanksgiving, t4)
	assert.NoError(t, err)
	assert.False(t, active)
}

func TestIsScheduleActive_Timezones(t *testing.T) {
	// Schedule defined in America/New_York (EST/EDT) for standard work hours 09:00 - 17:00
	sched := &Schedule{
		ID:       "tz-ny-workhours",
		Enabled:  true,
		Timezone: "America/New_York",
		Definitions: []ScheduleDefinition{
			{
				Type:      ScheduleTypeDaily,
				StartTime: "09:00",
				EndTime:   "17:00",
			},
		},
	}

	// At 14:00 UTC, it is 10:00 AM America/New_York (active)
	t1 := time.Date(2026, 9, 14, 14, 0, 0, 0, time.UTC)
	active, err := IsScheduleActive(sched, t1)
	assert.NoError(t, err)
	assert.True(t, active)

	// At 22:00 UTC, it is 18:00 (6:00 PM) America/New_York (inactive)
	t2 := time.Date(2026, 9, 14, 22, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(sched, t2)
	assert.NoError(t, err)
	assert.False(t, active)
}

func TestIsScheduleActive_Exclusions(t *testing.T) {
	holidays := &Schedule{
		ID:       "us-holidays",
		Name:     "US Holidays",
		Enabled:  true,
		Timezone: "UTC",
		Definitions: []ScheduleDefinition{
			{
				Type:        ScheduleTypeAnnually,
				Months:      []int{12},
				DaysOfMonth: []int{25},
				AllDay:      true,
			},
		},
	}

	convention := &Schedule{
		ID:       "annual-convention",
		Name:     "Annual Convention",
		Enabled:  true,
		Timezone: "UTC",
		Definitions: []ScheduleDefinition{
			{
				Type:        ScheduleTypeAnnually,
				Months:      []int{10},
				DaysOfMonth: []int{12, 13, 14, 15, 16},
				AllDay:      true,
			},
		},
	}

	workWeek := &Schedule{
		ID:       "work-week",
		Name:     "Work Week",
		Enabled:  true,
		Timezone: "UTC",
		Definitions: []ScheduleDefinition{
			{
				Type:       ScheduleTypeWeekly,
				DaysOfWeek: []int{1, 2, 3, 4, 5},
				StartTime:  "08:00",
				EndTime:    "17:00",
			},
		},
		ExcludeScheduleIDs: []string{"us-holidays", "annual-convention"},
	}

	allSchedules := BuildScheduleLookup([]Schedule{*holidays, *convention, *workWeek})

	// Normal Monday (Sep 14, 2026, 10:00 UTC) -> active
	tNormalMonday := time.Date(2026, 9, 14, 10, 0, 0, 0, time.UTC)
	active, err := IsScheduleActive(workWeek, tNormalMonday, allSchedules)
	assert.NoError(t, err)
	assert.True(t, active)

	// Friday Dec 25, 2026, 10:00 UTC (Christmas) -> inactive (suppressed by holiday exclusion)
	tChristmas := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(workWeek, tChristmas, allSchedules)
	assert.NoError(t, err)
	assert.False(t, active)

	// Wednesday Oct 14, 2026, 10:00 UTC (Convention) -> inactive (suppressed by convention exclusion)
	tConvention := time.Date(2026, 10, 14, 10, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(workWeek, tConvention, allSchedules)
	assert.NoError(t, err)
	assert.False(t, active)

	// Saturday Dec 25, 2026 (outside work week anyway) -> inactive
	tSaturday := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	active, err = IsScheduleActive(workWeek, tSaturday, allSchedules)
	assert.NoError(t, err)
	assert.False(t, active)

	// If holiday exclusion schedule is disabled, it should not suppress
	holidays.Enabled = false
	allSchedulesDisabledHoliday := BuildScheduleLookup([]Schedule{*holidays, *convention, *workWeek})
	active, err = IsScheduleActive(workWeek, tChristmas, allSchedulesDisabledHoliday)
	assert.NoError(t, err)
	assert.True(t, active)

	// Test nested exclusions: A excludes B, B excludes C. When C is active, B is inactive, so A is active.
	schedC := &Schedule{
		ID:       "sched-c",
		Enabled:  true,
		Timezone: "UTC",
		Definitions: []ScheduleDefinition{
			{Type: ScheduleTypeDaily, AllDay: true},
		},
	}
	schedB := &Schedule{
		ID:                 "sched-b",
		Enabled:            true,
		Timezone:           "UTC",
		Definitions:        []ScheduleDefinition{{Type: ScheduleTypeDaily, AllDay: true}},
		ExcludeScheduleIDs: []string{"sched-c"},
	}
	schedA := &Schedule{
		ID:                 "sched-a",
		Enabled:            true,
		Timezone:           "UTC",
		Definitions:        []ScheduleDefinition{{Type: ScheduleTypeDaily, AllDay: true}},
		ExcludeScheduleIDs: []string{"sched-b"},
	}

	nestedLookup := BuildScheduleLookup([]Schedule{*schedA, *schedB, *schedC})
	active, err = IsScheduleActive(schedA, tNormalMonday, nestedLookup)
	assert.NoError(t, err)
	assert.True(t, active)
}

// One case per evaluation rule the list_schedules tool description states.
func TestIsScheduleActive_DescribedRules(t *testing.T) {
	at := func(month time.Month, day int, hour int, minute int) time.Time {
		return time.Date(2026, month, day, hour, minute, 0, 0, time.UTC)
	}
	allDay := func(def ScheduleDefinition) ScheduleDefinition {
		def.AllDay = true
		return def
	}

	tests := []struct {
		name     string
		def      ScheduleDefinition
		timezone string
		at       time.Time
		expected bool
	}{
		{"start equals end", ScheduleDefinition{Type: ScheduleTypeDaily, StartTime: "08:00", EndTime: "08:00"}, "UTC", at(9, 14, 8, 0), false},
		{"weekly without daysOfWeek", allDay(ScheduleDefinition{Type: ScheduleTypeWeekly}), "UTC", at(9, 14, 12, 0), false},
		{"monthly weekNumbers without daysOfWeek", allDay(ScheduleDefinition{Type: ScheduleTypeMonthly, WeekNumbers: []int{1}}), "UTC", at(9, 1, 12, 0), false},
		{"monthly weekNumbers without daysOfWeek keeps daysOfMonth", allDay(ScheduleDefinition{Type: ScheduleTypeMonthly, WeekNumbers: []int{1}, DaysOfMonth: []int{1}}), "UTC", at(9, 1, 12, 0), true},
		{"monthly without daysOfMonth or weekNumbers", allDay(ScheduleDefinition{Type: ScheduleTypeMonthly, DaysOfWeek: []int{2}}), "UTC", at(9, 1, 12, 0), false},
		{"annually without months", allDay(ScheduleDefinition{Type: ScheduleTypeAnnually, DaysOfMonth: []int{10}}), "UTC", at(12, 10, 12, 0), false},
		{"annually months only, in month", allDay(ScheduleDefinition{Type: ScheduleTypeAnnually, Months: []int{12}}), "UTC", at(12, 10, 12, 0), true},
		{"annually months only, other month", allDay(ScheduleDefinition{Type: ScheduleTypeAnnually, Months: []int{12}}), "UTC", at(11, 10, 12, 0), false},
		{"annually months and only daysOfWeek ignores the weekday", allDay(ScheduleDefinition{Type: ScheduleTypeAnnually, Months: []int{12}, DaysOfWeek: []int{1}}), "UTC", at(12, 2, 12, 0), true},
		{"annually months and only weekNumbers", allDay(ScheduleDefinition{Type: ScheduleTypeAnnually, Months: []int{12}, WeekNumbers: []int{1}}), "UTC", at(12, 1, 12, 0), false},
		{"unknown type", allDay(ScheduleDefinition{Type: "hourly"}), "UTC", at(9, 14, 12, 0), false},
		{"empty startTime", ScheduleDefinition{Type: ScheduleTypeDaily, EndTime: "17:00"}, "UTC", at(9, 14, 12, 0), false},
		{"empty endTime", ScheduleDefinition{Type: ScheduleTypeDaily, StartTime: "08:00"}, "UTC", at(9, 14, 12, 0), false},
		// 2026-09-28 is the last Monday of September; 2026-09-21 is not.
		{"weekNumbers -1, last Monday", allDay(ScheduleDefinition{Type: ScheduleTypeMonthly, WeekNumbers: []int{-1}, DaysOfWeek: []int{1}}), "UTC", at(9, 28, 12, 0), true},
		{"weekNumbers -1, earlier Monday", allDay(ScheduleDefinition{Type: ScheduleTypeMonthly, WeekNumbers: []int{-1}, DaysOfWeek: []int{1}}), "UTC", at(9, 21, 12, 0), false},
		// September 2026 starts on a Tuesday, so its first Monday is the 7th.
		{"first Monday", allDay(ScheduleDefinition{Type: ScheduleTypeMonthly, WeekNumbers: []int{1}, DaysOfWeek: []int{1}}), "UTC", at(9, 7, 12, 0), true},
		{"second Monday is not the first", allDay(ScheduleDefinition{Type: ScheduleTypeMonthly, WeekNumbers: []int{1}, DaysOfWeek: []int{1}}), "UTC", at(9, 14, 12, 0), false},
		{"endTime 24:00 at 23:59", ScheduleDefinition{Type: ScheduleTypeWeekly, DaysOfWeek: []int{1}, StartTime: "22:00", EndTime: "24:00"}, "UTC", at(9, 14, 23, 59), true},
		{"endTime 24:00 at next midnight", ScheduleDefinition{Type: ScheduleTypeWeekly, DaysOfWeek: []int{1}, StartTime: "22:00", EndTime: "24:00"}, "UTC", at(9, 15, 0, 0), false},
		// "9:00" sorts after "17:00", so the window is overnight: Monday 10:00 is outside it and
		// Saturday 10:00 is inside Friday's.
		{"unpadded start, Monday", ScheduleDefinition{Type: ScheduleTypeWeekly, DaysOfWeek: []int{1, 2, 3, 4, 5}, StartTime: "9:00", EndTime: "17:00"}, "UTC", at(9, 14, 10, 0), false},
		{"unpadded start, Saturday", ScheduleDefinition{Type: ScheduleTypeWeekly, DaysOfWeek: []int{1, 2, 3, 4, 5}, StartTime: "9:00", EndTime: "17:00"}, "UTC", at(9, 19, 10, 0), true},
		// 10:00 UTC is 06:00 in New York, outside the window.
		{"empty timezone is UTC", ScheduleDefinition{Type: ScheduleTypeDaily, StartTime: "09:00", EndTime: "17:00"}, "", at(9, 14, 10, 0), true},
		{"invalid timezone is UTC", ScheduleDefinition{Type: ScheduleTypeDaily, StartTime: "09:00", EndTime: "17:00"}, "Not/AZone", at(9, 14, 10, 0), true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sched := &Schedule{ID: "rule", Enabled: true, Timezone: test.timezone, Definitions: []ScheduleDefinition{test.def}}
			active, err := IsScheduleActive(sched, test.at)
			assert.NoError(t, err)
			assert.Equal(t, test.expected, active)
		})
	}
}

func TestIsScheduleActive_NoDefinitionsExcluded(t *testing.T) {
	schedules := []Schedule{
		{ID: "always", Enabled: true, ExcludeScheduleIDs: []string{"holiday"}},
		{ID: "holiday", Enabled: true, Definitions: []ScheduleDefinition{{Type: ScheduleTypeDaily, AllDay: true}}},
	}

	active, found := IsScheduleIDActive(schedules, "always", time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC))
	assert.True(t, found)
	assert.False(t, active)
}

func TestValidateScheduleDAG(t *testing.T) {
	schedA := Schedule{ID: "A", Name: "Schedule A"}
	schedB := Schedule{ID: "B", Name: "Schedule B"}
	schedC := Schedule{ID: "C", Name: "Schedule C"}
	schedD := Schedule{ID: "D", Name: "Schedule D"}

	// 1. Valid acyclic chain: A -> B -> C
	schedB.ExcludeScheduleIDs = []string{"C"}
	schedA.ExcludeScheduleIDs = []string{"B"}
	err := ValidateScheduleDAG(&schedA, []Schedule{schedA, schedB, schedC})
	assert.NoError(t, err)

	// 2. Diamond DAG: A -> B, A -> C, B -> D, C -> D (Valid, no cycle)
	schedB.ExcludeScheduleIDs = []string{"D"}
	schedC.ExcludeScheduleIDs = []string{"D"}
	schedA.ExcludeScheduleIDs = []string{"B", "C"}
	err = ValidateScheduleDAG(&schedA, []Schedule{schedA, schedB, schedC, schedD})
	assert.NoError(t, err)

	// 3. Direct self-reference: A -> A
	schedSelf := Schedule{ID: "A", Name: "Schedule A", ExcludeScheduleIDs: []string{"A"}}
	err = ValidateScheduleDAG(&schedSelf, []Schedule{schedSelf})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "schedule cannot exclude itself")

	// 4. 2-node cycle: A -> B -> A
	schedB.ExcludeScheduleIDs = []string{"A"}
	schedA.ExcludeScheduleIDs = []string{"B"}
	err = ValidateScheduleDAG(&schedA, []Schedule{schedA, schedB})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "circular schedule dependency detected")

	// 5. 3-node cycle: A -> B -> C -> A
	schedC.ExcludeScheduleIDs = []string{"A"}
	schedB.ExcludeScheduleIDs = []string{"C"}
	schedA.ExcludeScheduleIDs = []string{"B"}
	err = ValidateScheduleDAG(&schedA, []Schedule{schedA, schedB, schedC})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "circular schedule dependency detected")

	// 6. New target not in slice yet attempting to introduce cycle
	newTarget := Schedule{ID: "New", ExcludeScheduleIDs: []string{"B"}}
	schedB.ExcludeScheduleIDs = []string{"New"}
	err = ValidateScheduleDAG(&newTarget, []Schedule{schedB})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "circular schedule dependency detected")
}

func TestSanitizeScheduleDAG(t *testing.T) {
	// 1. Empty slice
	assert.Empty(t, SanitizeScheduleDAG(nil))
	assert.Empty(t, SanitizeScheduleDAG([]Schedule{}))

	// 2. Self reference & non-existent reference
	schedulesWithInvalid := []Schedule{
		{
			ID:                 "A",
			Name:               "Schedule A",
			ExcludeScheduleIDs: []string{"A", "non-existent-id"},
		},
	}
	sanitized := SanitizeScheduleDAG(schedulesWithInvalid)
	assert.Len(t, sanitized, 1)
	assert.Empty(t, sanitized[0].ExcludeScheduleIDs)

	// 3. 3-node cycle: A -> B -> C -> A
	// When evaluated in order, A -> B and B -> C are preserved, and C -> A is dropped to break the cycle.
	cyclicSchedules := []Schedule{
		{ID: "A", Name: "Schedule A", ExcludeScheduleIDs: []string{"B"}},
		{ID: "B", Name: "Schedule B", ExcludeScheduleIDs: []string{"C"}},
		{ID: "C", Name: "Schedule C", ExcludeScheduleIDs: []string{"A"}},
	}
	sanitized = SanitizeScheduleDAG(cyclicSchedules)
	assert.Len(t, sanitized, 3)
	assert.Equal(t, []string{"B"}, sanitized[0].ExcludeScheduleIDs)
	assert.Equal(t, []string{"C"}, sanitized[1].ExcludeScheduleIDs)
	assert.Empty(t, sanitized[2].ExcludeScheduleIDs)

	// Verify that the sanitized result is now a valid DAG
	err := ValidateScheduleDAG(&sanitized[0], sanitized)
	assert.NoError(t, err)

	// 4. Valid DAG is preserved as-is
	validSchedules := []Schedule{
		{ID: "A", Name: "Schedule A", ExcludeScheduleIDs: []string{"B", "C"}},
		{ID: "B", Name: "Schedule B", ExcludeScheduleIDs: []string{"D"}},
		{ID: "C", Name: "Schedule C", ExcludeScheduleIDs: []string{"D"}},
		{ID: "D", Name: "Schedule D", ExcludeScheduleIDs: []string{}},
	}
	sanitizedValid := SanitizeScheduleDAG(validSchedules)
	assert.Equal(t, validSchedules, sanitizedValid)
}

func TestUnmarshalSchedules(t *testing.T) {
	// 1. Empty string
	res, err := UnmarshalSchedules("")
	assert.NoError(t, err)
	assert.Empty(t, res)

	// 2. Whitespace only
	res, err = UnmarshalSchedules("   \n\t  ")
	assert.NoError(t, err)
	assert.Empty(t, res)

	// 3. JSON Array
	jsonArray := `[{"id":"sch-1","name":"Work","enabled":true,"definitions":[]}]`
	res, err = UnmarshalSchedules(jsonArray)
	assert.NoError(t, err)
	assert.Len(t, res, 1)
	assert.Equal(t, "sch-1", res[0].ID)

	// 4. Single JSON Object
	singleObj := `{"id":"sch-2","name":"Weekends","enabled":true,"definitions":[]}`
	res, err = UnmarshalSchedules(singleObj)
	assert.NoError(t, err)
	assert.Len(t, res, 1)
	assert.Equal(t, "sch-2", res[0].ID)

	// 5. Invalid JSON
	_, err = UnmarshalSchedules("invalid-json{")
	assert.Error(t, err)
}

func TestIsScheduleIDActive(t *testing.T) {
	schedules := []Schedule{
		{
			ID:       "sched-active",
			Name:     "Active Daily",
			Enabled:  true,
			Timezone: "UTC",
			Definitions: []ScheduleDefinition{
				{
					Type:   ScheduleTypeDaily,
					AllDay: true,
				},
			},
		},
		{
			ID:          "sched-disabled",
			Name:        "Disabled",
			Enabled:     false,
			Timezone:    "UTC",
			Definitions: []ScheduleDefinition{},
		},
	}

	now := time.Now().UTC()

	// Empty scheduleID -> always active (true, true)
	active, found := IsScheduleIDActive(schedules, "", now)
	assert.True(t, active)
	assert.True(t, found)

	// Existing active schedule -> (true, true)
	active, found = IsScheduleIDActive(schedules, "sched-active", now)
	assert.True(t, active)
	assert.True(t, found)

	// Existing disabled schedule -> (false, true)
	active, found = IsScheduleIDActive(schedules, "sched-disabled", now)
	assert.False(t, active)
	assert.True(t, found)

	// Non-existent schedule -> fail open (true, false)
	active, found = IsScheduleIDActive(schedules, "non-existent", now)
	assert.True(t, active)
	assert.False(t, found)
}

func TestValidateScheduleName(t *testing.T) {
	assert.Error(t, ValidateScheduleName(""))
	assert.Error(t, ValidateScheduleName("   "))
	assert.NoError(t, ValidateScheduleName("Standard Work Hours"))
	assert.NoError(t, ValidateScheduleName(string(make([]byte, MAX_SCHEDULE_NAME_LEN))))
	assert.Error(t, ValidateScheduleName(string(make([]byte, MAX_SCHEDULE_NAME_LEN+1))))
}

func TestValidateScheduleDescription(t *testing.T) {
	assert.NoError(t, ValidateScheduleDescription(""))
	assert.NoError(t, ValidateScheduleDescription("Short description"))
	assert.NoError(t, ValidateScheduleDescription(string(make([]byte, MAX_SCHEDULE_DESCRIPTION_LEN))))
	assert.Error(t, ValidateScheduleDescription(string(make([]byte, MAX_SCHEDULE_DESCRIPTION_LEN+1))))
}

func TestIsValidScheduleID(t *testing.T) {
	validIDs := []string{
		"after-hours",
		"after-hours-and-weekends",
		"work_hours.v1",
		"123e4567-e89b-12d3-a456-426614174000",
		"sch-1",
	}
	for _, id := range validIDs {
		assert.True(t, IsValidScheduleID(id), "expected valid: %s", id)
	}

	invalidIDs := []string{
		"",
		" ",
		"after hours",
		"sch/invalid",
		"sch?query",
		"sch#hash",
		string(make([]byte, MAX_SCHEDULE_ID_LEN+1)), // too long
	}
	for _, id := range invalidIDs {
		assert.False(t, IsValidScheduleID(id), "expected invalid: %s", id)
	}
}
