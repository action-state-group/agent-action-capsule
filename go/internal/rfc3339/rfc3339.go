// SPDX-License-Identifier: BSD-3-Clause

// Package rfc3339 reads the dates the Evidence Result and dataset gates
// share: an RFC 3339 date-time with an offset, as a UTC calendar day, and a
// YYYY-MM-DD calendar day. IsDateTime is the Class 1 verifier's form check.
package rfc3339

import (
	"regexp"
	"strconv"
	"time"
)

// rfc3339WithOffset is RFC 3339 section 5.6 with a required offset, the
// grammar the Python reference (RFC3339_WITH_OFFSET) and the TypeScript
// reader (ts/src/result-root.ts utcDateOf) apply. A leap second is refused.
var (
	rfc3339WithOffset   = regexp.MustCompile(`\A([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?(?:[Zz]|([+-])([0-9]{2}):([0-9]{2}))\z`)
	calendarDatePattern = regexp.MustCompile(`\A([0-9]{4})-([0-9]{2})-([0-9]{2})\z`)
)

// Day is a calendar date as yyyymmdd, so dates compare as integers.
type Day int

func validDate(year, month, dayOfMonth int) bool {
	if year < 1 || year > 9999 || month < 1 || month > 12 || dayOfMonth < 1 {
		return false
	}
	return time.Date(year, time.Month(month), dayOfMonth, 0, 0, 0, 0, time.UTC).Day() == dayOfMonth
}

func atoi(parts []string) []int {
	out := make([]int, len(parts))
	for i, part := range parts {
		out[i], _ = strconv.Atoi(part)
	}
	return out
}

// CalendarDate reads a YYYY-MM-DD value: a date that exists, in years
// 0001 to 9999.
func CalendarDate(value string) (Day, bool) {
	match := calendarDatePattern.FindStringSubmatch(value)
	if match == nil {
		return 0, false
	}
	n := atoi(match[1:4])
	if !validDate(n[0], n[1], n[2]) {
		return 0, false
	}
	return Day(n[0]*10000 + n[1]*100 + n[2]), true
}

// dateTime matches an RFC 3339 date-time and returns its numbers in order
// (year, month, day, hour, minute, second) and its offset's hours and
// minutes, with every range checked but the upper one of the second; year 0000
// is one of RFC 3339's years.
func dateTime(value string) (n []int, sign string, offset [2]int, ok bool) {
	match := rfc3339WithOffset.FindStringSubmatch(value)
	if match == nil {
		return nil, "", offset, false
	}
	n = atoi(match[1:7])
	year := n[0]
	if year == 0 {
		year = 2000 // both are leap years; validDate starts at year 1
	}
	if n[3] > 23 || n[4] > 59 || !validDate(year, n[1], n[2]) {
		return nil, "", offset, false
	}
	if sign = match[7]; sign != "" {
		offset = [2]int(atoi(match[8:10]))
		if offset[0] > 23 || offset[1] > 59 {
			return nil, "", offset, false
		}
	}
	return n, sign, offset, true
}

// IsDateTime reports whether value is an RFC 3339 date-time: a calendar date
// in years 0000 to 9999, any offset or fraction, second 60 only where a leap
// second can be: the last minute of a month in UTC (RFC 3339 section 5.7).
func IsDateTime(value string) bool {
	n, sign, parts, ok := dateTime(value)
	if !ok || n[5] < 60 {
		return ok
	}
	offset := parts[0]*60 + parts[1]
	if sign == "-" {
		offset = -offset
	}
	lastDay := time.Date(n[0], time.Month(n[1])+1, 0, 0, 0, 0, 0, time.UTC).Day()
	switch n[3]*60 + n[4] - offset {
	case 1439:
		return n[5] == 60 && n[2] == lastDay
	case -1: // 23:59 UTC on the day before
		return n[5] == 60 && n[2] == 1
	}
	return false
}

// IsSourceTime reports whether value is an RFC 3339 date-time whose offset may
// be absent: a source that states no time zone is carried as given, and none is
// assumed. Second 60 is then allowed at any minute, as its UTC minute is not
// known.
func IsSourceTime(value string) bool {
	if IsDateTime(value) {
		return true
	}
	if len(value) >= 19 && value[17:19] == "60" {
		value = value[:17] + "59" + value[19:]
	}
	return IsDateTime(value + "Z")
}

// UTCDate is the UTC calendar date of an RFC 3339 date-time with an offset,
// refused when the instant falls outside years 0001 to 9999 in UTC.
func UTCDate(value string) (Day, bool) {
	n, sign, parts, ok := dateTime(value)
	if !ok || n[0] == 0 || n[5] > 59 {
		return 0, false
	}
	offset := parts[0]*60 + parts[1]
	if sign == "-" {
		offset = -offset
	}
	utc := time.Date(n[0], time.Month(n[1]), n[2], n[3], n[4]-offset, n[5], 0, time.UTC)
	if utc.Year() < 1 || utc.Year() > 9999 {
		return 0, false
	}
	return Day(utc.Year()*10000 + int(utc.Month())*100 + utc.Day()), true
}
