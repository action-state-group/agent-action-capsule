/**
 * Whether `value` is an RFC 3339 date-time: a calendar date in years 0000 to
 * 9999, any offset or fraction, second 60 only where a leap second can be: the
 * last minute of a month in UTC (RFC 3339 section 5.7).
 */
export function isRfc3339(value: string): boolean {
  const m =
    /^(\d{4})-(\d\d)-(\d\d)[Tt](\d\d):(\d\d):(\d\d)(?:\.\d+)?(?:[Zz]|([+-]\d\d):(\d\d))$/u.exec(
      value,
    );
  if (m === null) return false;
  const [year, month, day, hour, minute, second, offsetHour, offsetMinute] = m
    .slice(1)
    .map((part) => Number(part ?? 0)) as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  // Day 0 of the next month is the last of this one; setUTCFullYear takes a
  // year below 100 as written.
  const last = new Date(0);
  last.setUTCFullYear(year, month, 0);
  const lastDay = last.getUTCDate();
  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > lastDay ||
    hour > 23 ||
    minute > 59 ||
    second > 60 ||
    Math.abs(offsetHour) > 23 ||
    offsetMinute > 59
  )
    return false;
  if (second < 60) return true;
  const offset = 60 * Math.abs(offsetHour) + offsetMinute;
  const utcMinute =
    60 * hour + minute + (m[7]?.startsWith("-") ? offset : -offset);
  return (
    (utcMinute === 1439 && day === lastDay) ||
    // 23:59 UTC on the day before.
    (utcMinute === -1 && day === 1)
  );
}

/**
 * Whether `value` is an RFC 3339 date-time whose offset may be absent: a source
 * that states no time zone is carried as given, and none is assumed. Second 60
 * is then allowed at any minute, as its UTC minute is not known.
 */
export function isSourceTime(value: string): boolean {
  const second = value.slice(17, 19).replace("60", "59");
  return (
    isRfc3339(value) ||
    isRfc3339(`${value.slice(0, 17)}${second}${value.slice(19)}Z`)
  );
}
