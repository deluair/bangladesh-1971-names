/**
 * Shared number formatting helpers.
 * Bengali-first platform: in Bangla mode render digits with Bengali numerals.
 */

const BN_DIGITS = '০১২৩৪৫৬৭৮৯';

/** Convert ASCII digits in a string/number to Bengali numerals. */
export function toBengaliDigits(value) {
  return String(value).replace(/[0-9]/g, (d) => BN_DIGITS[d]);
}

/**
 * Format a value for display, converting digits to Bengali numerals in Bangla mode.
 * Preserves any non-digit characters (units, separators, signs).
 * @param {number|string} value
 * @param {string} lang 'bn' | 'en'
 */
export function formatBnNumber(value, lang = 'bn') {
  if (value === null || value === undefined) return '';
  return lang === 'bn' ? toBengaliDigits(value) : String(value);
}

/**
 * A number as a fixed-decimal string, rounding a half away from zero in both
 * directions.
 *
 * Number.prototype.toFixed rounds the binary double rather than the decimal the
 * figure means, so it prints one hundredth less than the source wherever the
 * intended value sits exactly on a rounding boundary and the arithmetic that
 * produced it left the nearest double a hair below. Two live cases: the tax
 * incidence of six china-import duty presets is exactly 25.725%, 28.725% or
 * 13.575%, against the Total Tax Incidence NBR prints in the same panel; and any
 * import value congruent to 50,000 mod 100,000 thousand USD is an exact one
 * decimal midpoint.
 *
 * The rounding is therefore done on the decimal string: toFixed(digits + 4)
 * drops the accumulated float error, which never reaches that far, the exponent
 * shift puts the rounding position on a midpoint that binary can hold exactly,
 * and the round away from zero is written out rather than left to Math.round,
 * which rounds a half towards positive infinity.
 *
 * @param {number} value finite, and well under 1e21 where toFixed goes exponential
 * @param {number} digits decimal places, 0 or more
 */
export function fixed(value, digits) {
  const scaled = Number(`${value.toFixed(digits + 4)}e${digits}`);
  const rounded = Math.sign(scaled) * Math.round(Math.abs(scaled));
  return (rounded / 10 ** digits).toFixed(digits);
}
