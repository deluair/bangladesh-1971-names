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
 * Format a finite number as a fixed-decimal string, rounding half away from zero
 * in both directions.
 *
 * Number.prototype.toFixed rounds the underlying IEEE-754 binary double rather
 * than the decimal figure, which can under-round exact decimal midpoints such as
 * 25.725 -> "25.72" or 1.005 -> "1.00". Scaling the decimal string representation
 * moves the rounding boundary onto a midpoint binary floating point represents
 * cleanly, and explicit symmetric rounding avoids Math.round's asymmetry on
 * negative half-integers.
 *
 * Returns an empty string for non-finite values (NaN, +/-Infinity) and normalizes
 * negative zero to unsigned zero ("0.00").
 *
 * @param {number} value finite number
 * @param {number} digits integer decimal places in [0, 20]
 */
export function fixed(value, digits) {
  if (value === null || value === undefined || typeof value === 'boolean') return '';
  if (typeof value === 'string' && value.trim() === '') return '';
  const num = Number(value);
  if (!Number.isFinite(num)) return '';
  if (!Number.isInteger(digits) || digits < 0 || digits > 20) {
    throw new RangeError('digits must be an integer between 0 and 20');
  }
  if (Math.abs(num) >= 1e21) {
    return num.toFixed(digits);
  }
  const scaled = Number(`${num.toFixed(digits + 4)}e${digits}`);
  const rounded = Math.sign(scaled) * Math.round(Math.abs(scaled));
  const normalized = rounded === 0 ? 0 : rounded / 10 ** digits;
  return normalized.toFixed(digits);
}
