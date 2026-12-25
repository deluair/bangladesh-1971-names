import assert from 'node:assert/strict';
import test from 'node:test';
import { buildAdminNamesBn, langOf, placeSearchKey } from '../../src/utils/adminNames1971Bn.js';
import { fixed, formatBnNumber, toBengaliDigits } from '../../src/utils/formatNumber.js';

test('toBengaliDigits and formatBnNumber convert ASCII digits while preserving punctuation', () => {
  assert.equal(toBengaliDigits('1971-05-20'), '১৯৭১-০৫-২০');
  assert.equal(toBengaliDigits(104820), '১০৪৮২০');
  assert.equal(formatBnNumber(42, 'bn'), '৪২');
  assert.equal(formatBnNumber(42, 'en'), '42');
  assert.equal(formatBnNumber(null, 'bn'), '');
  assert.equal(formatBnNumber(undefined, 'bn'), '');
});

test('fixed rounds decimal midpoints away from zero and guards non-finite or edge inputs', () => {
  assert.equal(fixed(25.725, 2), '25.73');
  assert.equal(fixed(28.725, 2), '28.73');
  assert.equal(fixed(13.575, 2), '13.58');
  assert.equal(fixed(-25.725, 2), '-25.73');
  assert.equal(fixed(0.005, 2), '0.01');
  assert.equal(fixed(-0.001, 2), '0.00');
  assert.equal(fixed(-0, 2), '0.00');
  assert.equal(fixed(10, 0), '10');
  assert.equal(fixed(Number.NaN, 2), '');
  assert.equal(fixed(Number.POSITIVE_INFINITY, 2), '');
  assert.equal(fixed(Number.NEGATIVE_INFINITY, 2), '');
  assert.equal(fixed(null, 2), '');
  assert.equal(fixed(undefined, 2), '');
  assert.equal(fixed('', 2), '');
  assert.equal(fixed('   ', 2), '');
  assert.equal(fixed(false, 2), '');
  assert.equal(fixed(true, 2), '');
  assert.equal(fixed('25.725', 2), '25.73');
  assert.throws(() => fixed(1.5, -1), RangeError);
  assert.throws(() => fixed(1.5, 21), RangeError);
  assert.throws(() => fixed(1.5, 1.5), RangeError);
});

test('buildAdminNamesBn resolves Bangla upazila and union names with safe fallbacks', () => {
  const names = buildAdminNamesBn({
    districts: [
      {
        slug: 'bagerhat',
        upazilas: [
          {
            upazila_en: 'Bagerhat Sadar',
            upazila_bn: 'বাগেরহাট সদর',
            unions: [{ union_en: 'Baruipara', union_bn: 'বারুইপাড়া' }],
          },
          {
            upazila_en: 'City / Municipal Area',
            upazila_bn: 'শহর বা পৌর এলাকা',
            unions: [],
          },
        ],
      },
    ],
  });

  assert.equal(names.upazila('bagerhat', 'Bagerhat Sadar'), 'বাগেরহাট সদর');
  assert.equal(names.union('bagerhat', 'Bagerhat Sadar', 'Baruipara'), 'বারুইপাড়া');
  assert.equal(names.upazila('bagerhat', ''), '');
  assert.equal(names.upazila('bagerhat', 'Unknown'), 'Unknown');
  assert.equal(names.union('bagerhat', 'Bagerhat Sadar', ''), '');
  assert.equal(names.union('bagerhat', 'Bagerhat Sadar', 'Unknown'), 'Unknown');
});

test('placeSearchKey normalizes NFC/NFD Bangla characters and langOf detects Latin text', () => {
  const composed = 'অযোধ্যা য়ড়ঢ়';
  const decomposed = 'অযোধ্যা \u09af\u09bc\u09a1\u09bc\u09a2\u09bc';
  assert.equal(placeSearchKey(composed), placeSearchKey(decomposed));
  assert.equal(placeSearchKey('  Bagerhat  '), 'bagerhat');
  assert.equal(langOf('Bagerhat'), 'en');
  assert.equal(langOf('বাগেরহাট'), undefined);
  assert.equal(langOf(null), undefined);
  assert.equal(langOf(undefined), undefined);
  assert.equal(langOf(''), undefined);

  const partial = buildAdminNamesBn({ districts: [{ slug: 'x' }] });
  assert.equal(partial.upazila('x', 'Foo'), 'Foo');
  assert.equal(partial.union('x', 'Foo', 'Bar'), 'Bar');
});
