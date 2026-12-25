import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { fixed, toBengaliDigits } from '../utils/formatNumber';
import HumanIdentityGateBn from './HumanIdentityGateBn';
import { buildAdminNamesBn, placeSearchKey } from '../utils/adminNames1971Bn';

const HIERARCHY_URL = '/data/reckoning-1971/admin_hierarchy_4level.bn.json';
const SHARD_BASE_URL = '/data/reckoning-1971/villages-bn';
const DEFAULT_SUBMIT_URL = '/api/1971-roster/multilevel-submit';
const DEFAULT_TAKEDOWN_URL = '/api/1971-roster/takedown';
const OFFLINE_DRAFTS_STORAGE_KEY = 'bdf_1971_offline_drafts_v1';
const AUTOSAVE_DRAFT_ID = 'autosave-current';
const MAX_OFFLINE_DRAFTS = 25;

const FALLBACK_UPAZILA_EN = 'City / Municipal Area';
const FALLBACK_UNION_EN = 'Municipal / Unspecified Ward';
// Display text only; submissions keep the English key.
const PLACE_LABEL_BN = {
  [FALLBACK_UPAZILA_EN]: 'শহর / পৌর এলাকা',
  [FALLBACK_UNION_EN]: 'পৌর এলাকা / ওয়ার্ড অনির্দিষ্ট',
};
const placeLabel = (en, bn) => bn || PLACE_LABEL_BN[en] || en;
const MISSING_BN = 'এই তথ্য এখন পাওয়া যাচ্ছে না';

const GEO_LEVEL_TABS = [
  {
    key: 'district',
    stepBn: '১',
    titleBn: 'জেলা পর্যায়ে',
    countKey: 'districts',
    unitBn: 'জেলা',
    exampleBn: 'যেমন: জেলা স্মৃতিফলক বা জেলাভিত্তিক তালিকা',
    prefix: 'DIST',
  },
  {
    key: 'upazila',
    stepBn: '২',
    titleBn: 'উপজেলা / থানা পর্যায়ে',
    countKey: 'upazilas',
    unitBn: 'উপজেলা',
    exampleBn: 'যেমন: উপজেলার নির্ঘণ্ট বা গণকবর',
    prefix: 'UPZ',
  },
  {
    key: 'union',
    stepBn: '৩',
    titleBn: 'ইউনিয়ন / পৌরসভা পর্যায়ে',
    countKey: 'unions_and_wards',
    unitBn: 'ইউনিয়ন/ওয়ার্ড',
    exampleBn: 'যেমন: হাট-বাজার বা খেয়াঘাট গণহত্যা',
    prefix: 'UNI',
  },
  {
    key: 'village',
    stepBn: '৪',
    titleBn: 'গ্রাম / মহল্লা / ওয়ার্ড পর্যায়ে',
    countKey: 'settlements',
    unitBn: 'গ্রাম ও ওয়ার্ড',
    exampleBn: 'সুনির্দিষ্ট গ্রামভিত্তিক সাক্ষ্য',
    prefix: 'VIL',
  },
];

const CUSTODIAN_ROLES = [
  {
    value: 'mosque_imam',
    labelBn: 'মসজিদ কমিটি/ইমাম',
    hintBn: 'স্থানীয় প্রতিষ্ঠানের প্রত্যয়ন',
    isFourCustodian: true,
  },
  {
    value: 'temple_puja_committee',
    labelBn: 'মন্দির/পূজা কমিটি',
    hintBn: 'স্থানীয় প্রতিষ্ঠানের প্রত্যয়ন',
    isFourCustodian: true,
  },
  {
    value: 'head_teacher',
    labelBn: 'প্রধান শিক্ষক',
    hintBn: 'স্থানীয় প্রতিষ্ঠানের প্রত্যয়ন',
    isFourCustodian: true,
  },
  {
    value: 'up_secretary_village_police',
    labelBn: 'ইউপি সচিব/গ্রাম পুলিশ',
    hintBn: 'স্থানীয় প্রতিষ্ঠানের প্রত্যয়ন',
    isFourCustodian: true,
  },
  {
    value: 'family_or_witness',
    labelBn: 'পরিবার বা প্রত্যক্ষদর্শী',
    hintBn: 'শহীদ পরিবার, প্রত্যক্ষদর্শী বা প্রবাসী স্বজন',
    isFourCustodian: false,
  },
];

const REPORT_TYPE_OPTIONS = [
  { value: 'INDIVIDUAL_KILLING', labelBn: 'একক হত্যাকাণ্ড / ব্যক্তিগত শহীদ (একজন বা কয়েকজন)' },
  { value: 'FORCED_DISAPPEARANCE', labelBn: 'গুম, অপহরণ ও নিখোঁজ (ধরে নিয়ে যাওয়ার পর আর ফেরেননি)' },
  { value: 'TORTURE_CUSTODY_DEATH', labelBn: 'আটক ও নির্যাতনে মৃত্যু (ক্যাম্প, থানা বা নির্যাতনকেন্দ্র)' },
  { value: 'KILLING_OR_MASSACRE', labelBn: 'গণহত্যা বা সমষ্টিগত হত্যাকাণ্ড' },
  { value: 'COMBAT_MARTYR', labelBn: 'সম্মুখযুদ্ধে শহীদ মুক্তিযোদ্ধা' },
  { value: 'BOMBING_SHELLING_ARSON', labelBn: 'গোলাবর্ষণ, বিমান হামলা বা অগ্নিসংযোগে মৃত্যু' },
  { value: 'REFUGEE_CAMP_DEATH', labelBn: 'শরণার্থী পথ বা শিবিরে অনাহার, কলেরা বা রোগে মৃত্যু' },
  { value: 'MARTYR_NAME_RECORD', labelBn: 'শহীদের নামভিত্তিক পারিবারিক নথি' },
  { value: 'MEMORIAL_OR_PLAQUE', labelBn: 'স্মৃতিফলক, নামফলক বা বইয়ের তালিকা' },
  { value: 'BODDHOBHUMI_SITE', labelBn: 'বধ্যভূমি বা চিহ্নিত স্থান' },
  { value: 'MASS_GRAVE', labelBn: 'গণকবর' },
  { value: 'TORTURE_CAMP', labelBn: 'নির্যাতন কেন্দ্র বা ক্যাম্প' },
  { value: 'CONFIRMED_NO_KILLINGS_1971', labelBn: '১৯৭১-এ এখানে কোনো হত্যাকাণ্ড বা নিখোঁজ ঘটেনি (শূন্য-প্রতিবেদন)' },
  { value: 'CORRECTION_OR_ADDENDUM', labelBn: 'বিদ্যমান তথ্যের সংশোধনী বা সংযোজন' },
];

const PII_CHECKS = [
  {
    re: /(?:\+?88)?01[3-9]\d{8}|০১[৩-৯][০-৯]{8}/,
    msgBn: 'বিবরণে সম্ভাব্য মোবাইল নম্বর রয়েছে। জীবিত ব্যক্তির ফোন নম্বর মুছে দিন।',
  },
  {
    re: /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i,
    msgBn: 'বিবরণে ইমেইল ঠিকানা রয়েছে। প্রকাশ্য অংশে ব্যক্তিগত ইমেইল যুক্ত করবেন না।',
  },
];

// Explicit allowlist sanitizer: NEVER persists perpetrator_note or sealed fields to localStorage.
function sanitizeDraftPayload(rawPayload) {
  if (!rawPayload || typeof rawPayload !== 'object') return null;
  const estVal = rawPayload.estimated_killed;
  const nsumTotalVal = rawPayload.nsum_para_total_households_1971;
  const nsumErasedVal = rawPayload.nsum_erased_families_count;
  return {
    geo_level: String(rawPayload.geo_level || 'district'),
    canonical_geo_key: String(rawPayload.canonical_geo_key || ''),
    district_slug: String(rawPayload.district_slug || ''),
    upazila_en: String(rawPayload.upazila_en || ''),
    union_en: String(rawPayload.union_en || ''),
    settlement_id: String(rawPayload.settlement_id || ''),
    settlement_name_bn: String(rawPayload.settlement_name_bn || ''),
    report_type: String(rawPayload.report_type || 'KILLING_OR_MASSACRE'),
    incident_date: String(rawPayload.incident_date || ''),
    estimated_killed:
      estVal === null || estVal === undefined || !Number.isFinite(Number(estVal))
        ? null
        : Number(estVal),
    named_martyrs_count: Number.isFinite(Number(rawPayload.named_martyrs_count))
      ? Number(rawPayload.named_martyrs_count)
      : 0,
    named_martyrs: Array.isArray(rawPayload.named_martyrs)
      ? rawPayload.named_martyrs
          .filter((v) => String(v?.name || '').trim())
          .slice(0, 50)
          .map((v) => ({
            name: String(v.name).trim(),
            father_or_husband_name: String(v.father_or_husband_name || ''),
            age_1971: v.age_1971 ?? '',
            occupation: String(v.occupation || ''),
            gender: String(v.gender || ''),
          }))
      : [],
    nsum_para_total_households_1971:
      nsumTotalVal === null || nsumTotalVal === undefined || !Number.isFinite(Number(nsumTotalVal))
        ? null
        : Number(nsumTotalVal),
    nsum_erased_families_count:
      nsumErasedVal === null ||
      nsumErasedVal === undefined ||
      !Number.isFinite(Number(nsumErasedVal))
        ? null
        : Number(nsumErasedVal),
    nsum_erased_family_surnames_bn: String(rawPayload.nsum_erased_family_surnames_bn || ''),
    custodian_role: String(rawPayload.custodian_role || 'family_or_witness'),
    custodian_institution_bn: String(rawPayload.custodian_institution_bn || ''),
    is_proxy_elder: Boolean(rawPayload.is_proxy_elder),
    proxy_elder_cohort_bn: String(rawPayload.proxy_elder_cohort_bn || ''),
    plaque_or_document_citation_bn: String(rawPayload.plaque_or_document_citation_bn || ''),
    source_urls: Array.isArray(rawPayload.source_urls)
      ? rawPayload.source_urls.map((u) => String(u || '').trim()).filter(Boolean).slice(0, 10)
      : [],
    narrative_bn: String(rawPayload.narrative_bn || ''),
    recruitment_channel: String(rawPayload.recruitment_channel || 'organic_browse'),
  };
}

function readOfflineDrafts() {
  if (typeof window === 'undefined' || !window.localStorage) return [];
  try {
    const raw = window.localStorage.getItem(OFFLINE_DRAFTS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item) => item && typeof item === 'object' && item.payload)
      .map((item) => ({
        draft_id: String(item.draft_id || `draft-${Date.now()}`),
        kind: item.kind === 'queued_submit' ? 'queued_submit' : 'autosave',
        saved_at: String(item.saved_at || ''),
        canonical_geo_key: String(item.canonical_geo_key || item.payload.canonical_geo_key || ''),
        had_sealed_note_omitted: Boolean(item.had_sealed_note_omitted),
        payload: sanitizeDraftPayload(item.payload),
      }))
      .filter((item) => item.payload && item.payload.district_slug)
      .slice(0, MAX_OFFLINE_DRAFTS);
  } catch {
    return [];
  }
}

function writeOfflineDrafts(drafts) {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    const safeList = (Array.isArray(drafts) ? drafts : [])
      .map((item) => ({
        draft_id: String(item.draft_id || `draft-${Date.now()}`),
        kind: item.kind === 'queued_submit' ? 'queued_submit' : 'autosave',
        saved_at: String(item.saved_at || new Date().toISOString()),
        canonical_geo_key: String(item.canonical_geo_key || ''),
        had_sealed_note_omitted: Boolean(item.had_sealed_note_omitted),
        payload: sanitizeDraftPayload(item.payload),
      }))
      .filter((item) => item.payload && item.payload.district_slug)
      .slice(0, MAX_OFFLINE_DRAFTS);
    if (safeList.length === 0) {
      window.localStorage.removeItem(OFFLINE_DRAFTS_STORAGE_KEY);
    } else {
      window.localStorage.setItem(OFFLINE_DRAFTS_STORAGE_KEY, JSON.stringify(safeList));
    }
  } catch {
    // Ignore storage quota or private-mode restrictions
  }
}

function isDraftReadyForSubmit(payload) {
  if (!payload || !payload.district_slug) return false;
  if ((payload.geo_level === 'upazila' || payload.geo_level === 'union') && !payload.upazila_en) {
    return false;
  }
  if (payload.geo_level === 'union' && !payload.union_en) return false;
  if (payload.geo_level === 'village' && !payload.settlement_id) return false;
  const combined = `${payload.narrative_bn || ''} ${payload.plaque_or_document_citation_bn || ''}`;
  if (PII_CHECKS.some((rule) => rule.re.test(combined))) return false;
  if (
    !String(payload.narrative_bn || '').trim() &&
    !String(payload.plaque_or_document_citation_bn || '').trim() &&
    !(Array.isArray(payload.named_martyrs) && payload.named_martyrs.length > 0) &&
    payload.report_type !== 'CONFIRMED_NO_KILLINGS_1971'
  ) {
    return false;
  }
  return true;
}

async function copyTextToClipboard(text) {
  if (!text) return false;
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fallback below
    }
  }
  if (typeof document === 'undefined') return false;
  try {
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(area);
    return Boolean(ok);
  } catch {
    return false;
  }
}

function toAsciiDigits(value) {
  return String(value ?? '').replace(/[০-৯]/g, (ch) => String('০১২৩৪৫৬৭৮৯'.indexOf(ch)));
}

function formatBnInt(value) {
  if (value === null || value === undefined || !Number.isFinite(Number(value))) {
    return MISSING_BN;
  }
  return toBengaliDigits(Math.round(Number(value)).toLocaleString('en-IN'));
}

function parseOptionalInt(rawValue) {
  const cleaned = toAsciiDigits(rawValue).replace(/,/g, '').trim();
  if (!cleaned) return null;
  if (!/^\d+$/.test(cleaned)) return Number.NaN;
  return Number.parseInt(cleaned, 10);
}

function slugifyAdminToken(value) {
  return String(value || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

function buildCanonicalGeoKey({
  geoLevel,
  districtSlug,
  upazilaEn,
  unionEn,
  settlementId,
}) {
  const distTok = slugifyAdminToken(districtSlug);
  if (!distTok) return '';
  if (geoLevel === 'district') return `ADMIN:DIST:${distTok}`;
  if (geoLevel === 'upazila') {
    const upzTok = slugifyAdminToken(upazilaEn);
    return upzTok ? `ADMIN:UPZ:${distTok}:${upzTok}` : '';
  }
  if (geoLevel === 'union') {
    const upzTok = slugifyAdminToken(upazilaEn);
    const uniTok = slugifyAdminToken(unionEn);
    return upzTok && uniTok ? `ADMIN:UNI:${distTok}:${upzTok}:${uniTok}` : '';
  }
  const sid = String(settlementId || '').trim();
  return sid ? `ADMIN:VIL:${distTok}:${sid}` : '';
}

function escapeCsvCell(value) {
  const str = String(value ?? '');
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function buildBulkCsvContent(context) {
  const headers = [
    'geo_level (district|upazila|union|village)',
    'district_slug (জেলার ইংরেজি স্লাগ)',
    'upazila_en (উপজেলা/থানা)',
    'union_en (ইউনিয়ন/ওয়ার্ড)',
    'settlement_id (গ্রাম আইডি - শুধু village স্তরে)',
    'settlement_name_bn (গ্রাম/মহল্লার বাংলা নাম)',
    'canonical_geo_key (স্বয়ংক্রিয় ADMIN কী)',
    'report_type (প্রতিবেদনের ধরন)',
    'incident_date (১৯৭১ তারিখ YYYY-MM-DD বা YYYY-MM)',
    'estimated_killed (আনুমানিক শহীদ সংখ্যা)',
    'named_martyrs_count (নাম-জানা শহীদ সংখ্যা)',
    'custodian_role (mosque_imam|temple_puja_committee|head_teacher|up_secretary_village_police|family_or_witness)',
    'custodian_institution_bn (প্রতিষ্ঠানের নাম)',
    'is_proxy_elder (true|false - প্রবীণের পক্ষে)',
    'proxy_elder_cohort_bn (১৯৭১-এ প্রবীণের আনুমানিক বয়স/পরিচয়)',
    'nsum_para_total_households_1971 (১৯৭১-এ পাড়ায় আনুমানিক মোট পরিবার)',
    'nsum_erased_families_count (সম্পূর্ণ নিশ্চিহ্ন পরিবার সংখ্যা)',
    'plaque_or_document_citation_bn (স্মৃতিফলক/ছবি/দলিলে উৎস-টীকা)',
    'narrative_bn (সংক্ষিপ্ত ঐতিহাসিক বিবরণ)',
    'perpetrator_note_sealed (সিলগালা নোট - প্রকাশ্যে দেখানো হবে না)',
  ];

  const distSlug = context.districtSlug || 'khulna';
  const upz = context.upazilaEn || 'Dumuria';
  const uni = context.unionEn || 'Atlia';

  const exampleRows = [
    [
      'district',
      distSlug,
      '',
      '',
      '',
      '',
      `ADMIN:DIST:${slugifyAdminToken(distSlug)}`,
      'MEMORIAL_OR_PLAQUE',
      '1971-05',
      '120',
      '45',
      'head_teacher',
      'উদাহরণ: জেলা স্মৃতিফলক প্রতিলিপি প্রকল্প',
      'false',
      '',
      '',
      '',
      'জেলা মুক্তিযোদ্ধা কমপ্লেক্স স্মৃতিফলকের ছবি (তারিখ ও স্থান উল্লেখ করুন)',
      'স্মৃতিফলক থেকে সংগৃহীত জেলাভিত্তিক শহীদ তালিকার সারসংক্ষেপ।',
      '',
    ],
    [
      'upazila',
      distSlug,
      upz,
      '',
      '',
      '',
      buildCanonicalGeoKey({
        geoLevel: 'upazila',
        districtSlug: distSlug,
        upazilaEn: upz,
      }),
      'BODDHOBHUMI_SITE',
      '1971-05-20',
      '35',
      '12',
      'up_secretary_village_police',
      'উদাহরণ: উপজেলা পরিষদ নথি',
      'true',
      '১৯৭১-এ বয়স ২৩, স্থানীয় প্রবীণ',
      '',
      '',
      'উপজেলা মুক্তিযুদ্ধের ইতিহাস গ্রন্থ, পৃষ্ঠা ৪২',
      'উপজেলা পর্যায়ের গণকবর ও প্রত্যক্ষদর্শীর বিবরণ।',
      '',
    ],
    [
      'union',
      distSlug,
      upz,
      uni,
      '',
      '',
      buildCanonicalGeoKey({
        geoLevel: 'union',
        districtSlug: distSlug,
        upazilaEn: upz,
        unionEn: uni,
      }),
      'KILLING_OR_MASSACRE',
      '1971-05-20',
      '28',
      '9',
      'mosque_imam',
      'উদাহরণ: হাট-বাজার কেন্দ্রীয় মসজিদ কমিটি',
      'false',
      '',
      '60',
      '4',
      'ইউনিয়ন স্মৃতিস্তম্ভ ও স্থানীয় প্রবীণদের যৌথ সাক্ষ্য',
      'হাট-বাজার ও খেয়াঘাট এলাকায় সংঘটিত ঘটনার বিবরণ।',
      '',
    ],
    [
      'village',
      'khulna',
      'Dumuria',
      'Atlia',
      'VIL_47_30_109_030_64080',
      'চুকনগর',
      'ADMIN:VIL:khulna:VIL_47_30_109_030_64080',
      'KILLING_OR_MASSACRE',
      '1971-05-20',
      '150',
      '18',
      'temple_puja_committee',
      'উদাহরণ: চুকনগর পূজা কমিটি',
      'true',
      '১৯৭১-এ বয়স ১৯, প্রত্যক্ষদর্শী',
      '80',
      '12',
      'স্থানীয় স্মৃতিস্তম্ভ ও পাড়ার প্রবীণদের মৌখিক সাক্ষ্য',
      'নির্দিষ্ট গ্রামের পাড়াভিত্তিক শহীদ ও সম্পূর্ণ নিশ্চিহ্ন পরিবারের বিবরণ।',
      '',
    ],
  ];

  const lines = [
    headers.map(escapeCsvCell).join(','),
    ...exampleRows.map((row) => row.map(escapeCsvCell).join(',')),
  ];
  return `\uFEFF${lines.join('\r\n')}\r\n`;
}

function parseVillageShardRows(shardPayload) {
  if (!shardPayload || !Array.isArray(shardPayload.columns) || !Array.isArray(shardPayload.rows)) {
    return [];
  }
  const cols = shardPayload.columns;
  const idxId = cols.indexOf('id');
  const idxBn = cols.indexOf('name_bn');
  const idxEn = cols.indexOf('name_en');
  const idxType = cols.indexOf('type');
  const idxUow = cols.indexOf('union_or_ward');
  const idxUpz = cols.indexOf('upazila');
  const idxStatus = cols.indexOf('status');
  const idxUnsure = cols.indexOf('name_unsure');

  return shardPayload.rows.map((row) => ({
    id: String(row[idxId] || ''),
    nameBn: String((row[idxUnsure] === 1 && row[idxEn]) || row[idxBn] || ''),
    nameBnSearch: String(row[idxBn] || ''),
    nameEn: String(row[idxEn] || ''),
    type: String(row[idxType] || 'r'),
    unionEn: String(row[idxUow] || '').trim() || FALLBACK_UNION_EN,
    upazilaEn: String(row[idxUpz] || '').trim() || FALLBACK_UPAZILA_EN,
    status: String(row[idxStatus] || 'U'),
  }));
}

const COMPONENT_CSS = `
.mlc-root {
  --mlc-paper: #faf8f3;
  --mlc-paper-tint: #f3efe5;
  --mlc-surface: #ffffff;
  --mlc-crimson: #7d2923;
  --mlc-crimson-hover: #601d18;
  --mlc-crimson-soft: rgba(125, 41, 35, 0.08);
  --mlc-crimson-border: rgba(125, 41, 35, 0.25);
  --mlc-teal: #007a63;
  --mlc-teal-hover: #005e4c;
  --mlc-teal-soft: rgba(0, 122, 99, 0.09);
  --mlc-teal-border: rgba(0, 122, 99, 0.28);
  --mlc-navy: #14304d;
  --mlc-navy-soft: rgba(20, 48, 77, 0.08);
  --mlc-navy-border: rgba(20, 48, 77, 0.24);
  --mlc-amber: #8a5200;
  --mlc-amber-soft: rgba(138, 82, 0, 0.09);
  --mlc-amber-border: rgba(138, 82, 0, 0.28);
  --mlc-ink: #141a17;
  --mlc-muted: #4a534e;
  --mlc-hairline: #e4ddd0;
  --mlc-hairline-strong: #cfc5b3;

  background: var(--mlc-paper);
  color: var(--mlc-ink);
  border: 1px solid var(--mlc-hairline);
  border-top: 4px solid var(--mlc-crimson);
  border-radius: 16px;
  padding: clamp(1.1rem, 2.5vw, 2rem);
  margin: 1.5rem 0;
  font-family: var(--bdf-font-bn, 'BDF Bangla', system-ui, sans-serif);
  line-height: 1.6;
  box-shadow: 0 4px 20px rgba(20, 26, 23, 0.05);
}

.mlc-root *,
.mlc-root *::before,
.mlc-root *::after {
  box-sizing: border-box;
}

.mlc-header {
  display: flex;
  flex-direction: column;
  gap: 0.7rem;
  padding-bottom: 1.15rem;
  border-bottom: 1px solid var(--mlc-hairline);
  margin-bottom: 1.25rem;
}

.mlc-header-top {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
}

.mlc-badge-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.45rem;
}

.mlc-badge {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  padding: 0.24rem 0.72rem;
  border-radius: 999px;
  font-size: 0.83rem;
  font-weight: 700;
  background: var(--mlc-crimson-soft);
  border: 1px solid var(--mlc-crimson-border);
  color: var(--mlc-crimson);
}

.mlc-badge-teal {
  background: var(--mlc-teal-soft);
  border-color: var(--mlc-teal-border);
  color: var(--mlc-teal);
}

.mlc-title {
  margin: 0;
  font-size: clamp(1.38rem, 2.6vw, 1.95rem);
  font-weight: 800;
  line-height: 1.24;
  color: var(--mlc-navy);
}

.mlc-lead {
  margin: 0;
  max-width: 78ch;
  font-size: 0.98rem;
  color: var(--mlc-muted);
}

.mlc-csv-btn {
  display: inline-flex;
  align-items: center;
  gap: 0.45rem;
  min-height: 42px;
  padding: 0.5rem 0.95rem;
  border-radius: 10px;
  border: 1px solid var(--mlc-teal);
  background: var(--mlc-surface);
  color: var(--mlc-teal);
  font-family: inherit;
  font-size: 0.88rem;
  font-weight: 700;
  cursor: pointer;
  transition: background 140ms ease, color 140ms ease;
}

.mlc-csv-btn:hover,
.mlc-csv-btn:focus-visible {
  background: var(--mlc-teal);
  color: #ffffff;
}

/* 4-Level Precision Tabs */
.mlc-tabs-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 0.65rem;
  margin-bottom: 1.25rem;
}

@media (min-width: 640px) {
  .mlc-tabs-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (min-width: 1024px) {
  .mlc-tabs-grid {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }
}

.mlc-level-tab {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  text-align: left;
  gap: 0.25rem;
  padding: 0.85rem 0.95rem;
  border-radius: 12px;
  border: 1.5px solid var(--mlc-hairline-strong);
  background: var(--mlc-surface);
  color: var(--mlc-ink);
  font-family: inherit;
  cursor: pointer;
  transition: border-color 140ms ease, background 140ms ease, box-shadow 140ms ease;
}

.mlc-level-tab:hover,
.mlc-level-tab:focus-visible {
  border-color: var(--mlc-teal);
  box-shadow: 0 2px 10px rgba(0, 122, 99, 0.09);
}

.mlc-level-tab.is-active {
  background: var(--mlc-navy);
  border-color: var(--mlc-navy);
  color: #ffffff;
  box-shadow: 0 4px 14px rgba(20, 48, 77, 0.18);
}

.mlc-tab-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
  gap: 0.4rem;
}

.mlc-tab-title {
  font-size: 0.96rem;
  font-weight: 800;
  line-height: 1.3;
}

.mlc-tab-count {
  padding: 0.12rem 0.5rem;
  border-radius: 999px;
  font-size: 0.83rem;
  font-weight: 700;
  background: var(--mlc-navy-soft);
  color: var(--mlc-navy);
  white-space: nowrap;
}

.mlc-level-tab.is-active .mlc-tab-count {
  background: rgba(255, 255, 255, 0.2);
  color: #ffffff;
}

.mlc-tab-example {
  font-size: 0.83rem;
  color: var(--mlc-muted);
  line-height: 1.4;
}

.mlc-level-tab.is-active .mlc-tab-example {
  color: rgba(255, 255, 255, 0.86);
}

/* Panels & Form Layout */
.mlc-card {
  background: var(--mlc-surface);
  border: 1px solid var(--mlc-hairline);
  border-radius: 14px;
  padding: clamp(0.95rem, 2.2vw, 1.35rem);
  margin-bottom: 1.05rem;
}

.mlc-section-title {
  margin: 0 0 0.35rem;
  font-size: 1.04rem;
  font-weight: 800;
  color: var(--mlc-navy);
}

.mlc-section-sub {
  margin: 0 0 0.9rem;
  font-size: 0.87rem;
  color: var(--mlc-muted);
}

.mlc-grid-2 {
  display: grid;
  grid-template-columns: 1fr;
  gap: 0.85rem;
}

@media (min-width: 720px) {
  .mlc-grid-2 {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.mlc-grid-3 {
  display: grid;
  grid-template-columns: 1fr;
  gap: 0.85rem;
}

@media (min-width: 760px) {
  .mlc-grid-3 {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
}

.mlc-field {
  display: flex;
  flex-direction: column;
  gap: 0.32rem;
  min-width: 0;
}

.mlc-label {
  font-size: 0.88rem;
  font-weight: 700;
  color: var(--mlc-navy);
}

.mlc-hint {
  font-size: 0.83rem;
  color: var(--mlc-muted);
}

.mlc-input,
.mlc-select,
.mlc-textarea {
  width: 100%;
  min-height: 44px;
  padding: 0.55rem 0.78rem;
  border-radius: 10px;
  border: 1px solid var(--mlc-hairline-strong);
  background: #ffffff;
  color: var(--mlc-ink);
  font-family: inherit;
  font-size: 0.94rem;
  line-height: 1.45;
}

.mlc-textarea {
  min-height: 98px;
  resize: vertical;
}

.mlc-input:focus,
.mlc-select:focus,
.mlc-textarea:focus {
  outline: 2px solid var(--mlc-teal);
  outline-offset: 1px;
  border-color: var(--mlc-teal);
}

.mlc-canonical-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.6rem;
  margin-top: 0.9rem;
  padding: 0.65rem 0.85rem;
  border-radius: 10px;
  background: var(--mlc-paper-tint);
  border: 1px dashed var(--mlc-hairline-strong);
  font-size: 0.84rem;
}

.mlc-code-pill {
  display: inline-block;
  padding: 0.16rem 0.55rem;
  border-radius: 6px;
  background: var(--mlc-navy);
  color: #ffffff;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 0.83rem;
  letter-spacing: 0.01em;
}

/* 4-Custodian Role Cards */
.mlc-role-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 0.55rem;
  margin-bottom: 0.85rem;
}

@media (min-width: 640px) {
  .mlc-role-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (min-width: 980px) {
  .mlc-role-grid {
    grid-template-columns: repeat(5, minmax(0, 1fr));
  }
}

.mlc-role-btn {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  text-align: left;
  gap: 0.2rem;
  padding: 0.65rem 0.75rem;
  border-radius: 10px;
  border: 1.5px solid var(--mlc-hairline-strong);
  background: var(--mlc-paper);
  color: var(--mlc-ink);
  font-family: inherit;
  cursor: pointer;
  transition: all 140ms ease;
}

.mlc-role-btn:hover,
.mlc-role-btn:focus-visible {
  border-color: var(--mlc-teal);
}

.mlc-role-btn.is-active {
  background: var(--mlc-teal-soft);
  border-color: var(--mlc-teal);
  color: var(--mlc-navy);
}

.mlc-role-name {
  font-size: 0.88rem;
  font-weight: 800;
}

.mlc-role-hint {
  font-size: 0.83rem;
  color: var(--mlc-muted);
}

/* Toggle & Special Boxes */
.mlc-toggle-row {
  display: flex;
  min-height: 44px;
  align-items: flex-start;
  gap: 0.6rem;
  padding: 0.72rem 0.85rem;
  border-radius: 10px;
  background: var(--mlc-navy-soft);
  border: 1px solid var(--mlc-navy-border);
  margin-top: 0.75rem;
  cursor: pointer;
}

.mlc-toggle-row input {
  margin-top: 0.22rem;
  width: 24px;
  height: 24px;
  accent-color: var(--mlc-teal);
  flex-shrink: 0;
}

.mlc-nsum-box {
  background: #f5fbf9;
  border: 1px solid var(--mlc-teal-border);
  border-radius: 12px;
  padding: 0.9rem 1rem;
  margin-top: 0.9rem;
}

.mlc-sealed-box {
  background: #fdf6f5;
  border: 1px solid var(--mlc-crimson-border);
  border-radius: 12px;
  padding: 0.9rem 1rem;
  margin-top: 0.9rem;
}

.mlc-alert {
  padding: 0.75rem 0.9rem;
  border-radius: 10px;
  font-size: 0.88rem;
  margin-top: 0.8rem;
}

.mlc-alert-warn {
  background: var(--mlc-amber-soft);
  border: 1px solid var(--mlc-amber-border);
  color: var(--mlc-amber);
}

.mlc-alert-error {
  background: var(--mlc-crimson-soft);
  border: 1px solid var(--mlc-crimson-border);
  color: var(--mlc-crimson);
}

.mlc-alert-success {
  background: var(--mlc-teal-soft);
  border: 1px solid var(--mlc-teal-border);
  color: var(--mlc-teal);
}

.mlc-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  margin-top: 1.15rem;
}

.mlc-submit-btn {
  min-height: 46px;
  padding: 0.65rem 1.45rem;
  border-radius: 11px;
  border: none;
  background: var(--mlc-crimson);
  color: #ffffff;
  font-family: inherit;
  font-size: 0.96rem;
  font-weight: 800;
  cursor: pointer;
  transition: background 140ms ease;
}

.mlc-submit-btn:hover,
.mlc-submit-btn:focus-visible {
  background: var(--mlc-crimson-hover);
}

.mlc-submit-btn:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

.mlc-secondary-btn {
  min-height: 42px;
  padding: 0.52rem 1rem;
  border-radius: 10px;
  border: 1px solid var(--mlc-hairline-strong);
  background: var(--mlc-surface);
  color: var(--mlc-navy);
  font-family: inherit;
  font-size: 0.88rem;
  font-weight: 700;
  cursor: pointer;
}

.mlc-secondary-btn:hover,
.mlc-secondary-btn:focus-visible {
  border-color: var(--mlc-navy);
}

.mlc-header-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.55rem;
}

.mlc-takedown-trigger {
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  min-height: 42px;
  padding: 0.5rem 0.92rem;
  border-radius: 10px;
  border: 1px solid var(--mlc-crimson-border);
  background: var(--mlc-crimson-soft);
  color: var(--mlc-crimson);
  font-family: inherit;
  font-size: 0.87rem;
  font-weight: 700;
  cursor: pointer;
  transition: background 140ms ease, color 140ms ease;
}

.mlc-takedown-trigger:hover,
.mlc-takedown-trigger:focus-visible,
.mlc-takedown-trigger.is-open {
  background: var(--mlc-crimson);
  color: #ffffff;
}

.mlc-offline-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  padding: 0.85rem 1rem;
  margin-bottom: 1.05rem;
  border-radius: 12px;
  background: #f2f8f6;
  border: 1px solid var(--mlc-teal-border);
  color: var(--mlc-navy);
}

.mlc-offline-copy {
  display: flex;
  flex-direction: column;
  gap: 0.2rem;
  min-width: 0;
}

.mlc-offline-title {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.45rem;
  font-size: 0.94rem;
  font-weight: 800;
  color: var(--mlc-navy);
}

.mlc-offline-count {
  display: inline-flex;
  align-items: center;
  padding: 0.12rem 0.55rem;
  border-radius: 999px;
  background: var(--mlc-teal);
  color: #ffffff;
  font-size: 0.83rem;
  font-weight: 700;
}

.mlc-offline-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem;
}

.mlc-offline-retry-btn {
  min-height: 40px;
  padding: 0.45rem 0.92rem;
  border-radius: 9px;
  border: 1px solid var(--mlc-teal);
  background: var(--mlc-teal);
  color: #ffffff;
  font-family: inherit;
  font-size: 0.85rem;
  font-weight: 700;
  cursor: pointer;
}

.mlc-offline-retry-btn:hover,
.mlc-offline-retry-btn:focus-visible {
  background: var(--mlc-teal-hover);
}

.mlc-offline-retry-btn:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

.mlc-receipt-card {
  margin-top: 0.95rem;
  padding: 1rem 1.1rem;
  border-radius: 12px;
  background: #f2faf7;
  border: 1.5px solid var(--mlc-teal);
  color: var(--mlc-ink);
}

.mlc-takedown-key-box {
  margin-top: 0.75rem;
  padding: 0.85rem 0.95rem;
  border-radius: 10px;
  background: #fff8f6;
  border: 1.5px solid var(--mlc-crimson-border);
}

.mlc-takedown-key-title {
  margin: 0 0 0.3rem;
  font-size: 0.94rem;
  font-weight: 800;
  color: var(--mlc-crimson);
}

.mlc-takedown-key-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.55rem;
  margin-top: 0.5rem;
}

.mlc-takedown-code {
  display: inline-block;
  padding: 0.42rem 0.72rem;
  border-radius: 8px;
  background: var(--mlc-navy);
  color: #ffffff;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 0.9rem;
  font-weight: 700;
  letter-spacing: 0.02em;
  word-break: break-all;
}

.mlc-copy-btn {
  min-height: 38px;
  padding: 0.42rem 0.88rem;
  border-radius: 8px;
  border: 1px solid var(--mlc-crimson);
  background: var(--mlc-crimson);
  color: #ffffff;
  font-family: inherit;
  font-size: 0.84rem;
  font-weight: 700;
  cursor: pointer;
}

.mlc-copy-btn:hover,
.mlc-copy-btn:focus-visible {
  background: var(--mlc-crimson-hover);
}

.mlc-takedown-drawer {
  margin-bottom: 1.15rem;
  padding: 1rem 1.1rem;
  border-radius: 14px;
  background: #fffdfb;
  border: 1.5px solid var(--mlc-crimson-border);
}

.mlc-takedown-drawer-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
  margin-bottom: 0.65rem;
}

.mlc-takedown-mode-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  margin-bottom: 0.85rem;
}

.mlc-takedown-mode-btn {
  min-height: 38px;
  padding: 0.4rem 0.85rem;
  border-radius: 9px;
  border: 1px solid var(--mlc-hairline-strong);
  background: var(--mlc-paper);
  color: var(--mlc-navy);
  font-family: inherit;
  font-size: 0.85rem;
  font-weight: 700;
  cursor: pointer;
}

.mlc-takedown-mode-btn.is-active {
  background: var(--mlc-navy);
  border-color: var(--mlc-navy);
  color: #ffffff;
}

.mlc-footer-note {
  margin-top: 1rem;
  padding-top: 0.8rem;
  border-top: 1px solid var(--mlc-hairline);
  font-size: 0.83rem;
  color: var(--mlc-muted);
}
`;

export default function MultiLevelCollectorBn({
  hierarchyUrl = HIERARCHY_URL,
  shardBaseUrl = SHARD_BASE_URL,
  submitUrl = DEFAULT_SUBMIT_URL,
  takedownUrl = DEFAULT_TAKEDOWN_URL,
  onSubmitReport = null,
  prefillRequest = null,
}) {
  const [hierarchy, setHierarchy] = useState(null);
  const [hierarchyError, setHierarchyError] = useState('');
  const [loadingHierarchy, setLoadingHierarchy] = useState(true);

  const [geoLevel, setGeoLevel] = useState('district');
  const [districtSlug, setDistrictSlug] = useState('');
  const [upazilaEn, setUpazilaEn] = useState('');
  const [unionEn, setUnionEn] = useState('');
  const [settlementId, setSettlementId] = useState('');
  const [villageSearch, setVillageSearch] = useState('');
  const [recruitmentChannel, setRecruitmentChannel] = useState('organic_browse');
  const [prefillBannerBn, setPrefillBannerBn] = useState('');

  const shardCacheRef = useRef(new Map());
  const [districtVillages, setDistrictVillages] = useState([]);
  const [loadingShard, setLoadingShard] = useState(false);
  const [shardError, setShardError] = useState('');

  // Form state
  const [custodianRole, setCustodianRole] = useState('family_or_witness');
  const [custodianInstitutionBn, setCustodianInstitutionBn] = useState('');
  const [isProxyElder, setIsProxyElder] = useState(false);
  const [proxyElderCohortBn, setProxyElderCohortBn] = useState('');
  const [reportType, setReportType] = useState('INDIVIDUAL_KILLING');
  const [incidentDate, setIncidentDate] = useState('');
  const [estimatedKilledRaw, setEstimatedKilledRaw] = useState('');
  const [namedMartyrsRaw, setNamedMartyrsRaw] = useState('');
  const [namedVictimsList, setNamedVictimsList] = useState([
    { name: '', father_or_husband_name: '', age_1971: '', occupation: '', gender: 'পুরুষ' },
  ]);
  const [nsumTotalHouseholdsRaw, setNsumTotalHouseholdsRaw] = useState('');
  const [nsumErasedFamiliesRaw, setNsumErasedFamiliesRaw] = useState('');
  const [nsumSurnamesBn, setNsumSurnamesBn] = useState('');
  const [plaqueCitationBn, setPlaqueCitationBn] = useState('');
  const [sourceUrl, setSourceUrl] = useState('');
  const [narrativeBn, setNarrativeBn] = useState('');
  const [perpetratorNote, setPerpetratorNote] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState('');
  const [submitResult, setSubmitResult] = useState(null);
  const [csvFeedback, setCsvFeedback] = useState('');
  const [copiedCode, setCopiedCode] = useState('');
  const [identityResetKey, setIdentityResetKey] = useState(0);
  const [identityState, setIdentityState] = useState({
    turnstile_token: '',
    turnstile_required: false,
    identity_token: '',
    verification_method: 'unverified',
    custodian_org: '',
    masked_contact: '',
    submitter_phone_bd: '',
    phone_valid: true,
  });

  // Offline-first sanitized localStorage draft queue (NEVER stores perpetrator_note)
  const [offlineDrafts, setOfflineDrafts] = useState(() => readOfflineDrafts());
  const [isOnline, setIsOnline] = useState(() =>
    typeof navigator !== 'undefined' ? navigator.onLine : true,
  );
  const [retryingQueue, setRetryingQueue] = useState(false);
  const [queueFeedback, setQueueFeedback] = useState('');

  // Compact Self-Service Family Takedown & Appeal drawer state
  const [takedownOpen, setTakedownOpen] = useState(false);
  const [takedownMode, setTakedownMode] = useState('code');
  const [takedownCodeInput, setTakedownCodeInput] = useState('');
  const [takedownRecordIdInput, setTakedownRecordIdInput] = useState('');
  const [takedownReasonInput, setTakedownReasonInput] = useState('');
  const [takedownSubmitting, setTakedownSubmitting] = useState(false);
  const [takedownError, setTakedownError] = useState('');
  const [takedownResult, setTakedownResult] = useState(null);

  const persistOfflineDrafts = useCallback((updater) => {
    setOfflineDrafts((prev) => {
      const next = typeof updater === 'function' ? updater(prev) : updater;
      writeOfflineDrafts(next);
      return next;
    });
  }, []);

  useEffect(() => {
    if (typeof window === 'undefined') return undefined;
    const handleOnline = () => setIsOnline(true);
    const handleOffline = () => setIsOnline(false);
    window.addEventListener('online', handleOnline);
    window.addEventListener('offline', handleOffline);
    return () => {
      window.removeEventListener('online', handleOnline);
      window.removeEventListener('offline', handleOffline);
    };
  }, []);

  // 1. Load compact 4-level admin hierarchy JSON (real 64-district data)
  const loadHierarchy = useCallback(async () => {
    setLoadingHierarchy(true);
    setHierarchyError('');
    try {
      const res = await fetch(hierarchyUrl);
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      if (!data || !Array.isArray(data.districts) || data.districts.length === 0) {
        throw new Error('Empty hierarchy data');
      }
      setHierarchy(data);
    } catch {
      setHierarchyError(MISSING_BN);
    } finally {
      setLoadingHierarchy(false);
    }
  }, [hierarchyUrl]);

  useEffect(() => {
    loadHierarchy();
  }, [loadHierarchy]);

  // Apply 1-tap pre-fill from SmartSolicitationEngineBn
  useEffect(() => {
    if (!prefillRequest || !prefillRequest.districtSlug) return;
    const reqSlug = String(prefillRequest.districtSlug || '').trim();
    const reqUpz = String(prefillRequest.upazila || '').trim();
    const reqUnion = String(prefillRequest.unionOrWard || '').trim();
    const reqVid = String(prefillRequest.villageId || '').trim();
    const nextLevel = reqVid
      ? 'village'
      : reqUnion
        ? 'union'
        : reqUpz
          ? 'upazila'
          : 'district';

    setGeoLevel(nextLevel);
    setDistrictSlug(reqSlug);
    setUpazilaEn(reqUpz);
    setUnionEn(reqUnion);
    setSettlementId(reqVid);
    setVillageSearch('');
    setRecruitmentChannel(prefillRequest.recruitmentChannel || 'union_smart_solicitation');
    setFormError('');
    setSubmitResult(null);

    if (prefillRequest.quickAction === 'confirm_zero') {
      setReportType('CONFIRMED_NO_KILLINGS_1971');
      setEstimatedKilledRaw('0');
      setPrefillBannerBn(
        prefillRequest.villageNameBn
          ? `${prefillRequest.villageNameBn} গ্রামের জন্য শূন্য-প্রতিবেদন প্রস্তুত করা হয়েছে।`
          : 'নির্বাচিত এলাকার জন্য শূন্য-প্রতিবেদন প্রস্তুত করা হয়েছে।',
      );
    } else {
      setReportType('KILLING_OR_MASSACRE');
      setEstimatedKilledRaw((prev) => (prev === '0' ? '' : prev));
      setPrefillBannerBn(
        prefillRequest.villageNameBn
          ? `${prefillRequest.villageNameBn} গ্রামের তথ্য দেওয়ার ফর্ম প্রস্তুত করা হয়েছে।`
          : 'নির্বাচিত বধ্যভূমি এলাকার তথ্য দেওয়ার ফর্ম প্রস্তুত করা হয়েছে।',
      );
    }
  }, [prefillRequest]);

  // Derived cascading lists
  const districts = useMemo(() => hierarchy?.districts ?? [], [hierarchy]);

  const selectedDistrict = useMemo(
    () => districts.find((d) => d.slug === districtSlug) || null,
    [districts, districtSlug],
  );

  const upazilas = useMemo(
    () => selectedDistrict?.upazilas ?? [],
    [selectedDistrict],
  );

  const selectedUpazila = useMemo(
    () => upazilas.find((u) => u.upazila_en === upazilaEn) || null,
    [upazilas, upazilaEn],
  );

  const unions = useMemo(
    () => selectedUpazila?.unions ?? [],
    [selectedUpazila],
  );

  // 2. Lazy-load single district village shard ONLY when level === 'village'
  useEffect(() => {
    let cancelled = false;
    if (geoLevel !== 'village' || !districtSlug) {
      return undefined;
    }

    const cached = shardCacheRef.current.get(districtSlug);
    if (cached) {
      setDistrictVillages(cached);
      setShardError('');
      setLoadingShard(false);
      return undefined;
    }

    async function fetchDistrictShard() {
      setLoadingShard(true);
      setShardError('');
      try {
        const res = await fetch(`${shardBaseUrl}/${districtSlug}.json`);
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        const payload = await res.json();
        const parsed = parseVillageShardRows(payload);
        shardCacheRef.current.set(districtSlug, parsed);
        if (!cancelled) {
          setDistrictVillages(parsed);
        }
      } catch {
        if (!cancelled) {
          setDistrictVillages([]);
          setShardError(MISSING_BN);
        }
      } finally {
        if (!cancelled) {
          setLoadingShard(false);
        }
      }
    }

    fetchDistrictShard();
    return () => {
      cancelled = true;
    };
  }, [geoLevel, districtSlug, shardBaseUrl]);

  const adminNames = useMemo(() => buildAdminNamesBn(hierarchy), [hierarchy]);

  const filteredVillages = useMemo(() => {
    if (geoLevel !== 'village' || !districtSlug) return [];
    const q = placeSearchKey(toAsciiDigits(villageSearch));
    return districtVillages.filter((v) => {
      if (upazilaEn && v.upazilaEn !== upazilaEn) return false;
      if (unionEn && v.unionEn !== unionEn) return false;
      if (!q) return true;
      return (
        placeSearchKey(v.nameBnSearch).includes(q) ||
        v.nameEn.toLowerCase().includes(q) ||
        placeSearchKey(adminNames.union(districtSlug, v.upazilaEn, v.unionEn)).includes(q) ||
        v.unionEn.toLowerCase().includes(q) ||
        v.id.toLowerCase().includes(q)
      );
    });
  }, [geoLevel, districtSlug, districtVillages, upazilaEn, unionEn, villageSearch, adminNames]);

  const selectedVillage = useMemo(
    () => districtVillages.find((v) => v.id === settlementId) || null,
    [districtVillages, settlementId],
  );

  const canonicalGeoKey = useMemo(
    () =>
      buildCanonicalGeoKey({
        geoLevel,
        districtSlug,
        upazilaEn,
        unionEn,
        settlementId,
      }),
    [geoLevel, districtSlug, upazilaEn, unionEn, settlementId],
  );

  const selectedRoleMeta = useMemo(
    () => CUSTODIAN_ROLES.find((r) => r.value === custodianRole) || CUSTODIAN_ROLES[4],
    [custodianRole],
  );

  // Live NSUM ratio preview
  const nsumPreview = useMemo(() => {
    const total = parseOptionalInt(nsumTotalHouseholdsRaw);
    const erased = parseOptionalInt(nsumErasedFamiliesRaw);
    if (total === null && erased === null) {
      return { valid: true, ratePctBn: '', errorBn: '' };
    }
    if (Number.isNaN(total) || Number.isNaN(erased)) {
      return { valid: false, ratePctBn: '', errorBn: 'শুধু পূর্ণ সংখ্যা লিখুন।' };
    }
    if (erased !== null && total === null) {
      return {
        valid: false,
        ratePctBn: '',
        errorBn: 'নিশ্চিহ্ন পরিবার লিখলে পাড়ার আনুমানিক মোট পরিবার সংখ্যাও দিন।',
      };
    }
    if (total !== null && total < 1) {
      return { valid: false, ratePctBn: '', errorBn: 'পাড়ার মোট পরিবার কমপক্ষে ১ হতে হবে।' };
    }
    if (erased !== null && total !== null && erased > total) {
      return {
        valid: false,
        ratePctBn: '',
        errorBn: 'নিশ্চিহ্ন পরিবার সংখ্যা মোট পরিবার সংখ্যার বেশি হতে পারে না।',
      };
    }
    if (total !== null && erased !== null) {
      const pct = fixed((erased / total) * 100, 1);
      return { valid: true, ratePctBn: `${toBengaliDigits(pct)}%`, errorBn: '' };
    }
    return { valid: true, ratePctBn: '', errorBn: '' };
  }, [nsumTotalHouseholdsRaw, nsumErasedFamiliesRaw]);

  // Live living-PII detector on public text
  const piiWarnings = useMemo(() => {
    const combined = `${narrativeBn} ${plaqueCitationBn}`;
    return PII_CHECKS.filter((rule) => rule.re.test(combined)).map((rule) => rule.msgBn);
  }, [narrativeBn, plaqueCitationBn]);

  // Auto-save sanitized form progress to localStorage (NEVER persisting perpetrator_note)
  useEffect(() => {
    if (!districtSlug || piiWarnings.length > 0) return undefined;
    const hasProgress = Boolean(
      narrativeBn.trim() ||
        plaqueCitationBn.trim() ||
        estimatedKilledRaw.trim() ||
        namedMartyrsRaw.trim() ||
        namedVictimsList.some((v) => v.name.trim()) ||
        reportType === 'CONFIRMED_NO_KILLINGS_1971',
    );
    if (!hasProgress) return undefined;

    const timer = window.setTimeout(() => {
      const estParsed =
        reportType === 'CONFIRMED_NO_KILLINGS_1971'
          ? 0
          : parseOptionalInt(estimatedKilledRaw);
      const namedParsed = parseOptionalInt(namedMartyrsRaw);
      const nsumTotalParsed = parseOptionalInt(nsumTotalHouseholdsRaw);
      const nsumErasedParsed = parseOptionalInt(nsumErasedFamiliesRaw);

      const sanitized = sanitizeDraftPayload({
        geo_level: geoLevel,
        canonical_geo_key: canonicalGeoKey,
        district_slug: districtSlug,
        upazila_en: geoLevel === 'district' ? '' : upazilaEn,
        union_en: geoLevel === 'union' || geoLevel === 'village' ? unionEn : '',
        settlement_id: geoLevel === 'village' ? settlementId : '',
        settlement_name_bn: geoLevel === 'village' ? selectedVillage?.nameBn || '' : '',
        report_type: reportType,
        incident_date: toAsciiDigits(incidentDate).trim(),
        estimated_killed: Number.isNaN(estParsed) ? null : estParsed,
        named_martyrs_count:
          reportType === 'CONFIRMED_NO_KILLINGS_1971'
            ? 0
            : Number.isNaN(namedParsed)
              ? 0
              : (namedParsed ?? 0),
        named_martyrs:
          reportType === 'CONFIRMED_NO_KILLINGS_1971'
            ? []
            : namedVictimsList
                .filter((v) => v.name.trim())
                .map((v) => ({
                  name: v.name.trim(),
                  father_or_husband_name: v.father_or_husband_name.trim(),
                  age_1971: toAsciiDigits(v.age_1971).trim(),
                  occupation: v.occupation.trim(),
                  gender: v.gender,
                })),
        nsum_para_total_households_1971: Number.isNaN(nsumTotalParsed) ? null : nsumTotalParsed,
        nsum_erased_families_count: Number.isNaN(nsumErasedParsed) ? null : nsumErasedParsed,
        nsum_erased_family_surnames_bn: nsumSurnamesBn.trim(),
        custodian_role: custodianRole,
        custodian_institution_bn: custodianInstitutionBn.trim(),
        is_proxy_elder: isProxyElder,
        proxy_elder_cohort_bn: isProxyElder ? proxyElderCohortBn.trim() : '',
        plaque_or_document_citation_bn: plaqueCitationBn.trim(),
        source_urls: sourceUrl.trim() ? [sourceUrl.trim()] : [],
        narrative_bn: narrativeBn.trim(),
        recruitment_channel: recruitmentChannel,
      });
      if (!sanitized) return;

      const draftEntry = {
        draft_id: AUTOSAVE_DRAFT_ID,
        kind: 'autosave',
        saved_at: new Date().toISOString(),
        canonical_geo_key: canonicalGeoKey,
        had_sealed_note_omitted: Boolean(perpetratorNote.trim()),
        payload: sanitized,
      };
      persistOfflineDrafts((prev) => [
        draftEntry,
        ...prev.filter((d) => d.draft_id !== AUTOSAVE_DRAFT_ID),
      ]);
    }, 500);

    return () => window.clearTimeout(timer);
  }, [
    districtSlug,
    piiWarnings,
    narrativeBn,
    plaqueCitationBn,
    estimatedKilledRaw,
    namedMartyrsRaw,
    namedVictimsList,
    reportType,
    geoLevel,
    canonicalGeoKey,
    upazilaEn,
    unionEn,
    settlementId,
    selectedVillage,
    incidentDate,
    nsumTotalHouseholdsRaw,
    nsumErasedFamiliesRaw,
    nsumSurnamesBn,
    custodianRole,
    custodianInstitutionBn,
    isProxyElder,
    proxyElderCohortBn,
    sourceUrl,
    perpetratorNote,
    recruitmentChannel,
    persistOfflineDrafts,
  ]);

  const handleLevelChange = useCallback((nextLevel) => {
    setGeoLevel(nextLevel);
    setFormError('');
    if (nextLevel === 'district') {
      setUpazilaEn('');
      setUnionEn('');
      setSettlementId('');
    } else if (nextLevel === 'upazila') {
      setUnionEn('');
      setSettlementId('');
    } else if (nextLevel === 'union') {
      setSettlementId('');
    }
  }, []);

  const handleDistrictChange = useCallback((nextSlug) => {
    setDistrictSlug(nextSlug);
    setUpazilaEn('');
    setUnionEn('');
    setSettlementId('');
    setVillageSearch('');
    setFormError('');
  }, []);

  const handleUpazilaChange = useCallback((nextUpz) => {
    setUpazilaEn(nextUpz);
    setUnionEn('');
    setSettlementId('');
    setFormError('');
  }, []);

  const handleUnionChange = useCallback((nextUnion) => {
    setUnionEn(nextUnion);
    setSettlementId('');
    setFormError('');
  }, []);

  const handleDownloadCsvTemplate = useCallback(() => {
    const csvText = buildBulkCsvContent({
      districtSlug,
      upazilaEn,
      unionEn,
    });
    const blob = new Blob([csvText], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'names-1971-bulk-multilevel-template.csv';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    setCsvFeedback('বাল্ক CSV টেমপ্লেট ডাউনলোড হয়েছে। এক্সেল বা গুগল শিটে সরাসরি বাংলায় পূরণ করুন।');
  }, [districtSlug, upazilaEn, unionEn]);

  const handleCopyTakedownCode = useCallback(async (code) => {
    const ok = await copyTextToClipboard(code);
    if (ok) {
      setCopiedCode(code);
      window.setTimeout(() => {
        setCopiedCode((prev) => (prev === code ? '' : prev));
      }, 3500);
    }
  }, []);

  const restoreDraftIntoForm = useCallback((draft) => {
    const p = draft?.payload;
    if (!p) return;
    setGeoLevel(p.geo_level || 'district');
    setDistrictSlug(p.district_slug || '');
    setUpazilaEn(p.upazila_en || '');
    setUnionEn(p.union_en || '');
    setSettlementId(p.settlement_id || '');
    setRecruitmentChannel(p.recruitment_channel || 'organic_browse');
    setReportType(p.report_type || 'KILLING_OR_MASSACRE');
    setIncidentDate(p.incident_date || '');
    setEstimatedKilledRaw(
      p.estimated_killed === null || p.estimated_killed === undefined
        ? ''
        : String(p.estimated_killed),
    );
    setNamedMartyrsRaw(p.named_martyrs_count ? String(p.named_martyrs_count) : '');
    if (Array.isArray(p.named_martyrs) && p.named_martyrs.length > 0) {
      setNamedVictimsList(
        p.named_martyrs.map((v) => ({
          name: v.name || '',
          father_or_husband_name: v.father_or_husband_name || '',
          age_1971: v.age_1971 !== undefined && v.age_1971 !== null ? String(v.age_1971) : '',
          occupation: v.occupation || '',
          gender: v.gender || 'পুরুষ',
        })),
      );
    }
    setNsumTotalHouseholdsRaw(
      p.nsum_para_total_households_1971 ? String(p.nsum_para_total_households_1971) : '',
    );
    setNsumErasedFamiliesRaw(
      p.nsum_erased_families_count !== null && p.nsum_erased_families_count !== undefined
        ? String(p.nsum_erased_families_count)
        : '',
    );
    setNsumSurnamesBn(p.nsum_erased_family_surnames_bn || '');
    setCustodianRole(p.custodian_role || 'family_or_witness');
    setCustodianInstitutionBn(p.custodian_institution_bn || '');
    setIsProxyElder(Boolean(p.is_proxy_elder));
    setProxyElderCohortBn(p.proxy_elder_cohort_bn || '');
    setPlaqueCitationBn(p.plaque_or_document_citation_bn || '');
    setSourceUrl(Array.isArray(p.source_urls) && p.source_urls[0] ? p.source_urls[0] : '');
    setNarrativeBn(p.narrative_bn || '');
    setQueueFeedback('সংরক্ষিত খসড়া ফর্মে লোড হয়েছে। প্রয়োজনে সম্পাদনা করে জমা দিন।');
  }, []);

  const submitSinglePayload = useCallback(
    async (payloadToSend) => {
      if (typeof onSubmitReport === 'function') {
        const response = await onSubmitReport(payloadToSend);
        return {
          reportId: response?.report_id || '',
          canonicalKey: response?.canonical_geo_key || payloadToSend.canonical_geo_key,
          takedownReferenceCode: response?.takedown_reference_code || '',
        };
      }
      const res = await fetch(submitUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payloadToSend),
      });
      if (!res.ok) {
        if (res.status >= 400 && res.status < 500) {
          const errJson = await res.json().catch(() => ({}));
          const err = new Error(`HTTP ${res.status}`);
          err.isClientError = true;
          err.messageBn =
            errJson?.detail?.message_bn ||
            (typeof errJson?.detail === 'string' ? errJson.detail : '') ||
            errJson?.message_bn ||
            'প্রতিবেদনটি গ্রহণ করা যায়নি। অনুগ্রহ করে তথ্যগুলো যাচাই করে আবার চেষ্টা করুন।';
          throw err;
        }
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      return {
        reportId: data?.report_id || '',
        canonicalKey: data?.canonical_geo_key || payloadToSend.canonical_geo_key,
        takedownReferenceCode: data?.takedown_reference_code || '',
      };
    },
    [onSubmitReport, submitUrl],
  );

  const handleSubmit = useCallback(
    async (event) => {
      event.preventDefault();
      setFormError('');
      setSubmitResult(null);
      setQueueFeedback('');

      if (!districtSlug) {
        setFormError('অনুগ্রহ করে প্রথমে জেলা নির্বাচন করুন।');
        return;
      }
      if ((geoLevel === 'upazila' || geoLevel === 'union') && !upazilaEn) {
        setFormError('অনুগ্রহ করে উপজেলা বা থানা নির্বাচন করুন।');
        return;
      }
      if (geoLevel === 'union' && !unionEn) {
        setFormError('অনুগ্রহ করে ইউনিয়ন বা পৌরসভা/ওয়ার্ড নির্বাচন করুন।');
        return;
      }
      if (geoLevel === 'village' && !settlementId) {
        setFormError('অনুগ্রহ করে নির্দিষ্ট গ্রাম, মহল্লা বা ওয়ার্ড নির্বাচন করুন।');
        return;
      }
      if (!nsumPreview.valid) {
        setFormError(nsumPreview.errorBn);
        return;
      }
      if (piiWarnings.length > 0) {
        setFormError(piiWarnings[0]);
        return;
      }
      if (!identityState.phone_valid) {
        setFormError('সঠিক বাংলাদেশি মোবাইল নম্বর দিন (যেমন ০১৭XXXXXXXX)।');
        return;
      }

      if (identityState.turnstile_required && !identityState.turnstile_token) {
        setFormError('নিরাপত্তা যাচাই এখনো শেষ হয়নি। কয়েক সেকেন্ড অপেক্ষা করে আবার চাপ দিন।');
        return;
      }

      const estimatedKilled =
        reportType === 'CONFIRMED_NO_KILLINGS_1971'
          ? 0
          : parseOptionalInt(estimatedKilledRaw);
      if (Number.isNaN(estimatedKilled) || (estimatedKilled !== null && estimatedKilled > 100000)) {
        setFormError('আনুমানিক শহীদ সংখ্যা ০ থেকে ১,০০,০০০-এর মধ্যে পূর্ণ সংখ্যায় লিখুন।');
        return;
      }

      if (reportType !== 'CONFIRMED_NO_KILLINGS_1971') {
        for (const victim of namedVictimsList) {
          if (!victim.name.trim()) continue;
          const ageNum = parseOptionalInt(victim.age_1971);
          if (Number.isNaN(ageNum) || (ageNum !== null && ageNum > 120)) {
            setFormError('শহীদের বয়স ০ থেকে ১২০-এর মধ্যে শুধু সংখ্যায় লিখুন, অথবা ঘরটি খালি রাখুন।');
            return;
          }
        }
      }

      const cleanedNamedMartyrs =
        reportType === 'CONFIRMED_NO_KILLINGS_1971'
          ? []
          : namedVictimsList
              .filter((v) => v.name.trim())
              .map((v) => {
                const ageNum = parseOptionalInt(v.age_1971);
                return {
                  name: v.name.trim(),
                  ...(v.father_or_husband_name.trim()
                    ? { father_or_husband_name: v.father_or_husband_name.trim() }
                    : {}),
                  ...(ageNum !== null && !Number.isNaN(ageNum) && ageNum <= 120
                    ? { age_1971: ageNum }
                    : {}),
                  ...(v.occupation.trim() ? { occupation: v.occupation.trim() } : {}),
                  ...(v.gender ? { gender: v.gender } : {}),
                };
              });

      const parsedNamedRaw = parseOptionalInt(namedMartyrsRaw);
      if (Number.isNaN(parsedNamedRaw) || (parsedNamedRaw !== null && parsedNamedRaw > 100000)) {
        setFormError('নাম-জানা শহীদ সংখ্যায় শুধু পূর্ণ সংখ্যা লিখুন।');
        return;
      }
      const namedMartyrsCount =
        reportType === 'CONFIRMED_NO_KILLINGS_1971'
          ? 0
          : Math.max(parsedNamedRaw ?? 0, cleanedNamedMartyrs.length);
      if (estimatedKilled !== null && estimatedKilled < namedMartyrsCount) {
        setFormError('আনুমানিক শহীদ সংখ্যা নাম-জানা শহীদের সংখ্যার চেয়ে কম হতে পারে না।');
        return;
      }

      if (
        !narrativeBn.trim() &&
        !plaqueCitationBn.trim() &&
        cleanedNamedMartyrs.length === 0 &&
        reportType !== 'CONFIRMED_NO_KILLINGS_1971'
      ) {
        setFormError('সংক্ষিপ্ত ঐতিহাসিক বিবরণ, শহীদের নাম অথবা স্মৃতিফলক/দলিলে উৎস-টীকা লিখুন।');
        return;
      }

      const payload = {
        geo_level: geoLevel,
        canonical_geo_key: canonicalGeoKey,
        district_slug: districtSlug,
        upazila_en: geoLevel === 'district' ? '' : upazilaEn,
        union_en: geoLevel === 'union' || geoLevel === 'village' ? unionEn : '',
        settlement_id: geoLevel === 'village' ? settlementId : '',
        settlement_name_bn: geoLevel === 'village' ? selectedVillage?.nameBn || '' : '',
        report_type: reportType,
        incident_date: toAsciiDigits(incidentDate).trim(),
        estimated_killed: estimatedKilled,
        named_martyrs_count: namedMartyrsCount,
        named_martyrs: cleanedNamedMartyrs,
        nsum_para_total_households_1971: parseOptionalInt(nsumTotalHouseholdsRaw),
        nsum_erased_families_count: parseOptionalInt(nsumErasedFamiliesRaw),
        nsum_erased_family_surnames_bn: nsumSurnamesBn.trim(),
        custodian_role: custodianRole,
        custodian_institution_bn: custodianInstitutionBn.trim(),
        is_proxy_elder: isProxyElder,
        proxy_elder_cohort_bn: isProxyElder ? proxyElderCohortBn.trim() : '',
        plaque_or_document_citation_bn: plaqueCitationBn.trim(),
        source_urls: sourceUrl.trim() ? [sourceUrl.trim()] : [],
        narrative_bn: narrativeBn.trim(),
        perpetrator_note: perpetratorNote.trim(),
        recruitment_channel: recruitmentChannel,
        ...(identityState.turnstile_token ? { turnstile_token: identityState.turnstile_token } : {}),
        ...(identityState.identity_token ? { identity_token: identityState.identity_token } : {}),
        ...(identityState.submitter_phone_bd
          ? { submitter_phone_bd: identityState.submitter_phone_bd }
          : {}),
      };

      setSubmitting(true);
      try {
        const receipt = await submitSinglePayload(payload);
        persistOfflineDrafts((prev) => prev.filter((d) => d.draft_id !== AUTOSAVE_DRAFT_ID));
        setSubmitResult({
          mode: 'submitted',
          reportId: receipt.reportId,
          canonicalKey: receipt.canonicalKey,
          takedownReferenceCode: receipt.takedownReferenceCode,
          receipts: [receipt],
        });
      } catch (err) {
        if (err && err.isClientError) {
          setFormError(err.messageBn);
          return;
        }
        // Offline-first safety: queue ONLY sanitized payload (NEVER perpetrator_note or phone)
        const hadSealedNoteOmitted = Boolean(perpetratorNote.trim());
        const sanitizedPayload = sanitizeDraftPayload(payload);
        if (sanitizedPayload) {
          const queuedEntry = {
            draft_id: `queued-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
            kind: 'queued_submit',
            saved_at: new Date().toISOString(),
            canonical_geo_key: payload.canonical_geo_key,
            had_sealed_note_omitted: hadSealedNoteOmitted,
            payload: sanitizedPayload,
          };
          persistOfflineDrafts((prev) => [
            queuedEntry,
            ...prev.filter((d) => d.draft_id !== AUTOSAVE_DRAFT_ID),
          ]);
        }
        setSubmitResult({
          mode: 'queued_offline',
          reportId: '',
          canonicalKey: payload.canonical_geo_key,
          takedownReferenceCode: '',
          hadSealedNoteOmitted,
        });
      } finally {
        setIdentityResetKey((k) => k + 1);
        setSubmitting(false);
      }
    },
    [
      districtSlug,
      geoLevel,
      upazilaEn,
      unionEn,
      settlementId,
      nsumPreview,
      piiWarnings,
      reportType,
      estimatedKilledRaw,
      namedMartyrsRaw,
      namedVictimsList,
      narrativeBn,
      plaqueCitationBn,
      canonicalGeoKey,
      selectedVillage,
      incidentDate,
      nsumTotalHouseholdsRaw,
      nsumErasedFamiliesRaw,
      nsumSurnamesBn,
      custodianRole,
      custodianInstitutionBn,
      isProxyElder,
      proxyElderCohortBn,
      sourceUrl,
      perpetratorNote,
      recruitmentChannel,
      identityState,
      submitSinglePayload,
      persistOfflineDrafts,
    ],
  );

  const handleRetryOfflineDrafts = useCallback(async () => {
    if (offlineDrafts.length === 0 || retryingQueue) return;
    if (identityState.turnstile_required && !identityState.turnstile_token) {
      setQueueFeedback('নিরাপত্তা যাচাই এখনো শেষ হয়নি। কয়েক সেকেন্ড অপেক্ষা করে আবার চাপ দিন।');
      return;
    }
    setRetryingQueue(true);
    setQueueFeedback('');
    setFormError('');

    const remaining = [];
    const succeededReceipts = [];
    let loadedIncomplete = false;
    let attempted = false;
    let serverMessage = '';

    for (const draft of offlineDrafts) {
      // One human-check pass covers one submission, so one draft goes per press.
      if (attempted) {
        remaining.push(draft);
        continue;
      }
      if (!isDraftReadyForSubmit(draft.payload)) {
        remaining.push(draft);
        if (!loadedIncomplete) {
          restoreDraftIntoForm(draft);
          loadedIncomplete = true;
        }
        continue;
      }
      attempted = true;
      try {
        const receipt = await submitSinglePayload({
          ...draft.payload,
          perpetrator_note: '',
          turnstile_token: identityState.turnstile_token || undefined,
          identity_token: identityState.identity_token || undefined,
        });
        succeededReceipts.push(receipt);
      } catch (err) {
        if (err?.isClientError) serverMessage = err.messageBn;
        remaining.push(draft);
      }
    }

    persistOfflineDrafts(remaining);

    if (succeededReceipts.length > 0) {
      const firstReceipt = succeededReceipts[0];
      setSubmitResult({
        mode: 'submitted',
        reportId: firstReceipt.reportId,
        canonicalKey: firstReceipt.canonicalKey,
        takedownReferenceCode: firstReceipt.takedownReferenceCode,
        receipts: succeededReceipts,
      });
      setQueueFeedback(
        remaining.length === 0
          ? `${formatBnInt(succeededReceipts.length)}টি সংরক্ষিত খসড়া সফলভাবে পাঠানো হয়েছে।`
          : `${formatBnInt(succeededReceipts.length)}টি খসড়া পাঠানো হয়েছে; ${formatBnInt(remaining.length)}টি এখনো সারিতে আছে। পরেরটি পাঠাতে আবার চাপ দিন।`,
      );
    } else if (loadedIncomplete) {
      setQueueFeedback('অসম্পূর্ণ খসড়াটি ফর্মে লোড করা হয়েছে। প্রয়োজনীয় ঘর পূরণ করে জমা দিন।');
    } else if (serverMessage) {
      setQueueFeedback(serverMessage);
    } else {
      setQueueFeedback('এখনো সংযোগ পাওয়া যায়নি। সংরক্ষিত খসড়া নিরাপদে ব্রাউজারে রাখা আছে।');
    }
    if (attempted) setIdentityResetKey((k) => k + 1);
    setRetryingQueue(false);
  }, [
    offlineDrafts,
    retryingQueue,
    identityState,
    restoreDraftIntoForm,
    submitSinglePayload,
    persistOfflineDrafts,
  ]);

  const handleClearOfflineDrafts = useCallback(() => {
    persistOfflineDrafts([]);
    setQueueFeedback('সব স্থানীয় খসড়া ব্রাউজার থেকে মুছে ফেলা হয়েছে।');
  }, [persistOfflineDrafts]);

  const handleTakedownSubmit = useCallback(
    async (event) => {
      event.preventDefault();
      setTakedownError('');
      setTakedownResult(null);

      const codeTrim = takedownCodeInput.trim();
      const recordTrim = takedownRecordIdInput.trim();
      const reasonTrim = takedownReasonInput.trim();

      if (takedownMode === 'code' && !codeTrim) {
        setTakedownError('অনুগ্রহ করে আপনার গোপন প্রত্যাহার কোড লিখুন।');
        return;
      }
      if (takedownMode === 'appeal') {
        if (!recordTrim) {
          setTakedownError('অনুগ্রহ করে রসিদ বা রেকর্ড নম্বর লিখুন।');
          return;
        }
        if (reasonTrim.length < 10) {
          setTakedownError('অনুগ্রহ করে পারিবারিক প্রত্যাহার বা সংশোধনের সংক্ষিপ্ত কারণ লিখুন।');
          return;
        }
      }

      const body =
        takedownMode === 'code'
          ? {
              takedown_reference_code: codeTrim,
              ...(reasonTrim ? { family_appeal_reason: reasonTrim } : {}),
            }
          : {
              record_id: recordTrim,
              family_appeal_reason: reasonTrim,
            };

      setTakedownSubmitting(true);
      try {
        const res = await fetch(takedownUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          const errMsg =
            data?.detail?.message_bn ||
            data?.message_bn ||
            'প্রত্যাহার অনুরোধটি প্রক্রিয়া করা যায়নি। কোড বা রেকর্ড নম্বর যাচাই করে আবার চেষ্টা করুন।';
          setTakedownError(errMsg);
          return;
        }
        setTakedownResult({
          mode: takedownMode,
          status: data?.status || (takedownMode === 'code' ? 'suppressed' : 'appeal_queued'),
          ticketId: data?.ticket_id || data?.record_id || data?.report_id || recordTrim,
          messageBn:
            data?.message_bn ||
            (takedownMode === 'code'
              ? 'প্রতিবেদনটি তাৎক্ষণিকভাবে জনসম্মুখ থেকে প্রত্যাহার (স্থগিত) করা হয়েছে।'
              : 'আপনার পারিবারিক প্রত্যাহার ও সংশোধন আবেদন অগ্রাধিকার সারিতে গ্রহণ করা হয়েছে।'),
        });
        if (takedownMode === 'code') {
          setTakedownCodeInput('');
        } else {
          setTakedownRecordIdInput('');
        }
        setTakedownReasonInput('');
      } catch {
        setTakedownError('সার্ভারের সঙ্গে সংযোগ পাওয়া যায়নি। সংযোগ ফিরলে পুনরায় আবেদন করুন।');
      } finally {
        setTakedownSubmitting(false);
      }
    },
    [takedownMode, takedownCodeInput, takedownRecordIdInput, takedownReasonInput, takedownUrl],
  );

  const totals = hierarchy?.totals || null;

  return (
    <section id="bn-multilevel-collector" className="mlc-root" aria-labelledby="mlc-heading">
      <style>{COMPONENT_CSS}</style>

      {prefillBannerBn && (
        <div className="mlc-alert mlc-alert-success" role="status" aria-live="polite">
          {prefillBannerBn}
        </div>
      )}

      <header className="mlc-header">
        <div className="mlc-header-top">
          <div className="mlc-badge-row">
            <span className="mlc-badge">৪-স্তর ভৌগোলিক তথ্য-সংগ্রহ</span>
            <span className="mlc-badge mlc-badge-teal">
              দ্বৈত-গণনা নিরোধক (জেলা · উপজেলা · ইউনিয়ন · গ্রাম পৃথক হিসাব)
            </span>
          </div>

          <div className="mlc-header-actions">
            <button
              type="button"
              className={`mlc-takedown-trigger${takedownOpen ? ' is-open' : ''}`}
              aria-expanded={takedownOpen}
              aria-controls="mlc-takedown-drawer"
              onClick={() => {
                setTakedownOpen((v) => !v);
                setTakedownError('');
              }}
            >
              তথ্য প্রত্যাহার বা সংশোধন আবেদন
            </button>

            <button
              type="button"
              className="mlc-csv-btn"
              onClick={handleDownloadCsvTemplate}
            >
              একসঙ্গে অনেক তথ্য জমার <span lang="en">CSV</span> ফরম
            </button>
          </div>
        </div>

        <h2 id="mlc-heading" className="mlc-title">
          প্রতিটি মানুষ, প্রতিটি মৃত্যু: একক হত্যাকাণ্ড, গুম-নিখোঁজ বা গণহত্যার সাক্ষ্য দিন
        </h2>
        <p className="mlc-lead">
          শুধু বড় গণহত্যা বা বধ্যভূমি নয়, একজন মানুষের মৃত্যুও ইতিহাসের অংশ। ১৯৭১-এ কেউ একা নিহত হলে, বাড়ি বা রাস্তা থেকে ধরে নিয়ে যাওয়ার পর নিখোঁজ হলে, নির্যাতনে বা শরণার্থী শিবিরে মারা গেলে তাঁর নাম-পরিচয় এখানে স্থায়ীভাবে নথিভুক্ত করুন। জেলা, উপজেলা, ইউনিয়ন বা গ্রাম: যেটুকু
          জানেন ঠিক সেই স্তর থেকেই জমা দিন।
        </p>

        {csvFeedback && (
          <div className="mlc-alert mlc-alert-success" role="status">
            {csvFeedback}
          </div>
        )}
      </header>

      {/* Compact Self-Service Family Takedown & Appeal Drawer */}
      {takedownOpen && (
        <section
          id="mlc-takedown-drawer"
          className="mlc-takedown-drawer"
          aria-label="তথ্য প্রত্যাহার বা সংশোধন আবেদন"
        >
          <div className="mlc-takedown-drawer-head">
            <div>
              <h3 className="mlc-section-title" style={{ marginBottom: '0.15rem' }}>
                তথ্য প্রত্যাহার বা সংশোধন আবেদন
              </h3>
              <p className="mlc-hint" style={{ margin: 0 }}>
                কোনো শহীদের তথ্য সংশোধন বা প্রত্যাহারের অধিকার পরিবারের কাছে সংরক্ষিত। গোপন
                প্রত্যাহার কোড থাকলে তাৎক্ষণিক প্রত্যাহার হবে; কোড হারালে রসিদ নম্বর দিয়ে পারিবারিক
                আবেদন করা যাবে।
              </p>
            </div>
            <button
              type="button"
              className="mlc-secondary-btn"
              onClick={() => setTakedownOpen(false)}
            >
              বন্ধ করুন
            </button>
          </div>

          <div
            className="mlc-takedown-mode-row"
            role="tablist"
            aria-label="প্রত্যাহার পদ্ধতি নির্বাচন করুন"
          >
            <button
              type="button"
              role="tab"
              aria-selected={takedownMode === 'code'}
              className={`mlc-takedown-mode-btn${takedownMode === 'code' ? ' is-active' : ''}`}
              onClick={() => {
                setTakedownMode('code');
                setTakedownError('');
                setTakedownResult(null);
              }}
            >
              প্রত্যাহার কোড দিয়ে তাৎক্ষণিক প্রত্যাহার
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={takedownMode === 'appeal'}
              className={`mlc-takedown-mode-btn${takedownMode === 'appeal' ? ' is-active' : ''}`}
              onClick={() => {
                setTakedownMode('appeal');
                setTakedownError('');
                setTakedownResult(null);
              }}
            >
              কোড ছাড়া পারিবারিক আবেদন
            </button>
          </div>

          <form onSubmit={handleTakedownSubmit} noValidate>
            {takedownMode === 'code' ? (
              <div className="mlc-grid-2">
                <div className="mlc-field">
                  <label className="mlc-label" htmlFor="mlc-takedown-code-input">
                    গোপন প্রত্যাহার কোড *
                  </label>
                  <input
                    id="mlc-takedown-code-input"
                    type="text"
                    className="mlc-input"
                    value={takedownCodeInput}
                    onChange={(e) => setTakedownCodeInput(e.target.value)}
                    placeholder="যেমন: TD-1971-..."
                    autoComplete="off"
                    required
                  />
                </div>
                <div className="mlc-field">
                  <label className="mlc-label" htmlFor="mlc-takedown-code-reason">
                    সংক্ষিপ্ত কারণ (ঐচ্ছিক)
                  </label>
                  <input
                    id="mlc-takedown-code-reason"
                    type="text"
                    className="mlc-input"
                    value={takedownReasonInput}
                    onChange={(e) => setTakedownReasonInput(e.target.value)}
                    placeholder="যেমন: পরিবারের অনুরোধে নাম সংশোধন প্রয়োজন"
                  />
                </div>
              </div>
            ) : (
              <div className="mlc-grid-2">
                <div className="mlc-field">
                  <label className="mlc-label" htmlFor="mlc-takedown-record-id">
                    রসিদ বা রেকর্ড নম্বর *
                  </label>
                  <input
                    id="mlc-takedown-record-id"
                    type="text"
                    className="mlc-input"
                    value={takedownRecordIdInput}
                    onChange={(e) => setTakedownRecordIdInput(e.target.value)}
                    placeholder="যেমন: MLR-1971-... বা SUB-1971-..."
                    autoComplete="off"
                    required
                  />
                </div>
                <div className="mlc-field">
                  <label className="mlc-label" htmlFor="mlc-takedown-appeal-reason">
                    পারিবারিক প্রত্যাহার বা সংশোধনের কারণ *
                  </label>
                  <textarea
                    id="mlc-takedown-appeal-reason"
                    className="mlc-textarea"
                    style={{ minHeight: '72px' }}
                    value={takedownReasonInput}
                    onChange={(e) => setTakedownReasonInput(e.target.value)}
                    placeholder="কেন তথ্যটি প্রত্যাহার বা সংশোধন করতে চান এবং পরিবারের সঙ্গে সম্পর্ক সংক্ষেপে লিখুন।"
                    required
                  />
                </div>
              </div>
            )}

            {takedownError && (
              <div className="mlc-alert mlc-alert-error" role="alert">
                {takedownError}
              </div>
            )}

            {takedownResult && (
              <div className="mlc-alert mlc-alert-success" role="status">
                <strong>{takedownResult.messageBn}</strong>{' '}
                {takedownResult.ticketId ? (
                  <>
                    রেফারেন্স:{' '}
                    <span className="mlc-code-pill" lang="en">
                      {takedownResult.ticketId}
                    </span>
                  </>
                ) : null}
              </div>
            )}

            <div style={{ marginTop: '0.75rem' }}>
              <button
                type="submit"
                className="mlc-submit-btn"
                disabled={takedownSubmitting}
              >
                {takedownSubmitting
                  ? 'আবেদন পাঠানো হচ্ছে…'
                  : takedownMode === 'code'
                    ? 'তাৎক্ষণিক প্রত্যাহার নিশ্চিত করুন'
                    : 'পারিবারিক প্রত্যাহার আবেদন পাঠান'}
              </button>
            </div>
          </form>
        </section>
      )}

      {/* Offline-First Sanitized Draft Queue Bar */}
      {offlineDrafts.length > 0 && (
        <div className="mlc-offline-bar" role="status" aria-live="polite">
          <div className="mlc-offline-copy">
            <div className="mlc-offline-title">
              <span>সংযোগ ফিরলে পাঠান</span>
              <span className="mlc-offline-count">
                {formatBnInt(offlineDrafts.length)}টি সংরক্ষিত খসড়া
              </span>
              {!isOnline && (
                <span className="mlc-hint">(অফলাইন: নিরাপদ খসড়া ব্রাউজারে সংরক্ষিত আছে)</span>
              )}
            </div>
            <span className="mlc-hint">
              স্থানীয় খসড়ায় কেবল নিরাপদ সাধারণ তথ্য সংরক্ষিত থাকে; সিলগালা নোট কখনো স্থানীয়ভাবে
              সংরক্ষণ বা ডাউনলোড করা হয় না।
            </span>
            {queueFeedback && (
              <span className="mlc-hint" style={{ color: 'var(--mlc-teal)', fontWeight: 700 }}>
                {queueFeedback}
              </span>
            )}
          </div>
          <div className="mlc-offline-actions">
            <button
              type="button"
              className="mlc-offline-retry-btn"
              onClick={handleRetryOfflineDrafts}
              disabled={retryingQueue}
            >
              {retryingQueue ? 'পাঠানো হচ্ছে…' : 'এখনই পাঠান'}
            </button>
            <button
              type="button"
              className="mlc-secondary-btn"
              onClick={() => restoreDraftIntoForm(offlineDrafts[0])}
              disabled={retryingQueue}
            >
              ফর্মে লোড করুন
            </button>
            <button
              type="button"
              className="mlc-secondary-btn"
              onClick={handleClearOfflineDrafts}
              disabled={retryingQueue}
            >
              খসড়া মুছুন
            </button>
          </div>
        </div>
      )}

      {offlineDrafts.length === 0 && queueFeedback && (
        <div className="mlc-alert mlc-alert-success" role="status" style={{ marginBottom: '1rem' }}>
          {queueFeedback}
        </div>
      )}

      {/* 4-Tab Precision Picker */}
      <div
        className="mlc-tabs-grid"
        role="tablist"
        aria-label="ভৌগোলিক সূক্ষ্মতার ৪টি স্তর নির্বাচন করুন"
      >
        {GEO_LEVEL_TABS.map((tab) => {
          const isActive = geoLevel === tab.key;
          const rawCount = totals ? totals[tab.countKey] : null;
          const countLabel =
            rawCount !== null
              ? `${formatBnInt(rawCount)} ${tab.unitBn}`
              : tab.unitBn;

          return (
            <button
              key={tab.key}
              type="button"
              role="tab"
              aria-selected={isActive}
              className={`mlc-level-tab${isActive ? ' is-active' : ''}`}
              onClick={() => handleLevelChange(tab.key)}
            >
              <span className="mlc-tab-head">
                <span className="mlc-tab-title">
                  {tab.stepBn}. {tab.titleBn}
                </span>
                <span className="mlc-tab-count">{countLabel}</span>
              </span>
              <span className="mlc-tab-example">{tab.exampleBn}</span>
            </button>
          );
        })}
      </div>

      {loadingHierarchy && (
        <div className="mlc-card" role="status">
          জেলা, উপজেলা ও ইউনিয়ন তালিকা লোড হচ্ছে…
        </div>
      )}

      {!loadingHierarchy && hierarchyError && (
        <div className="mlc-alert mlc-alert-error" role="alert">
          {hierarchyError}{' '}
          <button
            type="button"
            className="mlc-secondary-btn"
            onClick={loadHierarchy}
          >
            আবার চেষ্টা করুন
          </button>
        </div>
      )}

      {!loadingHierarchy && hierarchy && (
        <form onSubmit={handleSubmit} noValidate>
          {/* Step 1: Cascading Location Picker */}
          <div className="mlc-card">
            <h3 className="mlc-section-title">ধাপ ১ · ভৌগোলিক অবস্থান নির্বাচন</h3>
            <p className="mlc-section-sub">
              {geoLevel === 'district' &&
                'শুধু জেলা নির্বাচন করলেই চলবে: জেলা স্মৃতিফলক বা জেলাভিত্তিক তালিকার জন্য উপযুক্ত।'}
              {geoLevel === 'upazila' &&
                'জেলা ও উপজেলা/থানা নির্বাচন করুন: উপজেলার নির্ঘণ্ট বা গণকবরের জন্য উপযুক্ত।'}
              {geoLevel === 'union' &&
                'জেলা, উপজেলা ও ইউনিয়ন/পৌরসভা নির্বাচন করুন: হাট-বাজার বা খেয়াঘাট গণহত্যার জন্য উপযুক্ত।'}
              {geoLevel === 'village' &&
                'জেলা, উপজেলা ও ইউনিয়ন বেছে নিলে সেই জেলার গ্রাম/মহল্লার তালিকা তাৎক্ষণিক লোড হবে।'}
            </p>

            <div className="mlc-grid-3">
              {/* District */}
              <div className="mlc-field">
                <label className="mlc-label" htmlFor="mlc-district">
                  জেলা ({formatBnInt(totals?.districts)} জেলা) *
                </label>
                <select
                  id="mlc-district"
                  className="mlc-select"
                  value={districtSlug}
                  onChange={(e) => handleDistrictChange(e.target.value)}
                  required
                >
                  <option value="">জেলা বেছে নিন</option>
                  {districts.map((dist) => (
                    <option key={dist.slug} value={dist.slug}>
                      {dist.district_bn} ·{' '}
                      {formatBnInt(dist.settlement_count)} গ্রাম/ওয়ার্ড
                    </option>
                  ))}
                </select>
                {selectedDistrict &&
                  (selectedDistrict.division_bn ||
                    selectedDistrict.sector_1971 ||
                    selectedDistrict.liberation_date) && (
                    <span className="mlc-hint">
                      {[
                        selectedDistrict.division_bn
                          ? `বিভাগ: ${selectedDistrict.division_bn}`
                          : '',
                        selectedDistrict.sector_1971
                          ? `১৯৭১ সেক্টর: ${toBengaliDigits(selectedDistrict.sector_1971_bn ?? selectedDistrict.sector_1971)}`
                          : '',
                        selectedDistrict.liberation_date
                          ? `মুক্ত: ${toBengaliDigits(selectedDistrict.liberation_date)}`
                          : '',
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                    </span>
                  )}
              </div>

              {/* Upazila (Levels 2, 3, 4) */}
              {geoLevel !== 'district' && (
                <div className="mlc-field">
                  <label className="mlc-label" htmlFor="mlc-upazila">
                    উপজেলা / থানা {geoLevel === 'village' ? '(ফিল্টার)' : '*'}
                  </label>
                  <select
                    id="mlc-upazila"
                    className="mlc-select"
                    value={upazilaEn}
                    onChange={(e) => handleUpazilaChange(e.target.value)}
                    disabled={!districtSlug}
                    required={geoLevel === 'upazila' || geoLevel === 'union'}
                  >
                    <option value="">
                      {districtSlug ? 'উপজেলা / থানা বেছে নিন' : 'আগে জেলা নির্বাচন করুন'}
                    </option>
                    {upazilas.map((upz) => (
                      <option key={upz.upazila_en} value={upz.upazila_en}>
                        {placeLabel(upz.upazila_en, upz.upazila_bn)} ({formatBnInt(upz.union_count)} ইউনিয়ন ·{' '}
                        {formatBnInt(upz.settlement_count)} গ্রাম)
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {/* Union / Ward (Levels 3, 4) */}
              {(geoLevel === 'union' || geoLevel === 'village') && (
                <div className="mlc-field">
                  <label className="mlc-label" htmlFor="mlc-union">
                    ইউনিয়ন / পৌরসভা / ওয়ার্ড {geoLevel === 'union' ? '*' : '(ফিল্টার)'}
                  </label>
                  <select
                    id="mlc-union"
                    className="mlc-select"
                    value={unionEn}
                    onChange={(e) => handleUnionChange(e.target.value)}
                    disabled={!upazilaEn}
                    required={geoLevel === 'union'}
                  >
                    <option value="">
                      {upazilaEn ? 'ইউনিয়ন / ওয়ার্ড বেছে নিন' : 'আগে উপজেলা নির্বাচন করুন'}
                    </option>
                    {unions.map((uni) => (
                      <option key={uni.union_en} value={uni.union_en}>
                        {placeLabel(uni.union_en, uni.union_bn)} ({formatBnInt(uni.settlement_count)} গ্রাম/ওয়ার্ড)
                      </option>
                    ))}
                  </select>
                </div>
              )}
            </div>

            {/* Level 4 Lazy Village / Mahalla Selector */}
            {geoLevel === 'village' && districtSlug && (
              <div style={{ marginTop: '0.9rem' }}>
                <div className="mlc-grid-2">
                  <div className="mlc-field">
                    <label className="mlc-label" htmlFor="mlc-village-search">
                      গ্রাম / মহল্লা দ্রুত খুঁজুন (বাংলা বা ইংরেজি)
                    </label>
                    <input
                      id="mlc-village-search"
                      type="text"
                      className="mlc-input"
                      value={villageSearch}
                      onChange={(e) => setVillageSearch(e.target.value)}
                      placeholder="যেমন: চুকনগর বা Chuknagar"
                    />
                  </div>

                  <div className="mlc-field">
                    <label className="mlc-label" htmlFor="mlc-village-select">
                      গ্রাম / মহল্লা / ওয়ার্ড নির্বাচন *
                    </label>
                    <select
                      id="mlc-village-select"
                      className="mlc-select"
                      value={settlementId}
                      onChange={(e) => setSettlementId(e.target.value)}
                      disabled={loadingShard}
                      required
                    >
                      <option value="">
                        {loadingShard
                          ? 'জেলার গ্রাম তালিকা লোড হচ্ছে…'
                          : `${formatBnInt(filteredVillages.length)}টি গ্রাম/ওয়ার্ড থেকে বেছে নিন`}
                      </option>
                      {filteredVillages.slice(0, 500).map((vil) => (
                        <option key={vil.id} value={vil.id}>
                          {vil.nameBn} ({vil.nameEn}) · {adminNames.union(districtSlug, vil.upazilaEn, vil.unionEn)}, {adminNames.upazila(districtSlug, vil.upazilaEn)}
                        </option>
                      ))}
                    </select>
                    {filteredVillages.length > 500 && (
                      <span className="mlc-hint">
                        প্রথম ৫০০টি দেখানো হচ্ছে। উপজেলা, ইউনিয়ন বা নাম লিখে তালিকা ছোট করুন।
                      </span>
                    )}
                    {shardError && <span className="mlc-hint">{shardError}</span>}
                  </div>
                </div>
              </div>
            )}

            {/* Canonical ADMIN: Key Preview */}
            <div className="mlc-canonical-bar">
              <span>
                প্রমিত আর্কাইভ সূচক:{' '}
                {canonicalGeoKey ? (
                  <span className="mlc-code-pill" lang="en">
                    {canonicalGeoKey}
                  </span>
                ) : (
                  <strong>অবস্থান নির্বাচন করলে স্বয়ংক্রিয়ভাবে তৈরি হবে</strong>
                )}
              </span>
              <span className="mlc-hint">
                উচ্চ ও নিম্ন স্তরের সংখ্যা কখনো সরাসরি যোগ করে দ্বৈত-গণনা করা হয় না।
              </span>
            </div>
          </div>

          {/* Step 2: 4-Custodian Role & Proxy Elder */}
          <div className="mlc-card">
            <h3 className="mlc-section-title">ধাপ ২ · তথ্যদাতার পরিচয় ও স্থানীয় প্রত্যয়ন</h3>
            <p className="mlc-section-sub">
              স্থানীয় ৪ প্রাতিষ্ঠানিক রক্ষক (মসজিদ, মন্দির, প্রধান শিক্ষক, ইউপি সচিব/গ্রাম পুলিশ)
              অথবা শহীদ পরিবার ও প্রত্যক্ষদর্শী: যেকোনো ভূমিকায় তথ্য যুক্ত করতে পারেন।
            </p>

            <div className="mlc-role-grid" role="radiogroup" aria-label="তথ্যদাতার ভূমিকা">
              {CUSTODIAN_ROLES.map((role) => {
                const active = custodianRole === role.value;
                return (
                  <button
                    key={role.value}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    className={`mlc-role-btn${active ? ' is-active' : ''}`}
                    onClick={() => setCustodianRole(role.value)}
                  >
                    <span className="mlc-role-name">{role.labelBn}</span>
                    <span className="mlc-role-hint">{role.hintBn}</span>
                  </button>
                );
              })}
            </div>

            {selectedRoleMeta.isFourCustodian && (
              <div className="mlc-field">
                <label className="mlc-label" htmlFor="mlc-institution">
                  প্রতিষ্ঠান বা কমিটির নাম (ঐচ্ছিক)
                </label>
                <input
                  id="mlc-institution"
                  type="text"
                  className="mlc-input"
                  value={custodianInstitutionBn}
                  onChange={(e) => setCustodianInstitutionBn(e.target.value)}
                  placeholder="যেমন: চুকনগর মাধ্যমিক বিদ্যালয় বা কেন্দ্রীয় জামে মসজিদ কমিটি"
                />
              </div>
            )}

            <label className="mlc-toggle-row" htmlFor="mlc-proxy-elder">
              <input
                id="mlc-proxy-elder"
                type="checkbox"
                checked={isProxyElder}
                onChange={(e) => setIsProxyElder(e.target.checked)}
              />
              <span>
                <strong>প্রবীণ প্রত্যক্ষদর্শীর পক্ষে তথ্য লিপিবদ্ধ করছি (প্রক্সি সাক্ষ্য)</strong>
                <br />
                <span className="mlc-hint">
                  যদি আপনার দাদা-দাদি, নানা-নানি বা গ্রামের কোনো বয়োজ্যেষ্ঠ প্রত্যক্ষদর্শীর মুখে শোনা
                  সাক্ষ্য আপনি টাইপ করে জমা দেন, তবে এটি চালু করুন।
                </span>
              </span>
            </label>

            {isProxyElder && (
              <div className="mlc-field" style={{ marginTop: '0.75rem' }}>
                <label className="mlc-label" htmlFor="mlc-proxy-cohort">
                  প্রবীণ প্রত্যক্ষদর্শীর ১৯৭১-এ আনুমানিক বয়স ও ভূমিকা (ব্যক্তিগত ফোন/ঠিকানা নয়)
                </label>
                <input
                  id="mlc-proxy-cohort"
                  type="text"
                  className="mlc-input"
                  value={proxyElderCohortBn}
                  onChange={(e) => setProxyElderCohortBn(e.target.value)}
                  placeholder="যেমন: ১৯৭১-এ বয়স ২২, গ্রামের প্রাক্তন স্কুলশিক্ষক"
                />
              </div>
            )}
          </div>

          {/* Step 3: Event Details, NSUM Erased Families & Citations */}
          <div className="mlc-card">
            <h3 className="mlc-section-title">ধাপ ৩ · ঘটনার বিবরণ, নিশ্চিহ্ন পরিবার ও উৎস-টীকা</h3>
            <p className="mlc-section-sub">
              যতটুকু নিশ্চিত জানেন ততটুকুই লিখুন। আনুমানিক সংখ্যা ও ঐচ্ছিক ঘর খালি রাখলেও জমা
              দেওয়া যাবে।
            </p>

            <div className="mlc-grid-2">
              <div className="mlc-field">
                <label className="mlc-label" htmlFor="mlc-report-type">
                  প্রতিবেদনের ধরন *
                </label>
                <select
                  id="mlc-report-type"
                  className="mlc-select"
                  value={reportType}
                  onChange={(e) => {
                    const nextType = e.target.value;
                    setReportType(nextType);
                    if (nextType === 'CONFIRMED_NO_KILLINGS_1971') {
                      setEstimatedKilledRaw('0');
                    }
                  }}
                >
                  {REPORT_TYPE_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.labelBn}
                    </option>
                  ))}
                </select>
              </div>

              <div className="mlc-field">
                <label className="mlc-label" htmlFor="mlc-incident-date">
                  ১৯৭১-এর তারিখ বা মাস (ঐচ্ছিক)
                </label>
                <input
                  id="mlc-incident-date"
                  type="text"
                  className="mlc-input"
                  value={incidentDate}
                  onChange={(e) => setIncidentDate(e.target.value)}
                  placeholder="যেমন: 1971-05-20 বা মে ১৯৭১"
                />
              </div>
            </div>

            <div className="mlc-grid-2" style={{ marginTop: '0.85rem' }}>
              <div className="mlc-field">
                <label className="mlc-label" htmlFor="mlc-estimated-killed">
                  আনুমানিক শহীদ সংখ্যা (ঐচ্ছিক)
                </label>
                <input
                  id="mlc-estimated-killed"
                  type="text"
                  inputMode="numeric"
                  className="mlc-input"
                  value={
                    reportType === 'CONFIRMED_NO_KILLINGS_1971' ? '০' : estimatedKilledRaw
                  }
                  onChange={(e) => setEstimatedKilledRaw(e.target.value)}
                  disabled={reportType === 'CONFIRMED_NO_KILLINGS_1971'}
                  placeholder="যেমন: ৪৫ বা ১২০০"
                />
              </div>

              <div className="mlc-field">
                <label className="mlc-label" htmlFor="mlc-named-martyrs">
                  নাম-জানা শহীদের সংখ্যা (ঐচ্ছিক)
                </label>
                <input
                  id="mlc-named-martyrs"
                  type="text"
                  inputMode="numeric"
                  className="mlc-input"
                  value={
                    reportType === 'CONFIRMED_NO_KILLINGS_1971' ? '০' : namedMartyrsRaw
                  }
                  onChange={(e) => setNamedMartyrsRaw(e.target.value)}
                  disabled={reportType === 'CONFIRMED_NO_KILLINGS_1971'}
                  placeholder="যেমন: ১২"
                />
              </div>
            </div>

            {reportType !== 'CONFIRMED_NO_KILLINGS_1971' && (
              <div className="mlc-nsum-box" style={{ background: '#f8fafc', borderColor: 'var(--mlc-navy-border)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem', marginBottom: '0.45rem' }}>
                  <strong style={{ color: 'var(--mlc-navy)', fontSize: '0.94rem' }}>
                    শহীদদের নাম-পরিচয় তালিকা (ঐচ্ছিক তবে অত্যন্ত মূল্যবান)
                  </strong>
                  {namedVictimsList.length < 50 && (
                    <button
                      type="button"
                      className="mlc-secondary-btn"
                      onClick={() =>
                        setNamedVictimsList((prev) => [
                          ...prev,
                          { name: '', father_or_husband_name: '', age_1971: '', occupation: '', gender: 'পুরুষ' },
                        ])
                      }
                    >
                      + আরেকজন শহীদের নাম যোগ করুন
                    </button>
                  )}
                </div>
                <p className="mlc-hint" style={{ margin: '0 0 0.75rem' }}>
                  একজন বা একাধিক শহীদের পূর্ণ নাম, পিতা বা স্বামীর নাম, ১৯৭১-এ আনুমানিক বয়স ও পেশা যুক্ত করলে দ্বৈত-গণনা ছাড়াই জাতীয় শহীদ তালিকায় নাম সংরক্ষণ করা সহজ হয়।
                </p>

                {namedVictimsList.map((victim, vIdx) => (
                  <div
                    key={vIdx}
                    style={{
                      display: 'grid',
                      gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
                      gap: '0.55rem',
                      padding: '0.65rem',
                      borderRadius: '10px',
                      background: '#ffffff',
                      border: '1px solid var(--mlc-hairline)',
                      marginBottom: '0.55rem',
                    }}
                  >
                    <div className="mlc-field">
                      <label className="mlc-label" htmlFor={`mlc-victim-name-${vIdx}`}>
                        শহীদের নাম ({formatBnInt(vIdx + 1)})
                      </label>
                      <input
                        id={`mlc-victim-name-${vIdx}`}
                        type="text"
                        className="mlc-input"
                        value={victim.name}
                        onChange={(e) => {
                          const val = e.target.value;
                          setNamedVictimsList((prev) =>
                            prev.map((row, idx) => (idx === vIdx ? { ...row, name: val } : row)),
                          );
                        }}
                        placeholder="শহীদের পূর্ণ নাম"
                      />
                    </div>
                    <div className="mlc-field">
                      <label className="mlc-label" htmlFor={`mlc-victim-guardian-${vIdx}`}>
                        পিতা বা স্বামীর নাম
                      </label>
                      <input
                        id={`mlc-victim-guardian-${vIdx}`}
                        type="text"
                        className="mlc-input"
                        value={victim.father_or_husband_name}
                        onChange={(e) => {
                          const val = e.target.value;
                          setNamedVictimsList((prev) =>
                            prev.map((row, idx) =>
                              idx === vIdx ? { ...row, father_or_husband_name: val } : row,
                            ),
                          );
                        }}
                        placeholder="পিতা / স্বামীর নাম"
                      />
                    </div>
                    <div className="mlc-field">
                      <label className="mlc-label" htmlFor={`mlc-victim-age-${vIdx}`}>
                        ১৯৭১-এ বয়স
                      </label>
                      <input
                        id={`mlc-victim-age-${vIdx}`}
                        type="text"
                        inputMode="numeric"
                        className="mlc-input"
                        value={victim.age_1971}
                        onChange={(e) => {
                          const val = e.target.value;
                          setNamedVictimsList((prev) =>
                            prev.map((row, idx) => (idx === vIdx ? { ...row, age_1971: val } : row)),
                          );
                        }}
                        placeholder="যেমন: ৩২"
                      />
                    </div>
                    <div className="mlc-field">
                      <label className="mlc-label" htmlFor={`mlc-victim-occ-${vIdx}`}>
                        পেশা
                      </label>
                      <input
                        id={`mlc-victim-occ-${vIdx}`}
                        type="text"
                        className="mlc-input"
                        value={victim.occupation}
                        onChange={(e) => {
                          const val = e.target.value;
                          setNamedVictimsList((prev) =>
                            prev.map((row, idx) =>
                              idx === vIdx ? { ...row, occupation: val } : row,
                            ),
                          );
                        }}
                        placeholder="কৃষক / শিক্ষক / শিক্ষার্থী"
                      />
                    </div>
                    <div className="mlc-field">
                      <label className="mlc-label" htmlFor={`mlc-victim-gender-${vIdx}`}>
                        লিঙ্গ
                      </label>
                      <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center' }}>
                        <select
                          id={`mlc-victim-gender-${vIdx}`}
                          className="mlc-select"
                          value={victim.gender}
                          onChange={(e) => {
                            const val = e.target.value;
                            setNamedVictimsList((prev) =>
                              prev.map((row, idx) =>
                                idx === vIdx ? { ...row, gender: val } : row,
                              ),
                            );
                          }}
                        >
                          <option value="পুরুষ">পুরুষ</option>
                          <option value="নারী">নারী</option>
                          <option value="শিশু">শিশু</option>
                          <option value="অজানা">অজানা</option>
                        </select>
                        {namedVictimsList.length > 1 && (
                          <button
                            type="button"
                            className="mlc-secondary-btn"
                            aria-label="শহীদের সারি মুছুন"
                            onClick={() =>
                              setNamedVictimsList((prev) => prev.filter((_, idx) => idx !== vIdx))
                            }
                          >
                            মুছুন
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {/* Whole-Para Zero-Survivor (NSUM) Optional Fields */}
            <div className="mlc-nsum-box">
              <strong style={{ color: 'var(--mlc-navy)', fontSize: '0.94rem' }}>
                ১৯৭১-এ পাড়ায় আনুমানিক মোট পরিবার ও সম্পূর্ণ নিশ্চিহ্ন পরিবার সংখ্যা (ঐচ্ছিক ·
                শূন্য-জীবিত পরিবার জরিপ)
              </strong>
              <p className="mlc-hint" style={{ margin: '0.25rem 0 0.7rem' }}>
                যেসব পরিবারের কোনো সদস্যই বেঁচে না থাকায় কেউ আর সাক্ষ্য দিতে পারেননি, তাঁদের
                জনসংখ্যাতাত্ত্বিক হিসাব (পাড়াভিত্তিক নেটওয়ার্ক স্কেল-আপ পদ্ধতি) ধরার জন্য এই ঘরটি
                গুরুত্বপূর্ণ।
              </p>

              <div className="mlc-grid-3">
                <div className="mlc-field">
                  <label className="mlc-label" htmlFor="mlc-nsum-total">
                    ১৯৭১-এ পাড়ায় আনুমানিক মোট পরিবার
                  </label>
                  <input
                    id="mlc-nsum-total"
                    type="text"
                    inputMode="numeric"
                    className="mlc-input"
                    value={nsumTotalHouseholdsRaw}
                    onChange={(e) => setNsumTotalHouseholdsRaw(e.target.value)}
                    placeholder="যেমন: ৮০"
                  />
                </div>

                <div className="mlc-field">
                  <label className="mlc-label" htmlFor="mlc-nsum-erased">
                    সম্পূর্ণ নিশ্চিহ্ন পরিবার সংখ্যা
                  </label>
                  <input
                    id="mlc-nsum-erased"
                    type="text"
                    inputMode="numeric"
                    className="mlc-input"
                    value={nsumErasedFamiliesRaw}
                    onChange={(e) => setNsumErasedFamiliesRaw(e.target.value)}
                    placeholder="যেমন: ৬"
                  />
                </div>

                <div className="mlc-field">
                  <label className="mlc-label" htmlFor="mlc-nsum-surnames">
                    নিশ্চিহ্ন পরিবার বা পাড়ার সংক্ষিপ্ত পরিচয় (ঐচ্ছিক)
                  </label>
                  <input
                    id="mlc-nsum-surnames"
                    type="text"
                    className="mlc-input"
                    value={nsumSurnamesBn}
                    onChange={(e) => setNsumSurnamesBn(e.target.value)}
                    placeholder="যেমন: পূর্ব পাড়ার তিনটি জেলে পরিবার"
                  />
                </div>
              </div>

              {nsumPreview.ratePctBn && (
                <div className="mlc-hint" style={{ marginTop: '0.5rem', color: 'var(--mlc-teal)' }}>
                  হিসাবকৃত পাড়া-ভিত্তিক সম্পূর্ণ নিশ্চিহ্ন পরিবারের হার:{' '}
                  <strong>{nsumPreview.ratePctBn}</strong>
                </div>
              )}
              {!nsumPreview.valid && (
                <div className="mlc-alert mlc-alert-error" role="alert">
                  {nsumPreview.errorBn}
                </div>
              )}
            </div>

            {/* Plaque / Document Photo Citation Note */}
            <div className="mlc-grid-2" style={{ marginTop: '0.9rem' }}>
              <div className="mlc-field">
                <label className="mlc-label" htmlFor="mlc-citation">
                  স্মৃতিফলক, ছবি বা নথির উৎস-টীকা
                </label>
                <input
                  id="mlc-citation"
                  type="text"
                  className="mlc-input"
                  value={plaqueCitationBn}
                  onChange={(e) => setPlaqueCitationBn(e.target.value)}
                  placeholder="যেমন: জেলা স্মৃতিফলকের ছবি, মুক্তিযুদ্ধের দলিলপত্র খণ্ড ৮ পৃ. ২১০"
                />
              </div>

              <div className="mlc-field">
                <label className="mlc-label" htmlFor="mlc-source-url">
                  অনলাইন নথি বা সংবাদসূত্রের লিংক (ঐচ্ছিক)
                </label>
                <input
                  id="mlc-source-url"
                  type="url"
                  className="mlc-input"
                  value={sourceUrl}
                  onChange={(e) => setSourceUrl(e.target.value)}
                  placeholder="https://..."
                />
              </div>
            </div>

            {/* Narrative */}
            <div className="mlc-field" style={{ marginTop: '0.85rem' }}>
              <label className="mlc-label" htmlFor="mlc-narrative">
                ঐতিহাসিক বিবরণ ও স্থানীয় সাক্ষ্য
              </label>
              <textarea
                id="mlc-narrative"
                className="mlc-textarea"
                value={narrativeBn}
                onChange={(e) => setNarrativeBn(e.target.value)}
                placeholder="১৯৭১ সালে এই জেলা, উপজেলা, ইউনিয়ন বা গ্রামে কী ঘটেছিল, কারা প্রত্যক্ষদর্শী ছিলেন এবং কোন স্মৃতিফলক বা নথি আছে তা সহজ বাংলায় লিখুন। জীবিত ব্যক্তির ফোন নম্বর বা ইমেইল দেবেন না।"
              />
            </div>

            {piiWarnings.length > 0 && (
              <div className="mlc-alert mlc-alert-warn" role="alert">
                {piiWarnings.map((warn) => (
                  <div key={warn}>{warn}</div>
                ))}
              </div>
            )}

            {/* Sealed Perpetrator Note */}
            <div className="mlc-sealed-box">
              <div className="mlc-field">
                <label className="mlc-label" htmlFor="mlc-perpetrator-note">
                  হামলাকারী বাহিনী বা সহযোগী-সংক্রান্ত সিলগালা নোট (ঐচ্ছিক · প্রকাশ্যে দেখানো হবে না)
                </label>
                <textarea
                  id="mlc-perpetrator-note"
                  className="mlc-textarea"
                  style={{ minHeight: '72px' }}
                  value={perpetratorNote}
                  onChange={(e) => setPerpetratorNote(e.target.value)}
                  placeholder="এই ঘরের লেখাটি আলাদাভাবে তালাবদ্ধ রাখা হবে এবং কখনোই জনসমক্ষে প্রকাশিত হবে না; কেবল যাচাইকারী ইতিহাসবিদদের পর্যালোচনার জন্য।"
                />
              </div>
            </div>

            <HumanIdentityGateBn
              onChange={setIdentityState}
              resetKey={identityResetKey}
            />

            {formError && (
              <div className="mlc-alert mlc-alert-error" role="alert">
                {formError}
              </div>
            )}

            {submitResult && submitResult.mode === 'submitted' && (
              <div className="mlc-receipt-card" role="status">
                <div>
                  <strong>প্রতিবেদনটি সফলভাবে পর্যালোচনা সারিতে সংরক্ষিত হয়েছে।</strong>{' '}
                  {submitResult.reportId ? (
                    <>
                      রসিদ নম্বর:{' '}
                      <span className="mlc-code-pill" lang="en">
                        {submitResult.reportId}
                      </span>{' '}
                    </>
                  ) : null}
                  সূচক:{' '}
                  <span className="mlc-code-pill" lang="en">
                    {submitResult.canonicalKey}
                  </span>
                </div>

                {(submitResult.receipts && submitResult.receipts.length > 0
                  ? submitResult.receipts
                  : [
                      {
                        reportId: submitResult.reportId,
                        canonicalKey: submitResult.canonicalKey,
                        takedownReferenceCode: submitResult.takedownReferenceCode,
                      },
                    ]
                )
                  .filter((r) => r.takedownReferenceCode)
                  .map((receiptItem) => (
                    <div
                      key={receiptItem.takedownReferenceCode}
                      className="mlc-takedown-key-box"
                    >
                      <p className="mlc-takedown-key-title">
                        আপনার গোপন প্রত্যাহার কোড: নিরাপদে সংরক্ষণ করুন
                      </p>
                      <p className="mlc-hint" style={{ margin: 0 }}>
                        এই কোডটি কেবল একবারই দেখানো হচ্ছে। ভবিষ্যতে পরিবারের সিদ্ধান্তে প্রতিবেদনটি
                        তাৎক্ষণিক প্রত্যাহার করতে কোডটি নিরাপদ স্থানে কপি বা লিখে রাখুন।
                      </p>
                      <div className="mlc-takedown-key-row">
                        <code className="mlc-takedown-code" lang="en">
                          {receiptItem.takedownReferenceCode}
                        </code>
                        <button
                          type="button"
                          className="mlc-copy-btn"
                          onClick={() =>
                            handleCopyTakedownCode(receiptItem.takedownReferenceCode)
                          }
                        >
                          {copiedCode === receiptItem.takedownReferenceCode
                            ? 'প্রত্যাহার কোড কপি হয়েছে'
                            : 'কোড কপি করুন'}
                        </button>
                      </div>
                    </div>
                  ))}
              </div>
            )}

            {submitResult && submitResult.mode === 'queued_offline' && (
              <div className="mlc-alert mlc-alert-warn" role="status">
                <strong>
                  সার্ভারের সঙ্গে তাৎক্ষণিক সংযোগ পাওয়া যায়নি। আপনার নিরাপদ খসড়া উপরের
                  “সংযোগ ফিরলে পাঠান” সারিতে সংরক্ষিত হয়েছে।
                </strong>{' '}
                সংযোগ ফিরলে এক ট্যাপেই পুনরায় পাঠাতে পারবেন।
                {submitResult.hadSealedNoteOmitted ? (
                  <>
                    {' '}
                    নিরাপত্তার স্বার্থে সিলগালা নোটটি স্থানীয় ব্রাউজারে সংরক্ষণ করা হয়নি; সংযোগ
                    ফিরলে পুনরায় যুক্ত করতে পারবেন।
                  </>
                ) : null}
              </div>
            )}

            <div className="mlc-actions">
              <button
                type="submit"
                className="mlc-submit-btn"
                disabled={submitting}
              >
                {submitting ? 'সংরক্ষণ হচ্ছে…' : '১৯৭১ আর্কাইভে প্রতিবেদন জমা দিন'}
              </button>

              <button
                type="button"
                className="mlc-secondary-btn"
                onClick={handleDownloadCsvTemplate}
              >
                স্কুল ক্লাব ও গবেষকদের বাল্ক CSV টেমপ্লেট ডাউনলোড
              </button>
            </div>
          </div>
        </form>
      )}

      <footer className="mlc-footer-note">
        প্রতিটি প্রতিবেদন একজন সম্পাদক দেখার পর গৃহীত হবে।
      </footer>
    </section>
  );
}
