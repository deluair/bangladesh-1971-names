import { useEffect, useState } from 'react';

// Bangla display names for upazilas and unions in the 1971 village lists. The
// English keys stay the join and submission keys; only what is shown changes.
const HIERARCHY_URL = '/data/reckoning-1971/admin_hierarchy_4level.bn.json';
const BLANK_UPAZILA_EN = 'City / Municipal Area';
const GENERIC_UPAZILA_BN = 'শহর বা পৌর এলাকা';

const clean = (value) => String(value || '').trim();

export function buildAdminNamesBn(hierarchy) {
  const upazilas = new Map();
  const unions = new Map();
  (hierarchy?.districts || []).forEach((d) => {
    (d?.upazilas || []).forEach((u) => {
      upazilas.set(`${d.slug}|${u.upazila_en}`, u.upazila_bn);
      (u?.unions || []).forEach((n) => {
        unions.set(`${d.slug}|${u.upazila_en}|${n.union_en}`, n.union_bn);
      });
    });
  });
  return {
    // The source lists leave the upazila blank for city areas (no name to show)
    // and for Kashiani and Nesarabad (name known), hence the generic check.
    upazila(slug, upazilaEn) {
      const en = clean(upazilaEn);
      const bn = upazilas.get(`${slug}|${en || BLANK_UPAZILA_EN}`) || '';
      return !en && bn === GENERIC_UPAZILA_BN ? '' : bn || en;
    },
    union(slug, upazilaEn, unionEn) {
      const en = clean(unionEn);
      if (!en) return '';
      return unions.get(`${slug}|${clean(upazilaEn) || BLANK_UPAZILA_EN}|${en}`) || en;
    },
  };
}

const EMPTY_NAMES = buildAdminNamesBn(null);
let namesPromise = null;

function loadAdminNamesBn() {
  if (!namesPromise) {
    namesPromise = fetch(HIERARCHY_URL)
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then(buildAdminNamesBn)
      .catch(() => {
        namesPromise = null;
        return EMPTY_NAMES;
      });
  }
  return namesPromise;
}

// Until the names arrive, or if they cannot be loaded, the English key is returned.
export function useAdminNamesBn(enabled = true) {
  const [names, setNames] = useState(EMPTY_NAMES);
  useEffect(() => {
    if (!enabled) return undefined;
    let cancelled = false;
    loadAdminNamesBn().then((loaded) => {
      if (!cancelled) setNames(loaded);
    });
    return () => {
      cancelled = true;
    };
  }, [enabled]);
  return names;
}

// Keyboards type য় ড় ঢ় as one or two code points; NFC makes both the same.
export const placeSearchKey = (value) => clean(value).normalize('NFC').toLowerCase();
export const langOf = (text) => (/[A-Za-z]/.test(clean(text)) ? 'en' : undefined);
