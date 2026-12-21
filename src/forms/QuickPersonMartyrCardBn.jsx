import { useEffect, useMemo, useState } from 'react';
import HumanIdentityGateBn from './HumanIdentityGateBn';

// The admin hierarchy's English fallback labels, shown in Bangla.
const FALLBACK_PLACE_BN = {
  'City / Municipal Area': 'শহর / পৌর এলাকা',
  'Municipal / Unspecified Ward': 'পৌর এলাকা / ওয়ার্ড অনির্দিষ্ট',
};

const PERSON_DEATH_MODES = [
  { value: 'INDIVIDUAL_KILLING', labelBn: 'একক হত্যাকাণ্ড', hintBn: 'বাড়ি, রাস্তা বা বাজারে আলাদাভাবে হত্যা' },
  { value: 'FORCED_DISAPPEARANCE', labelBn: 'গুম ও নিখোঁজ', hintBn: 'ধরে নিয়ে যাওয়ার পর আর ফেরেননি' },
  { value: 'TORTURE_CUSTODY_DEATH', labelBn: 'নির্যাতনে মৃত্যু', hintBn: 'ক্যাম্প, থানা বা বধ্যভূমিতে আটক অবস্থায়' },
  { value: 'KILLING_OR_MASSACRE', labelBn: 'গণহত্যায় শহীদ', hintBn: 'একাধিক মানুষের সঙ্গে একত্রে নিহত' },
  { value: 'COMBAT_MARTYR', labelBn: 'সম্মুখযুদ্ধে শহীদ', hintBn: 'মুক্তিযোদ্ধা হিসেবে রণাঙ্গনে শহীদ' },
  { value: 'BOMBING_SHELLING_ARSON', labelBn: 'গোলাবর্ষণ / আগুন', hintBn: 'বোমা, মর্টার বা বাড়িতে অগ্নিসংযোগ' },
  { value: 'REFUGEE_CAMP_DEATH', labelBn: 'শরণার্থী পথে/শিবিরে', hintBn: 'পথে বা শিবিরে অনাহার, কলেরা বা রোগে' },
];

const QUICK_CSS = `
.qpm-root {
  background: linear-gradient(180deg, #fffdf9 0%, #ffffff 100%);
  border: 1.5px solid #cbd5e1;
  border-top: 4px solid #7d2923;
  border-radius: 16px;
  padding: clamp(1.1rem, 2.5vw, 1.75rem);
  margin: 0 0 1.75rem;
  box-shadow: 0 10px 28px rgba(15, 23, 42, 0.06);
  color: #0f172a;
}
.qpm-eyebrow {
  display: inline-block;
  font-size: 0.83rem;
  font-weight: 800;
  color: #7d2923;
  background: rgba(125, 41, 35, 0.09);
  border: 1px solid rgba(125, 41, 35, 0.22);
  padding: 0.22rem 0.65rem;
  border-radius: 999px;
  margin-bottom: 0.55rem;
}
.qpm-title {
  margin: 0 0 0.35rem;
  font-size: clamp(1.22rem, 2.5vw, 1.62rem);
  font-weight: 800;
  color: #0f172a;
  line-height: 1.3;
}
.qpm-sub {
  margin: 0 0 1.1rem;
  font-size: 0.92rem;
  color: #475569;
  line-height: 1.6;
}
.qpm-modes {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(168px, 1fr));
  gap: 0.5rem;
  margin-bottom: 1.1rem;
}
.qpm-mode-btn {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  text-align: left;
  gap: 0.15rem;
  padding: 0.6rem 0.75rem;
  border-radius: 10px;
  border: 1.5px solid #cbd5e1;
  background: #ffffff;
  color: #0f172a;
  font-family: inherit;
  cursor: pointer;
  transition: all 140ms ease;
}
.qpm-mode-btn:hover { border-color: #7d2923; }
.qpm-mode-btn.is-active {
  background: #7d2923;
  border-color: #7d2923;
  color: #ffffff;
}
.qpm-mode-label { font-size: 0.88rem; font-weight: 800; }
.qpm-mode-hint { font-size: 0.83rem; opacity: 0.85; line-height: 1.35; }
.qpm-grid-2 {
  display: grid;
  grid-template-columns: 1fr;
  gap: 0.8rem;
  margin-bottom: 0.85rem;
}
.qpm-grid-3 {
  display: grid;
  grid-template-columns: 1fr;
  gap: 0.8rem;
  margin-bottom: 0.85rem;
}
@media (min-width: 680px) {
  .qpm-grid-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .qpm-grid-3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
.qpm-field { display: flex; flex-direction: column; gap: 0.28rem; min-width: 0; }
.qpm-label { font-size: 0.86rem; font-weight: 700; color: #1e293b; }
.qpm-input, .qpm-select, .qpm-textarea {
  width: 100%;
  min-height: 44px;
  padding: 0.55rem 0.75rem;
  border-radius: 10px;
  border: 1px solid #cbd5e1;
  background: #ffffff;
  color: #0f172a;
  font-family: inherit;
  font-size: 0.94rem;
}
.qpm-textarea { min-height: 82px; resize: vertical; }
.qpm-submit-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  margin-top: 1rem;
}
.qpm-submit-btn {
  padding: 0.75rem 1.45rem;
  border-radius: 10px;
  border: none;
  background: #047857;
  color: #ffffff;
  font-family: inherit;
  font-size: 0.98rem;
  font-weight: 800;
  cursor: pointer;
}
.qpm-submit-btn:disabled { opacity: 0.6; cursor: not-allowed; }
.qpm-alert {
  padding: 0.75rem 0.95rem;
  border-radius: 10px;
  font-size: 0.88rem;
  margin-top: 0.85rem;
}
.qpm-alert-err { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; }
.qpm-alert-ok { background: #ecfdf5; border: 1px solid #a7f3d0; color: #065f46; }
`;

function toAsciiDigits(val) {
  return String(val ?? '').replace(/[০-৯]/g, (ch) => String('০১২৩৪৫৬৭৮৯'.indexOf(ch)));
}

export default function QuickPersonMartyrCardBn({
  hierarchyUrl = '/data/reckoning-1971/admin_hierarchy_4level.bn.json',
  submitUrl = '/api/1971-roster/multilevel-submit',
}) {
  const [hierarchy, setHierarchy] = useState(null);
  const [deathMode, setDeathMode] = useState('INDIVIDUAL_KILLING');
  const [martyrName, setMartyrName] = useState('');
  const [guardianName, setGuardianName] = useState('');
  const [age1971, setAge1971] = useState('');
  const [gender, setGender] = useState('পুরুষ');
  const [occupation, setOccupation] = useState('');
  const [districtSlug, setDistrictSlug] = useState('');
  const [upazilaEn, setUpazilaEn] = useState('');
  const [unionEn, setUnionEn] = useState('');
  const [villageText, setVillageText] = useState('');
  const [incidentDate, setIncidentDate] = useState('');
  const [narrativeBn, setNarrativeBn] = useState('');
  const [citationBn, setCitationBn] = useState('');
  const [identityState, setIdentityState] = useState({
    turnstile_token: '',
    identity_token: '',
    submitter_phone_bd: '',
    phone_valid: true,
  });
  const [identityResetKey, setIdentityResetKey] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [errorBn, setErrorBn] = useState('');
  const [receipt, setReceipt] = useState(null);

  useEffect(() => {
    let cancelled = false;
    fetch(hierarchyUrl)
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (!cancelled && d && Array.isArray(d.districts)) {
          setHierarchy(d);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [hierarchyUrl]);

  const districts = useMemo(() => hierarchy?.districts || [], [hierarchy]);
  const selectedDist = useMemo(
    () => districts.find((d) => d.slug === districtSlug) || null,
    [districts, districtSlug],
  );
  const upazilas = useMemo(() => selectedDist?.upazilas || [], [selectedDist]);
  const selectedUpz = useMemo(
    () => upazilas.find((u) => u.upazila_en === upazilaEn) || null,
    [upazilas, upazilaEn],
  );
  const unions = useMemo(() => selectedUpz?.unions || [], [selectedUpz]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setErrorBn('');
    setReceipt(null);

    if (!martyrName.trim()) {
      setErrorBn('অনুগ্রহ করে শহীদ বা নিখোঁজ ব্যক্তির পূর্ণ নাম লিখুন।');
      return;
    }
    if (!districtSlug) {
      setErrorBn('অনুগ্রহ করে জেলা নির্বাচন করুন।');
      return;
    }
    if (!identityState.phone_valid) {
      setErrorBn('সঠিক বাংলাদেশি মোবাইল নম্বর দিন (যেমন ০১৭XXXXXXXX)।');
      return;
    }

    if (identityState.turnstile_required && !identityState.turnstile_token) {
      setErrorBn('নিরাপত্তা যাচাই এখনো শেষ হয়নি। কয়েক সেকেন্ড অপেক্ষা করে আবার চাপ দিন।');
      return;
    }

    const ageClean = toAsciiDigits(age1971).trim();
    if (ageClean && !(/^\d+$/.test(ageClean) && Number(ageClean) <= 120)) {
      setErrorBn('বয়স ০ থেকে ১২০-এর মধ্যে শুধু সংখ্যায় লিখুন, অথবা ঘরটি খালি রাখুন।');
      return;
    }
    const ageNum = /^\d+$/.test(ageClean) ? Number.parseInt(ageClean, 10) : null;
    const geoLevel = unionEn ? 'union' : upazilaEn ? 'upazila' : 'district';
    const modeObj = PERSON_DEATH_MODES.find((m) => m.value === deathMode);
    const autoNarrative =
      narrativeBn.trim() ||
      `${martyrName.trim()}${guardianName.trim() ? ` (পিতা/স্বামী: ${guardianName.trim()})` : ''} · ${modeObj?.labelBn || '১৯৭১ শহীদ'}।`;

    const payload = {
      geo_level: geoLevel,
      district_slug: districtSlug,
      upazila_en: upazilaEn || '',
      union_en: unionEn || '',
      settlement_name_bn: villageText.trim(),
      report_type: deathMode,
      incident_date: toAsciiDigits(incidentDate).trim(),
      estimated_killed: 1,
      named_martyrs_count: 1,
      named_martyrs: [
        {
          name: martyrName.trim(),
          ...(guardianName.trim() ? { father_or_husband_name: guardianName.trim() } : {}),
          ...(ageNum !== null && ageNum >= 0 && ageNum <= 120 ? { age_1971: ageNum } : {}),
          ...(occupation.trim() ? { occupation: occupation.trim() } : {}),
          gender,
        },
      ],
      custodian_role: 'family_or_witness',
      plaque_or_document_citation_bn: citationBn.trim(),
      narrative_bn: autoNarrative,
      recruitment_channel: 'single_person_quick_card',
      ...(identityState.turnstile_token ? { turnstile_token: identityState.turnstile_token } : {}),
      ...(identityState.identity_token ? { identity_token: identityState.identity_token } : {}),
      ...(identityState.submitter_phone_bd
        ? { submitter_phone_bd: identityState.submitter_phone_bd }
        : {}),
    };

    setSubmitting(true);
    try {
      const res = await fetch(submitUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setErrorBn(
          data?.detail?.message_bn ||
            (typeof data?.detail === 'string' ? data.detail : '') ||
            'তথ্যটি জমা হয়নি। আপনার লেখা ফর্মেই আছে। কয়েক সেকেন্ড পরে আবার জমা দিন।',
        );
        return;
      }
      setReceipt({
        reportId: data?.report_id || '',
        takedownCode: data?.takedown_reference_code || '',
        name: martyrName.trim(),
      });
      setMartyrName('');
      setGuardianName('');
      setAge1971('');
      setOccupation('');
      setVillageText('');
      setIncidentDate('');
      setNarrativeBn('');
      setCitationBn('');
    } catch {
      setErrorBn('সার্ভারের সঙ্গে সংযোগ পাওয়া যায়নি। আপনার লেখা ফর্মেই আছে। একটু পরে আবার জমা দিন।');
    } finally {
      setIdentityResetKey((k) => k + 1);
      setSubmitting(false);
    }
  };

  return (
    <section id="bn-quick-person-martyr" className="qpm-root" aria-labelledby="qpm-heading">
      <style>{QUICK_CSS}</style>
      <span className="qpm-eyebrow">১ মিনিটে ১ জন শহীদের নাম নথিভুক্ত করুন</span>
      <h2 id="qpm-heading" className="qpm-title">
        একজন শহীদ বা নিখোঁজ মানুষের স্মৃতি যুক্ত করুন
      </h2>
      <p className="qpm-sub">
        শুধু বড় গণহত্যা নয়, একজন মানুষের মৃত্যুও ইতিহাসের অংশ। ১৯৭১-এ আপনার পরিবারের বা পাড়ার কেউ নিহত হলে, ধরে নিয়ে যাওয়ার পর নিখোঁজ হলে, নির্যাতনে বা শরণার্থী শিবিরে মারা গেলে এখানে তাঁর নাম ও ঘটনার কথা জানান।
      </p>

      <form onSubmit={handleSubmit} noValidate>
        <div className="qpm-label" style={{ marginBottom: '0.45rem' }}>
          কীভাবে প্রাণ হারিয়েছিলেন বা নিখোঁজ হয়েছিলেন? *
        </div>
        <div className="qpm-modes" role="radiogroup" aria-label="মৃত্যুর বা নিখোঁজের ধরন">
          {PERSON_DEATH_MODES.map((m) => (
            <button
              key={m.value}
              type="button"
              role="radio"
              aria-checked={deathMode === m.value}
              className={`qpm-mode-btn${deathMode === m.value ? ' is-active' : ''}`}
              onClick={() => setDeathMode(m.value)}
            >
              <span className="qpm-mode-label">{m.labelBn}</span>
              <span className="qpm-mode-hint">{m.hintBn}</span>
            </button>
          ))}
        </div>

        <div className="qpm-grid-2">
          <div className="qpm-field">
            <label className="qpm-label" htmlFor="qpm-name">
              শহীদ বা নিখোঁজ ব্যক্তির পূর্ণ নাম (ডাকনামসহ) *
            </label>
            <input
              id="qpm-name"
              type="text"
              className="qpm-input"
              maxLength={140}
              value={martyrName}
              onChange={(e) => setMartyrName(e.target.value)}
              placeholder="যেমন: আবদুল করিম (ডাকনাম: কালু মিয়া)"
              required
            />
          </div>
          <div className="qpm-field">
            <label className="qpm-label" htmlFor="qpm-guardian">
              পিতা বা স্বামীর নাম (একই মানুষ যেন দুবার গোনা না হয়)
            </label>
            <input
              id="qpm-guardian"
              type="text"
              className="qpm-input"
              maxLength={140}
              value={guardianName}
              onChange={(e) => setGuardianName(e.target.value)}
              placeholder="যেমন: পিতা: জব্বার আলী / স্বামী: হরিপদ দাস"
            />
          </div>
        </div>

        <div className="qpm-grid-3">
          <div className="qpm-field">
            <label className="qpm-label" htmlFor="qpm-age">
              ১৯৭১-এ আনুমানিক বয়স
            </label>
            <input
              id="qpm-age"
              type="text"
              inputMode="numeric"
              className="qpm-input"
              value={age1971}
              onChange={(e) => setAge1971(e.target.value)}
              placeholder="যেমন: ২৮"
            />
          </div>
          <div className="qpm-field">
            <label className="qpm-label" htmlFor="qpm-gender">
              লিঙ্গ
            </label>
            <select
              id="qpm-gender"
              className="qpm-select"
              value={gender}
              onChange={(e) => setGender(e.target.value)}
            >
              <option value="পুরুষ">পুরুষ</option>
              <option value="নারী">নারী</option>
              <option value="শিশু">শিশু</option>
              <option value="অজানা">অজানা</option>
            </select>
          </div>
          <div className="qpm-field">
            <label className="qpm-label" htmlFor="qpm-occ">
              পেশা (ঐচ্ছিক)
            </label>
            <input
              id="qpm-occ"
              type="text"
              className="qpm-input"
              maxLength={80}
              value={occupation}
              onChange={(e) => setOccupation(e.target.value)}
              placeholder="কৃষক / ছাত্র / শিক্ষক / গৃহিণী / শ্রমিক"
            />
          </div>
        </div>

        <div className="qpm-grid-2">
          <div className="qpm-field">
            <label className="qpm-label" htmlFor="qpm-district">
              জেলা *
            </label>
            <select
              id="qpm-district"
              className="qpm-select"
              value={districtSlug}
              onChange={(e) => {
                setDistrictSlug(e.target.value);
                setUpazilaEn('');
                setUnionEn('');
              }}
              required
            >
              <option value="">জেলা বেছে নিন</option>
              {districts.map((d) => (
                <option key={d.slug} value={d.slug}>
                  {d.district_bn}
                </option>
              ))}
            </select>
          </div>
          <div className="qpm-field">
            <label className="qpm-label" htmlFor="qpm-upazila">
              উপজেলা বা থানা (ঐচ্ছিক)
            </label>
            <select
              id="qpm-upazila"
              className="qpm-select"
              value={upazilaEn}
              disabled={!districtSlug}
              onChange={(e) => {
                setUpazilaEn(e.target.value);
                setUnionEn('');
              }}
            >
              <option value="">উপজেলা / থানা বেছে নিন</option>
              {upazilas.map((u) => (
                <option key={u.upazila_en} value={u.upazila_en}>
                  {u.upazila_bn || FALLBACK_PLACE_BN[u.upazila_en] || u.upazila_en}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="qpm-grid-3">
          <div className="qpm-field">
            <label className="qpm-label" htmlFor="qpm-union">
              ইউনিয়ন বা ওয়ার্ড (ঐচ্ছিক)
            </label>
            <select
              id="qpm-union"
              className="qpm-select"
              value={unionEn}
              disabled={!upazilaEn}
              onChange={(e) => setUnionEn(e.target.value)}
            >
              <option value="">ইউনিয়ন / ওয়ার্ড বেছে নিন</option>
              {unions.map((un) => (
                <option key={un.union_en} value={un.union_en}>
                  {un.union_bn || FALLBACK_PLACE_BN[un.union_en] || un.union_en}
                </option>
              ))}
            </select>
          </div>
          <div className="qpm-field">
            <label className="qpm-label" htmlFor="qpm-village">
              গ্রাম বা মহল্লার নাম (ঐচ্ছিক)
            </label>
            <input
              id="qpm-village"
              type="text"
              className="qpm-input"
              maxLength={200}
              value={villageText}
              onChange={(e) => setVillageText(e.target.value)}
              placeholder="যেমন: পূর্ব পাড়া, গোপালপুর"
            />
          </div>
          <div className="qpm-field">
            <label className="qpm-label" htmlFor="qpm-date">
              ১৯৭১-এর তারিখ বা মাস (ঐচ্ছিক)
            </label>
            <input
              id="qpm-date"
              type="text"
              className="qpm-input"
              maxLength={32}
              value={incidentDate}
              onChange={(e) => setIncidentDate(e.target.value)}
              placeholder="যেমন: মে ১৯৭১ বা ১৯৭১-০৮-১৪"
            />
          </div>
        </div>

        <div className="qpm-grid-2">
          <div className="qpm-field">
            <label className="qpm-label" htmlFor="qpm-narrative">
              সংক্ষিপ্ত বিবরণ (কীভাবে ঘটনাটি ঘটেছিল)
            </label>
            <textarea
              id="qpm-narrative"
              className="qpm-textarea"
              maxLength={5000}
              value={narrativeBn}
              onChange={(e) => setNarrativeBn(e.target.value)}
              placeholder="সংক্ষেপে লিখুন কোথা থেকে ধরে নেওয়া হয়েছিল বা কোথায় শহীদ হয়েছিলেন। জীবিত ব্যক্তির ফোন নম্বর লিখবেন না।"
            />
          </div>
          <div className="qpm-field">
            <label className="qpm-label" htmlFor="qpm-citation">
              স্মৃতিফলক, পারিবারিক নথি বা প্রত্যক্ষদর্শী সূত্র (ঐচ্ছিক)
            </label>
            <textarea
              id="qpm-citation"
              className="qpm-textarea"
              maxLength={1000}
              value={citationBn}
              onChange={(e) => setCitationBn(e.target.value)}
              placeholder="যেমন: পারিবারিক স্মৃতি, উপজেলা স্মৃতিফলক, স্থানীয় প্রবীণ বা বইয়ের নাম।"
            />
          </div>
        </div>

        <HumanIdentityGateBn
          resetKey={identityResetKey}
          onChange={setIdentityState}
          compact
        />

        {errorBn && (
          <div className="qpm-alert qpm-alert-err" role="alert">
            {errorBn}
          </div>
        )}

        {receipt && (
          <div className="qpm-alert qpm-alert-ok" role="status">
            <strong>{receipt.name}</strong>-এর তথ্য যাচাইয়ের জন্য সফলভাবে নথিভুক্ত হয়েছে। রসিদ নম্বর:{' '}
            <code lang="en">{receipt.reportId}</code>
            {receipt.takedownCode ? (
              <>
                {' '}
                · গোপন প্রত্যাহার কোড (সংরক্ষণ করুন):{' '}
                <code lang="en">{receipt.takedownCode}</code>
              </>
            ) : null}
          </div>
        )}

        <div className="qpm-submit-row">
          <span style={{ fontSize: '0.83rem', color: '#475569' }}>
            প্রতিটি নাম একজন সম্পাদক যাচাই করার পরই গৃহীত হবে। এটি সরকারি শহীদ তালিকা নয়।
          </span>
          <button type="submit" className="qpm-submit-btn" disabled={submitting}>
            {submitting ? 'জমা দেওয়া হচ্ছে…' : 'নাম জমা দিন'}
          </button>
        </div>
      </form>
    </section>
  );
}
