import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';

const DEFAULT_AUTH_BASE = '/api/1971-roster/auth';
const DEFAULT_DESK_EMAIL = '';
const TURNSTILE_SCRIPT_ID = 'bdf-1971-human-check-script';
const GOOGLE_GSI_SCRIPT_ID = 'bdf-1971-google-signin-script';

// Google Identity Services (`window.google.accounts.id`) holds a single global callback per page.
// Coordinate multiple mounted gate instances (e.g. quick card + multi-level form) so one does not
// clobber the other's callback and a single credential only triggers one verification request.
const googleGateSubscribers = new Set();
let googleInitializedKey = '';

async function dispatchGoogleCredential(authBaseUrl, response) {
  const credential = response?.credential;
  if (!credential) {
    googleGateSubscribers.forEach((sub) => {
      if (sub.authBaseUrl === authBaseUrl) {
        sub.onError('গুগল থেকে যাচাই তথ্য পাওয়া যায়নি। অনুগ্রহ করে আবার চেষ্টা করুন।');
      }
    });
    return;
  }
  googleGateSubscribers.forEach((sub) => {
    if (sub.authBaseUrl === authBaseUrl) sub.onStart();
  });
  try {
    const res = await fetch(`${authBaseUrl}/verify-google`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ id_token: credential }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data?.verified) {
      const msg =
        data?.detail?.message_bn ||
        data?.message_bn ||
        'গুগল যাচাই সম্পন্ন হয়নি। আবার চেষ্টা করুন, অথবা যাচাই ছাড়াই নাম জমা দিন।';
      googleGateSubscribers.forEach((sub) => {
        if (sub.authBaseUrl === authBaseUrl) sub.onError(msg);
      });
      return;
    }
    googleGateSubscribers.forEach((sub) => {
      if (sub.authBaseUrl === authBaseUrl) sub.onVerified(data);
    });
  } catch {
    googleGateSubscribers.forEach((sub) => {
      if (sub.authBaseUrl === authBaseUrl) {
        sub.onError('সার্ভারের সঙ্গে সংযোগ পাওয়া যায়নি। কিছুক্ষণ পর আবার চেষ্টা করুন।');
      }
    });
  } finally {
    googleGateSubscribers.forEach((sub) => {
      if (sub.authBaseUrl === authBaseUrl) sub.onDone();
    });
  }
}

function toAsciiDigits(value) {
  return String(value ?? '').replace(/[০-৯]/g, (ch) => String('০১২৩৪৫৬৭৮৯'.indexOf(ch)));
}

function validateBdMobileClient(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return { empty: true, valid: true };
  const ascii = toAsciiDigits(trimmed).replace(/[\s\-().]+/g, '');
  const ok = /^(?:(?:\+|00)?88)?01[3-9]\d{8}$/.test(ascii);
  return { empty: false, valid: ok };
}

function loadExternalScript(id, src) {
  if (typeof document === 'undefined') return Promise.resolve(false);
  const existing = document.getElementById(id);
  if (existing) {
    if (existing.dataset.loaded === '1') return Promise.resolve(true);
    return new Promise((resolve) => {
      existing.addEventListener('load', () => resolve(true), { once: true });
      existing.addEventListener('error', () => resolve(false), { once: true });
    });
  }
  return new Promise((resolve) => {
    const script = document.createElement('script');
    script.id = id;
    script.src = src;
    script.async = true;
    script.defer = true;
    script.addEventListener(
      'load',
      () => {
        script.dataset.loaded = '1';
        resolve(true);
      },
      { once: true },
    );
    script.addEventListener('error', () => resolve(false), { once: true });
    document.head.appendChild(script);
  });
}

const GATE_CSS = `
.hig-card {
  background: #fdfbf7;
  border: 1px solid #d9d0be;
  border-left: 4px solid #007a63;
  border-radius: 14px;
  padding: clamp(0.95rem, 2.2vw, 1.3rem);
  margin: 1rem 0;
  color: #141a17;
  font-family: var(--bdf-font-bn, 'BDF Bangla', system-ui, sans-serif);
  line-height: 1.55;
}

.hig-card *,
.hig-card *::before,
.hig-card *::after {
  box-sizing: border-box;
}

.hig-head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 0.65rem;
  margin-bottom: 0.8rem;
}

.hig-title {
  margin: 0 0 0.2rem;
  font-size: 1.02rem;
  font-weight: 800;
  color: #14304d;
}

.hig-sub {
  margin: 0;
  font-size: 0.86rem;
  color: #4a534e;
}

.hig-verified-pill {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  padding: 0.28rem 0.72rem;
  border-radius: 999px;
  background: rgba(0, 122, 99, 0.12);
  border: 1px solid rgba(0, 122, 99, 0.35);
  color: #005e4c;
  font-size: 0.83rem;
  font-weight: 800;
}

.hig-tabs {
  display: grid;
  grid-template-columns: 1fr;
  gap: 0.5rem;
  margin-bottom: 0.85rem;
}

@media (min-width: 640px) {
  .hig-tabs {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
}

.hig-tab {
  min-height: 42px;
  padding: 0.52rem 0.75rem;
  border-radius: 10px;
  border: 1.5px solid #cfc5b3;
  background: #ffffff;
  color: #14304d;
  font-family: inherit;
  font-size: 0.87rem;
  font-weight: 700;
  cursor: pointer;
  text-align: center;
  transition: background 140ms ease, border-color 140ms ease, color 140ms ease;
}

.hig-tab:hover,
.hig-tab:focus-visible {
  border-color: #007a63;
}

.hig-tab.is-active {
  background: #14304d;
  border-color: #14304d;
  color: #ffffff;
}

.hig-panel {
  background: #ffffff;
  border: 1px solid #e4ddd0;
  border-radius: 12px;
  padding: 0.9rem;
  margin-bottom: 0.85rem;
}

.hig-row {
  display: flex;
  flex-direction: column;
  gap: 0.6rem;
}

@media (min-width: 640px) {
  .hig-row-inline {
    flex-direction: row;
    align-items: flex-end;
  }
}

.hig-field {
  display: flex;
  flex-direction: column;
  gap: 0.28rem;
  flex: 1 1 220px;
  min-width: 0;
}

.hig-label {
  font-size: 0.86rem;
  font-weight: 700;
  color: #14304d;
}

.hig-input {
  width: 100%;
  min-height: 42px;
  padding: 0.5rem 0.75rem;
  border-radius: 9px;
  border: 1px solid #cfc5b3;
  background: #ffffff;
  color: #141a17;
  font-family: inherit;
  font-size: 0.92rem;
}

.hig-input:focus {
  outline: 2px solid #007a63;
  outline-offset: 1px;
  border-color: #007a63;
}

.hig-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 42px;
  padding: 0.5rem 0.95rem;
  border-radius: 9px;
  border: 1px solid #007a63;
  background: #007a63;
  color: #ffffff;
  font-family: inherit;
  font-size: 0.88rem;
  font-weight: 700;
  cursor: pointer;
  white-space: nowrap;
  transition: background 140ms ease;
}

.hig-btn:hover,
.hig-btn:focus-visible {
  background: #005e4c;
}

.hig-btn:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

.hig-btn-ghost {
  background: #ffffff;
  color: #14304d;
  border-color: #cfc5b3;
}

.hig-btn-ghost:hover,
.hig-btn-ghost:focus-visible {
  background: #f3efe5;
}

.hig-msg {
  margin-top: 0.6rem;
  padding: 0.55rem 0.78rem;
  border-radius: 9px;
  font-size: 0.84rem;
}

.hig-msg-ok {
  background: rgba(0, 122, 99, 0.09);
  border: 1px solid rgba(0, 122, 99, 0.28);
  color: #005e4c;
}

.hig-msg-err {
  background: rgba(125, 41, 35, 0.08);
  border: 1px solid rgba(125, 41, 35, 0.25);
  color: #7d2923;
}

.hig-msg-info {
  background: rgba(20, 48, 77, 0.06);
  border: 1px solid rgba(20, 48, 77, 0.18);
  color: #14304d;
}

.hig-verified-box {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.65rem;
  padding: 0.72rem 0.88rem;
  border-radius: 10px;
  background: rgba(0, 122, 99, 0.09);
  border: 1px solid rgba(0, 122, 99, 0.32);
  color: #005e4c;
  margin-bottom: 0.85rem;
}

.hig-phone-box {
  background: #ffffff;
  border: 1px solid #e4ddd0;
  border-radius: 12px;
  padding: 0.85rem;
  margin-bottom: 0.75rem;
}

.hig-privacy {
  margin: 0.45rem 0 0;
  font-size: 0.83rem;
  color: #4a534e;
}

.hig-human-widget {
  margin: 0.75rem 0;
}

.hig-desk-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.45rem;
  padding-top: 0.6rem;
  border-top: 1px solid #e4ddd0;
  font-size: 0.83rem;
  color: #4a534e;
}

.hig-desk-link {
  color: #14304d;
  font-weight: 700;
  text-decoration: underline;
}

.hig-google-mount {
  min-height: 44px;
  display: flex;
  align-items: center;
}
`;

export default function HumanIdentityGateBn({
  authBaseUrl = DEFAULT_AUTH_BASE,
  onChange,
  resetKey = 0,
}) {
  const uid = useId();
  const [config, setConfig] = useState({
    loaded: false,
    turnstile_site_key: '',
    turnstile_required: false,
    google_client_id: '',
    google_enabled: false,
    email_otp_enabled: false,
    partner_codes_enabled: true,
    desk_email: DEFAULT_DESK_EMAIL,
    sms_otp_enabled: false,
  });

  const [activeTab, setActiveTab] = useState('email');
  const [turnstileToken, setTurnstileToken] = useState('');
  const [turnstileStatus, setTurnstileStatus] = useState('');
  // Each human-check pass works once, so a new one is needed after any use.
  const [humanCheckKey, setHumanCheckKey] = useState(0);

  const [identityToken, setIdentityToken] = useState('');
  const [verificationMethod, setVerificationMethod] = useState('unverified');
  const [custodianOrg, setCustodianOrg] = useState('');
  const [maskedContact, setMaskedContact] = useState('');

  // Email 6-digit code state
  const [emailInput, setEmailInput] = useState('');
  const [otpSent, setOtpSent] = useState(false);
  const [otpCodeInput, setOtpCodeInput] = useState('');
  const [otpBusy, setOtpBusy] = useState(false);
  const [otpMessage, setOtpMessage] = useState('');
  const [otpError, setOtpError] = useState('');

  // Partner code state
  const [partnerCodeInput, setPartnerCodeInput] = useState('');
  const [partnerBusy, setPartnerBusy] = useState(false);
  const [partnerError, setPartnerError] = useState('');

  // Google state
  const [googleBusy, setGoogleBusy] = useState(false);
  const [googleError, setGoogleError] = useState('');
  const [googleReady, setGoogleReady] = useState(false);

  // Optional BD mobile input
  const [mobileInput, setMobileInput] = useState('');

  const turnstileContainerRef = useRef(null);
  const turnstileWidgetIdRef = useRef(null);
  const googleButtonRef = useRef(null);
  const onChangeRef = useRef(onChange);

  useEffect(() => {
    onChangeRef.current = onChange;
  }, [onChange]);

  const phoneCheck = useMemo(() => validateBdMobileClient(mobileInput), [mobileInput]);

  // Fetch /api/1971-roster/auth/config once on mount
  useEffect(() => {
    const controller = new AbortController();
    let cancelled = false;

    fetch(`${authBaseUrl}/config`, {
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    })
      .then((res) => {
        if (!res.ok) throw new Error('auth_config_unavailable');
        return res.json();
      })
      .then((data) => {
        if (cancelled || !data || typeof data !== 'object') return;
        const googleOn = Boolean(data.google_client_id && data.google_enabled);
        setConfig({
          loaded: true,
          turnstile_site_key: String(data.turnstile_site_key || ''),
          turnstile_required: Boolean(data.turnstile_required),
          google_client_id: String(data.google_client_id || ''),
          google_enabled: googleOn,
          email_otp_enabled: data.email_otp_enabled === true,
          partner_codes_enabled: data.partner_codes_enabled !== false,
          desk_email: String(data.desk_email || DEFAULT_DESK_EMAIL),
          sms_otp_enabled: Boolean(data.sms_otp_enabled),
        });
        if (googleOn) {
          setActiveTab('google');
        } else if (data.email_otp_enabled !== true) {
          setActiveTab('partner');
        }
      })
      .catch(() => {
        if (cancelled) return;
        setConfig((prev) => ({ ...prev, loaded: true }));
        setActiveTab((prev) => (prev === 'email' ? 'partner' : prev));
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [authBaseUrl]);

  // Render human verification widget automatically whenever site key is provided
  useEffect(() => {
    const siteKey = config.turnstile_site_key;
    if (!siteKey || !turnstileContainerRef.current) return undefined;

    let cancelled = false;
    loadExternalScript(
      TURNSTILE_SCRIPT_ID,
      'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit',
    ).then((loaded) => {
      if (cancelled || !loaded || !turnstileContainerRef.current) return;
      const widgetApi = window.turnstile;
      if (!widgetApi || typeof widgetApi.render !== 'function') return;

      if (turnstileWidgetIdRef.current !== null && typeof widgetApi.remove === 'function') {
        try {
          widgetApi.remove(turnstileWidgetIdRef.current);
        } catch {
          // Ignore cleanup errors
        }
        turnstileWidgetIdRef.current = null;
      }

      turnstileWidgetIdRef.current = widgetApi.render(turnstileContainerRef.current, {
        sitekey: siteKey,
        language: 'bn',
        theme: 'light',
        callback: (token) => {
          setTurnstileToken(String(token || ''));
          setTurnstileStatus('ok');
        },
        'expired-callback': () => {
          setTurnstileToken('');
          setTurnstileStatus('expired');
        },
        'error-callback': () => {
          setTurnstileToken('');
          setTurnstileStatus('error');
        },
      });
    });

    return () => {
      cancelled = true;
      const widgetApi = typeof window !== 'undefined' ? window.turnstile : null;
      if (widgetApi && turnstileWidgetIdRef.current !== null && typeof widgetApi.remove === 'function') {
        try {
          widgetApi.remove(turnstileWidgetIdRef.current);
        } catch {
          // Ignore cleanup errors
        }
        turnstileWidgetIdRef.current = null;
      }
      setTurnstileToken('');
    };
  }, [config.turnstile_site_key, resetKey, humanCheckKey]);

  // Render Google 1-tap button automatically when google_client_id is configured
  useEffect(() => {
    if (activeTab !== 'google' || !config.google_client_id || identityToken) return undefined;
    let cancelled = false;
    const subscriber = {
      authBaseUrl,
      onStart: () => {
        setGoogleBusy(true);
        setGoogleError('');
      },
      onVerified: (data) => {
        setIdentityToken(String(data.identity_token || ''));
        setVerificationMethod('google_oauth');
        setCustodianOrg('');
        setMaskedContact(String(data.masked_email || data.display_name || 'গুগল অ্যাকাউন্ট'));
      },
      onError: (msg) => setGoogleError(msg),
      onDone: () => setGoogleBusy(false),
    };
    googleGateSubscribers.add(subscriber);

    loadExternalScript(GOOGLE_GSI_SCRIPT_ID, 'https://accounts.google.com/gsi/client').then(
      (loaded) => {
        if (cancelled || !loaded || !googleButtonRef.current) return;
        const gId = window.google?.accounts?.id;
        if (!gId || typeof gId.initialize !== 'function') return;

        googleButtonRef.current.innerHTML = '';
        const initKey = `${authBaseUrl}|${config.google_client_id}`;
        if (googleInitializedKey !== initKey) {
          gId.initialize({
            client_id: config.google_client_id,
            callback: (response) => dispatchGoogleCredential(authBaseUrl, response),
          });
          googleInitializedKey = initKey;
        }
        gId.renderButton(googleButtonRef.current, {
          theme: 'outline',
          size: 'large',
          locale: 'bn',
          text: 'continue_with',
          shape: 'rectangular',
        });
        setGoogleReady(true);
      },
    );

    return () => {
      cancelled = true;
      googleGateSubscribers.delete(subscriber);
    };
  }, [activeTab, authBaseUrl, config.google_client_id, identityToken]);

  // Notify parent whenever verification state changes
  useEffect(() => {
    if (typeof onChangeRef.current === 'function') {
      onChangeRef.current({
        turnstile_token: turnstileToken,
        turnstile_required: config.turnstile_required,
        identity_token: identityToken,
        verification_method: verificationMethod,
        custodian_org: custodianOrg,
        masked_contact: maskedContact,
        submitter_phone_bd: mobileInput.trim(),
        phone_valid: phoneCheck.valid,
      });
    }
  }, [
    turnstileToken,
    config.turnstile_required,
    identityToken,
    verificationMethod,
    custodianOrg,
    maskedContact,
    mobileInput,
    phoneCheck.valid,
  ]);

  const handleRequestOtp = useCallback(async () => {
    const emailClean = emailInput.trim();
    setOtpError('');
    setOtpMessage('');

    if (!emailClean || !emailClean.includes('@')) {
      setOtpError('অনুগ্রহ করে একটি সঠিক ইমেইল ঠিকানা লিখুন।');
      return;
    }

    if (config.turnstile_required && !turnstileToken) {
      setOtpError('নিরাপত্তা যাচাই এখনো শেষ হয়নি। কয়েক সেকেন্ড অপেক্ষা করে আবার চাপ দিন।');
      return;
    }

    setOtpBusy(true);
    try {
      const res = await fetch(`${authBaseUrl}/request-otp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          email: emailClean,
          turnstile_token: turnstileToken || undefined,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.ok) {
        const msg =
          data?.detail?.message_bn ||
          data?.message_bn ||
          'কোড পাঠানো যায়নি। অনুগ্রহ করে ইমেইল পরীক্ষা করে আবার চেষ্টা করুন।';
        setOtpError(msg);
        return;
      }
      setOtpSent(true);
      setOtpMessage(
        data.message_bn ||
          'আপনার ইমেইলে ৬ অঙ্কের যাচাই কোড পাঠানো হয়েছে। কোডটি ১০ মিনিট কার্যকর থাকবে।',
      );
    } catch {
      setOtpError('সার্ভারের সঙ্গে সংযোগ পাওয়া যায়নি। সংযোগ পরীক্ষা করে আবার চেষ্টা করুন।');
    } finally {
      setOtpBusy(false);
      setHumanCheckKey((k) => k + 1);
    }
  }, [authBaseUrl, config.turnstile_required, emailInput, turnstileToken]);

  const handleVerifyOtp = useCallback(async () => {
    const emailClean = emailInput.trim();
    const codeClean = toAsciiDigits(otpCodeInput).replace(/\s+/g, '');
    setOtpError('');

    if (!/^\d{6}$/.test(codeClean)) {
      setOtpError('অনুগ্রহ করে ইমেইলে পাওয়া ৬ অঙ্কের কোডটি লিখুন।');
      return;
    }

    setOtpBusy(true);
    try {
      const res = await fetch(`${authBaseUrl}/verify-otp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ email: emailClean, code: codeClean }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.verified) {
        const msg =
          data?.detail?.message_bn ||
          data?.message_bn ||
          'কোডটি মেলেনি বা মেয়াদ শেষ হয়ে গেছে। আবার চেষ্টা করুন।';
        setOtpError(msg);
        return;
      }
      setIdentityToken(String(data.identity_token || ''));
      setVerificationMethod('email_otp');
      setCustodianOrg('');
      setMaskedContact(String(data.masked_email || emailClean));
      setOtpCodeInput('');
      setOtpMessage('');
    } catch {
      setOtpError('সার্ভারের সঙ্গে সংযোগ পাওয়া যায়নি। অনুগ্রহ করে আবার চেষ্টা করুন।');
    } finally {
      setOtpBusy(false);
    }
  }, [authBaseUrl, emailInput, otpCodeInput]);

  const handleVerifyPartner = useCallback(async () => {
    const codeClean = partnerCodeInput.trim();
    setPartnerError('');

    if (codeClean.length < 3) {
      setPartnerError('অনুগ্রহ করে সংবাদমাধ্যম বা সংস্থার প্রদত্ত কোডটি লিখুন।');
      return;
    }

    setPartnerBusy(true);
    try {
      const res = await fetch(`${authBaseUrl}/verify-partner`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ partner_code: codeClean }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.verified) {
        const msg =
          data?.detail?.message_bn ||
          data?.message_bn ||
          'প্রদত্ত সংস্থা কোডটি সঠিক নয় বা সক্রিয় নেই।';
        setPartnerError(msg);
        return;
      }
      setIdentityToken(String(data.identity_token || ''));
      setVerificationMethod('partner_custodian');
      setCustodianOrg(String(data.custodian_org || ''));
      setMaskedContact(String(data.custodian_org || 'যাচাইকৃত সংস্থা'));
      setPartnerCodeInput('');
    } catch {
      setPartnerError('সার্ভারের সঙ্গে সংযোগ পাওয়া যায়নি। কিছুক্ষণ পর আবার চেষ্টা করুন।');
    } finally {
      setPartnerBusy(false);
    }
  }, [authBaseUrl, partnerCodeInput]);

  const handleClearVerification = useCallback(() => {
    setIdentityToken('');
    setVerificationMethod('unverified');
    setCustodianOrg('');
    setMaskedContact('');
    setOtpSent(false);
    setOtpMessage('');
    setOtpError('');
    setPartnerError('');
    setGoogleError('');
  }, []);

  const isVerified = Boolean(identityToken && verificationMethod !== 'unverified');

  return (
    <section className="hig-card" aria-labelledby={`${uid}-heading`}>
      <style>{GATE_CSS}</style>

      <div className="hig-head">
        <div>
          <h4 id={`${uid}-heading`} className="hig-title">
            আপনি মানুষ ও প্রকৃত তথ্যদাতা: দ্রুত যাচাই করুন
          </h4>
          <p className="hig-sub">
            যাচাইকৃত নাগরিক, সাংবাদিক ও সংস্থার প্রতিবেদন সম্পাদকীয় সারিতে অগ্রাধিকার পায়।
          </p>
        </div>

        {isVerified && (
          <span className="hig-verified-pill" role="status">
            {verificationMethod === 'partner_custodian'
              ? 'যাচাইকৃত সংস্থা'
              : verificationMethod === 'google_oauth'
                ? 'গুগল যাচাই সম্পন্ন'
                : 'ইমেইল যাচাই সম্পন্ন'}
          </span>
        )}
      </div>

      {isVerified ? (
        <div className="hig-verified-box" role="status">
          <div>
            <strong>
              {verificationMethod === 'partner_custodian'
                ? `যাচাইকৃত অংশীদার সংস্থা: ${custodianOrg || maskedContact}`
                : `তথ্যদাতা যাচাই সম্পন্ন (${maskedContact})`}
            </strong>
            <div className="hig-sub" style={{ color: '#005e4c' }}>
              আপনার প্রতিবেদনটি যাচাইকৃত উৎস হিসেবে যুক্ত হবে।
            </div>
          </div>
          <button
            type="button"
            className="hig-btn hig-btn-ghost"
            onClick={handleClearVerification}
          >
            পরিবর্তন করুন
          </button>
        </div>
      ) : (
        <>
          <div className="hig-tabs" role="tablist" aria-label="তথ্যদাতা যাচাই পদ্ধতি">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'google'}
              className={`hig-tab${activeTab === 'google' ? ' is-active' : ''}`}
              onClick={() => setActiveTab('google')}
            >
              <span lang="en">Google</span> দিয়ে ১-ট্যাপে যাচাই
            </button>
            {config.email_otp_enabled && (
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'email'}
                className={`hig-tab${activeTab === 'email' ? ' is-active' : ''}`}
                onClick={() => setActiveTab('email')}
              >
                ইমেইল কোড (৬ সংখ্যা)
              </button>
            )}
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'partner'}
              className={`hig-tab${activeTab === 'partner' ? ' is-active' : ''}`}
              onClick={() => setActiveTab('partner')}
            >
              সংবাদমাধ্যম / সংস্থা কোড
            </button>
          </div>

          <div className="hig-panel">
            {activeTab === 'google' && (
              <div>
                {config.google_client_id && config.google_enabled ? (
                  <>
                    <div ref={googleButtonRef} className="hig-google-mount" />
                    {googleBusy && (
                      <div className="hig-msg hig-msg-info" role="status">
                        গুগল পরিচয় যাচাই চলছে...
                      </div>
                    )}
                    {!googleReady && !googleBusy && (
                      <p className="hig-sub" style={{ marginTop: '0.45rem' }}>
                        বোতামটি না এলেও যাচাই ছাড়াই নাম জমা দিতে পারবেন।
                      </p>
                    )}
                  </>
                ) : (
                  <div className="hig-msg hig-msg-info" role="status">
                    গুগল দিয়ে যাচাই এখন চালু নেই। যাচাই ছাড়াই নাম জমা দিতে পারবেন।
                  </div>
                )}

                {googleError && (
                  <div className="hig-msg hig-msg-err" role="alert">
                    {googleError}
                  </div>
                )}
              </div>
            )}

            {activeTab === 'email' && config.email_otp_enabled && (
              <div>
                <div className="hig-row hig-row-inline">
                  <div className="hig-field">
                    <label className="hig-label" htmlFor={`${uid}-email`}>
                      আপনার নিয়মিত ইমেইল ঠিকানা
                    </label>
                    <input
                      id={`${uid}-email`}
                      type="email"
                      className="hig-input"
                      value={emailInput}
                      onChange={(e) => setEmailInput(e.target.value)}
                      placeholder="name@example.com"
                      autoComplete="email"
                    />
                  </div>
                  <button
                    type="button"
                    className="hig-btn"
                    onClick={handleRequestOtp}
                    disabled={otpBusy}
                  >
                    {otpBusy && !otpSent ? 'পাঠানো হচ্ছে...' : otpSent ? 'নতুন কোড পাঠান' : 'কোড পাঠান'}
                  </button>
                </div>

                {otpSent && (
                  <div className="hig-row hig-row-inline" style={{ marginTop: '0.75rem' }}>
                    <div className="hig-field">
                      <label className="hig-label" htmlFor={`${uid}-otp-code`}>
                        ইমেইলে পাওয়া ৬ অঙ্কের কোড
                      </label>
                      <input
                        id={`${uid}-otp-code`}
                        type="text"
                        inputMode="numeric"
                        maxLength={8}
                        className="hig-input"
                        value={otpCodeInput}
                        onChange={(e) => setOtpCodeInput(e.target.value)}
                        placeholder="যেমন: ১২৩৪৫৬"
                        autoComplete="one-time-code"
                      />
                    </div>
                    <button
                      type="button"
                      className="hig-btn"
                      onClick={handleVerifyOtp}
                      disabled={otpBusy}
                    >
                      {otpBusy ? 'যাচাই হচ্ছে...' : 'যাচাই করুন'}
                    </button>
                  </div>
                )}

                {otpMessage && (
                  <div className="hig-msg hig-msg-ok" role="status">
                    {otpMessage}
                  </div>
                )}
                {otpError && (
                  <div className="hig-msg hig-msg-err" role="alert">
                    {otpError}
                  </div>
                )}
              </div>
            )}

            {activeTab === 'partner' && (
              <div>
                <div className="hig-row hig-row-inline">
                  <div className="hig-field">
                    <label className="hig-label" htmlFor={`${uid}-partner-code`}>
                      সংবাদমাধ্যম, জাদুঘর বা অংশীদার সংস্থার কোড
                    </label>
                    <input
                      id={`${uid}-partner-code`}
                      type="text"
                      className="hig-input"
                      value={partnerCodeInput}
                      onChange={(e) => setPartnerCodeInput(e.target.value)}
                      placeholder="সংস্থার অনুমোদিত কোড লিখুন"
                      autoComplete="off"
                    />
                  </div>
                  <button
                    type="button"
                    className="hig-btn"
                    onClick={handleVerifyPartner}
                    disabled={partnerBusy}
                  >
                    {partnerBusy ? 'যাচাই হচ্ছে...' : 'যাচাই করুন'}
                  </button>
                </div>

                {partnerError && (
                  <div className="hig-msg hig-msg-err" role="alert">
                    {partnerError}
                  </div>
                )}
              </div>
            )}
          </div>
        </>
      )}

      {/* Optional Bangladesh Mobile Number */}
      <div className="hig-phone-box">
        <div className="hig-field">
          <label className="hig-label" htmlFor={`${uid}-bd-mobile`}>
            বাংলাদেশি মোবাইল নম্বর (ঐচ্ছিক, যেমন ০১৭XXXXXXXX)
          </label>
          <input
            id={`${uid}-bd-mobile`}
            type="tel"
            inputMode="tel"
            className="hig-input"
            value={mobileInput}
            onChange={(e) => setMobileInput(e.target.value)}
            placeholder="০১৭XXXXXXXX বা +88017XXXXXXXX"
            autoComplete="tel"
          />
        </div>

        {!phoneCheck.empty && !phoneCheck.valid && (
          <div className="hig-msg hig-msg-err" role="alert">
            সঠিক বাংলাদেশি মোবাইল নম্বর দিন (যেমন ০১৭XXXXXXXX)।
          </div>
        )}
        {!phoneCheck.empty && phoneCheck.valid && (
          <div className="hig-msg hig-msg-ok" role="status">
            বাংলাদেশি মোবাইল নম্বরটি সঠিক বিন্যাসে রয়েছে।
          </div>
        )}

        <p className="hig-privacy">
          আপনার ইমেইল ও মোবাইল নম্বর কখনো জনসমক্ষে প্রকাশ হবে না; শুধু সম্পাদকীয় যাচাইয়ের জন্য গোপন রাখা হবে।
        </p>
      </div>

      {/* Automatic Human Verification Widget when site key is configured */}
      {config.turnstile_site_key && (
        <div className="hig-human-widget" aria-label="স্বয়ংক্রিয় নিরাপত্তা যাচাই">
          <div ref={turnstileContainerRef} />
          {turnstileStatus === 'expired' && (
            <div className="hig-msg hig-msg-err" role="alert">
              নিরাপত্তা যাচাইয়ের সময় শেষ হয়েছে। অনুগ্রহ করে আবার টিক দিন।
            </div>
          )}
          {turnstileStatus === 'error' && (
            <div className="hig-msg hig-msg-err" role="alert">
              নিরাপত্তা যাচাই লোড হতে সমস্যা হয়েছে। পৃষ্ঠাটি পুনরায় লোড করে চেষ্টা করুন।
            </div>
          )}
        </div>
      )}

      {config.desk_email && (
        <div className="hig-desk-bar">
          <span>
            সাংবাদিক, গবেষক ও প্রতিষ্ঠানের সরাসরি যোগাযোগ:{' '}
            <a className="hig-desk-link" href={`mailto:${config.desk_email}`} lang="en">
              {config.desk_email}
            </a>
          </span>
        </div>
      )}
    </section>
  );
}
